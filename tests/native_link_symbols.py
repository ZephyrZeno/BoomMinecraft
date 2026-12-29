"""Whole-link symbol checks against small AMD64 objects and import archives."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import json
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
fixture = spec_from_file_location('coff_fixture', Path(__file__).with_name('batch_assembly_verifier.py'))
fixtures = module_from_spec(fixture)
fixture.loader.exec_module(fixtures)
object_bytes = fixtures.object_bytes
spec = spec_from_file_location('native_link', ROOT / 'scripts/native-link-symbols.py')
LINK = module_from_spec(spec)
spec.loader.exec_module(LINK)


def library(symbol='Api', flags=4, ordinal=0):
    names = symbol.encode('ascii') + b'\0platform.dll\0'
    data = struct.pack('<4HII2H', 0, 65535, 0, 0x8664, 0, len(names), ordinal, flags) + names
    header = b'platform.dll/'.ljust(48) + str(len(data)).encode().ljust(10) + b'`\n'
    return b'!<arch>\n' + header + data + b'\n' * (len(data) % 2)


class AddressIndex(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        scratch = self.root / 'map-abc123'
        scratch.mkdir()
        self.original = scratch / 'game.map'
        self.output = self.root / 'game.map'
        self.content = (b' game\r\n Address Publics by Value Rva+Base Lib:Object\r\n'
                        b' 0001:00000000   foo 0000000140001000 f   a.obj\r\n'
                        b' 0002:00000020   bar 0000000140011020     b.obj\r\n'
                        b' entry point at 0001:00000000\r\n Static symbols\r\n'
                        b' 0001:00000400   foo 0000000140001400 f   local.obj\r\n')
        self.original.write_bytes(self.content)

    def retain(self):
        return LINK.retain_addresses(self.original, self.output)

    def test_buffered_index_matches_the_disk_index_and_releases_scratch(self):
        expected = self.retain()
        output = self.root / 'buffered.map'
        with LINK.buffered_addresses(output, max_bytes=expected['index_bytes']) as (source, receipt):
            self.assertFalse(output.exists())
            self.assertEqual(receipt, {})
            source.write_bytes(self.content)
        self.assertFalse(source.parent.exists())
        self.assertEqual(output.read_bytes(), self.output.read_bytes())
        self.assertEqual(receipt, dict(expected, scratch=source.parent.name))
        parent = dict(current_link_map=dict(path=str(output), digest=dict(
            sha256=receipt['index_sha256'], size=receipt['index_bytes'])),
            EXE=dict(path=str(output.with_suffix('.exe'))), map_projection=receipt)
        self.assertEqual(LINK._map_output(parent), str(source))

    def test_buffered_index_budget_rejects_the_last_byte_before_publication(self):
        size = self.retain()['index_bytes']
        output = self.root / 'budget.map'
        with self.assertRaisesRegex(ValueError, 'memory budget'):
            with LINK.buffered_addresses(output, max_bytes=size - 1) as (source, receipt):
                source.write_bytes(self.content)
        self.assertFalse(output.exists())
        self.assertFalse(source.parent.exists())
        self.assertEqual(receipt, {})
        for invalid in (True, -1, 0, 1.5):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                with LINK.buffered_addresses(output, max_bytes=invalid):
                    self.fail('Unexpected linker invocation')

    def test_buffered_index_discards_partial_link_and_invalid_map(self):
        for interrupted in (True, False):
            with self.subTest(interrupted=interrupted), self.assertRaises(
                    RuntimeError if interrupted else ValueError):
                with LINK.buffered_addresses(self.output, max_bytes=1024) as (source, receipt):
                    source.write_bytes(self.content.split(b'Static symbols')[0])
                    if interrupted:
                        raise RuntimeError('LINK failed')
            self.assertFalse(self.output.exists())
            self.assertFalse(source.parent.exists())
            self.assertEqual(receipt, {})

    def test_buffered_index_respects_existing_and_concurrent_outputs(self):
        with self.assertRaises(FileExistsError):
            with LINK.buffered_addresses(self.output, max_bytes=1024) as (source, receipt):
                source.write_bytes(self.content)
                self.output.write_bytes(b'other build')
        self.assertFalse(source.parent.exists())
        self.assertEqual(receipt, {})
        with self.assertRaises(ValueError):
            with LINK.buffered_addresses(self.output, max_bytes=1024):
                self.fail('Unexpected linker invocation')
        self.assertEqual(self.output.read_bytes(), b'other build')

    def test_public_and_private_names_keep_order_addresses_and_function_flags(self):
        meta = self.retain()
        self.assertEqual(meta['counts'], dict(public=2, static=1))
        self.assertEqual(self.output.read_bytes(), b' 0001:00000000 foo 0000000140001000 f\n'
                         b' 0002:00000020 bar 0000000140011020 -\n 0001:00000400 foo 0000000140001400 f\n')
        self.assertEqual(self.original.read_bytes(), self.content)
        self.assertEqual(meta['original_sha256'], LINK.sha256(self.content).hexdigest())
        self.assertEqual(meta['index_sha256'], LINK.sha256(self.output.read_bytes()).hexdigest())
        self.assertEqual(meta['index_bytes'], self.output.stat().st_size)
        self.assertLess(meta['index_bytes'], meta['original_bytes'])

    def test_original_response_path_is_bound_to_the_retained_file(self):
        meta = self.retain()
        parent = dict(current_link_map=dict(path=str(self.output),
                      digest=dict(sha256=meta['index_sha256'], size=meta['index_bytes'])),
                      EXE=dict(path=str(self.root / 'game.exe')), map_projection=meta)
        self.assertEqual(LINK._map_output(parent), str(self.original))
        for change in (dict(scratch='../other'), dict(scratch='map-a/../b'), dict(index_bytes=1),
                       dict(index_sha256='0' * 64), dict(verified=False)):
            self.assertRaises(ValueError, LINK._map_output, dict(parent, map_projection=dict(meta, **change)))

    def test_incomplete_map_is_rejected(self):
        for marker in (b'Address Publics', b'entry point at', b'Static symbols'):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                list(LINK._addresses(self.content.split(marker)[0].splitlines()))

    def test_bad_address_and_missing_symbol_cannot_be_skipped(self):
        for old, new in ((b'0000000140001000', b'1234'), (b'0002:00000020', b'0002:zzzzzzzz'),
                         (b'foo', b''), (b'0000000140001400', b'000000014000140x')):
            with self.subTest(old=old), self.assertRaises(ValueError):
                list(LINK._addresses(self.content.replace(old, new).splitlines()))

    def test_existing_index_is_never_overwritten(self):
        self.output.write_bytes(b'previous')
        self.assertRaises(FileExistsError, self.retain)
        self.assertEqual(self.output.read_bytes(), b'previous')

    def test_requires_matching_path_in_the_same_build(self):
        self.assertRaises(ValueError, LINK.retain_addresses, self.original, self.root / 'other.map')
        self.assertRaises(ValueError, LINK.retain_addresses, self.original, self.root.parent / 'game.map')


class NativeLink(unittest.TestCase):
    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return dict(path=str(path), digest=LINK.COFF.file_digest(path))

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.api = self.write('platform.lib', library())
        self.libs = [self.api]
        self.entry = self.write('entry.obj', object_bytes([('boom_process_entry', 1), ('boom_m4', 0)]))
        symbols = [('boom_m4', 1), ('Api', 0), ('__imp_Api', 0)]
        raw = self.write('raw.obj', object_bytes(symbols))
        self.code = self.write('method.obj', object_bytes(symbols + [(LINK.STACK_HELPER, 0)]))
        self.helper = self.write('helper.obj', object_bytes([(LINK.STACK_HELPER, 1)]))
        self.objects = [self.entry, self.code, self.helper]
        self.unit = dict(role='method', object=self.code, exports=['boom_m4'], imports=['Api', '__imp_Api'],
                         complete_COFF_equal=True, raw_object=raw, policy=dict(sites=1))
        self.owners = {'boom_m4': self.code}

    def verify(self):
        return LINK.verify(self.objects, self.libs, [self.unit], ['boom_m4'],
                           checked=lambda r: LINK.COFF.artifact(self.root, r), required_owners=self.owners)

    def add_constant(self, symbol, data, flags=0x40000040):
        obj = object_bytes([(symbol, 1)])
        # Non-zero section offset ensures the reader uses the symbol's value.
        payload = bytes(8) + data
        struct.pack_into('<I', obj, 8, 60 + len(payload))
        struct.pack_into('<8s8I', obj, 20, b'.rdata', 0, 0, len(payload), 60, 0, 0, 0, flags)
        struct.pack_into('<I', obj, 68, 8)
        obj[60:60] = payload
        self.objects.insert(0, self.write(symbol + '.obj', obj))

    def add_directory(self, count, abi=1):
        pool = bytearray(128)
        struct.pack_into('<3I', pool, 0, 0x54534655, abi, 128)
        struct.pack_into('<I', pool, 84, count)
        self.add_constant(LINK.STATIC_POOL, pool)

    def test_matching_root_count_across_retained_objects(self):
        self.add_constant(LINK.ROOT_COUNT, struct.pack('<Q', 74552))
        self.add_directory(74552)
        self.assertTrue(self.verify()['verified'])

    def test_stale_directory_after_class_initialization_growth(self):
        self.add_directory(74550)
        self.add_constant(LINK.ROOT_COUNT, struct.pack('<Q', 74552))
        self.assertRaisesRegex(ValueError, 'UFST 74550, root bank 74552', self.verify)

    def test_full_root_qword_must_match(self):
        self.add_constant(LINK.ROOT_COUNT, struct.pack('<Q', (1 << 32) + 4))
        self.add_directory(4)
        self.assertRaisesRegex(ValueError, 'root count mismatch', self.verify)

    def test_directory_requires_root_count(self):
        self.add_directory(4)
        self.assertRaisesRegex(ValueError, 'Missing static root count', self.verify)

    def test_directory_abi_must_match(self):
        self.add_directory(4, abi=2)
        self.add_constant(LINK.ROOT_COUNT, struct.pack('<Q', 4))
        self.assertRaisesRegex(ValueError, 'invalid UFST128', self.verify)

    def test_refuse_truncated_directory(self):
        self.add_constant(LINK.STATIC_POOL, bytes(127))
        self.assertRaisesRegex(ValueError, 'read-only COFF data', self.verify)

    def test_refuse_writable_count(self):
        self.add_constant(LINK.ROOT_COUNT, bytes(8), 0xc0000040)
        self.assertRaisesRegex(ValueError, 'read-only COFF data', self.verify)

    def test_thunk_slot_and_guard(self):
        report = self.verify()
        self.assertEqual(report['definitions'], 3)
        self.assertEqual(report['required_owners'], {'boom_m4': 1})
        self.assertFalse(report['imports']['Api']['iat'])
        self.assertTrue(report['imports']['__imp_Api']['iat'])
        self.assertFalse(report['linked'] or report['executed'])

    def test_ordinal_is_preserved(self):
        self.libs = [self.write('ordinal.lib', library(flags=0, ordinal=7))]
        self.assertEqual(self.verify()['imports']['Api']['ordinal'], 7)

    def test_duplicate_definition_or_stale_diagnostic(self):
        self.objects.insert(0, self.write('stale.obj', object_bytes([('boom_m4', 1)])))
        self.assertRaisesRegex(ValueError, 'Multiple object definitions', self.verify)
        self.objects.pop(0)
        self.owners['boom_m4'] = self.entry
        self.assertRaisesRegex(ValueError, 'Unexpected definition owner', self.verify)

    def test_guard_and_import_inventory(self):
        self.objects.reverse()
        self.assertRaisesRegex(ValueError, 'shared stack helper', self.verify)
        self.objects.reverse()
        self.unit['imports'].remove('Api')
        self.assertRaisesRegex(ValueError, 'unguarded symbols', self.verify)

    def test_missing_or_ambiguous_api(self):
        self.libs = [self.write('other.lib', library('Other'))]
        self.assertRaisesRegex(ValueError, 'Unresolved external', self.verify)
        self.libs = [self.api, self.write('again.lib', library())]
        self.assertRaisesRegex(ValueError, 'Ambiguous import library', self.verify)

    def test_wrong_import_kind_or_ordinal(self):
        for flags in (0, 5):
            self.libs = [self.write('wrong.lib', library(flags=flags))]
            self.assertRaisesRegex(ValueError, 'code import', self.verify)

    def test_missing_or_repeated_input(self):
        self.objects.insert(0, self.entry)
        self.assertRaisesRegex(ValueError, 'duplicate', self.verify)
        self.objects.remove(self.code)
        self.objects.pop(0)
        self.assertRaisesRegex(ValueError, 'Changed object missing', self.verify)

    def test_changed_input(self):
        Path(self.code['path']).write_bytes(b'changed')
        self.assertRaisesRegex(ValueError, 'Artifact changed', self.verify)

    def prepare(self, *, extra=(), old_object=None, output='new.exe', previous=None, export='boom_m4',
                transition=None):
        def quote(path):
            return '"' + str(path) + '"'

        lines = [*LINK.LINK.PREFIXES['native'], *LINK.LINK.native_manifest_options(),
                 '/OUT:' + quote(self.root / 'old.exe'), quote(self.entry['path']),
                 quote(self.api['path']), '/EXPORT:' + export, '/NOEXP', '/NOIMPLIB', '/CGTHREADS:1']
        prior = [self.entry]
        if previous:
            lines.append(quote(previous['path']))
            prior.append(previous)
            self.unit['previous'] = previous
        lines.extend([*extra, quote(self.helper['path']), '/MAP:' + quote(self.root / 'old.map')])
        prior.append(self.helper)
        response = self.write('old.rsp', ('\r\n'.join(lines) + '\r\n').encode())
        parent = dict(verified=True, objects=prior, current_link_map=dict(path=str(self.root / 'old.map')),
                      EXE=dict(path=str(self.root / 'old.exe')), link_response=response,
                      guard_plan='guard', export_count=1)
        if transition is not None:
            parent = transition(parent)
        guards = dict(verified=True, previous_plan='guard', objects=self.objects, protected_units=[self.unit])
        if old_object:
            prior[0] = old_object
        return LINK.prepare(parent, guards, self.libs, self.root / output,
                            checked=lambda r: LINK.COFF.artifact(self.root, r), required_owners=self.owners)

    def runtime_update(self, original, **changes):
        original.update(EXE=self.write('old.exe', b'program'), runtime=self.write('old.dll', b'original'))
        origin = self.write('original.json', json.dumps(original).encode())
        live = self.write('live.exe', b'program')
        copy = self.write('live.dll', b'updated')
        proof = dict(verified=True, original_build=origin, previous_runtime=original['runtime'],
                     identical_game_image=live, runtime=copy, bindings_replayed=True)
        proof.update(changes)
        return dict(original, original_link=origin, EXE=live, runtime=self.write('new.dll', b'updated'),
                    runtime_copy=copy, runtime_transition=self.write('transition.json', json.dumps(proof).encode()))

    def test_runtime_update_preserves_original_response(self):
        self.assertEqual(self.prepare(), self.prepare(transition=self.runtime_update))

    def test_runtime_update_requires_both_receipts(self):
        for key in ('original_link', 'runtime_transition'):
            def incomplete(parent):
                current = self.runtime_update(parent)
                del current[key]
                return current
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'Incomplete runtime transition'):
                self.prepare(transition=incomplete)

    def test_runtime_update_rejects_different_dll_copy(self):
        def changed(parent):
            return dict(self.runtime_update(parent), runtime=self.write('other.dll', b'different'))
        self.assertRaisesRegex(ValueError, 'runtime transition', self.prepare, transition=changed)

    def test_runtime_update_protects_both_executables(self):
        for name in ('old.exe', 'live.exe'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Separate executable'):
                self.prepare(transition=self.runtime_update, output=name)

    def test_runtime_update_requires_original_and_replayed_bindings(self):
        for change in (dict(bindings_replayed=False), dict(verified=False), dict(original_build=self.entry),
                       dict(identical_game_image=self.entry), dict(previous_runtime=self.api), dict(runtime=self.api)):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'runtime transition'):
                self.prepare(transition=lambda p: self.runtime_update(p, **change))

    def test_runtime_update_rejects_different_link_inputs(self):
        for key in ('objects', 'link_response', 'current_link_map', 'export_count', 'map_projection'):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'changed the original link'):
                self.prepare(transition=lambda p: dict(self.runtime_update(p), **{key: [] if key == 'objects' else 2}))

    def test_runtime_update_rechecks_live_files(self):
        for key in ('EXE', 'runtime', 'runtime_copy', 'runtime_transition', 'original_link'):
            def changed(parent):
                current = self.runtime_update(parent)
                Path(current[key]['path']).write_bytes(b'changed')
                return current
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'Artifact changed'):
                self.prepare(transition=changed)

    def test_runtime_update_rejects_rebound_executable(self):
        def changed(original):
            live = self.write('other.exe', b'different')
            return dict(self.runtime_update(original, identical_game_image=live), EXE=live)
        self.assertRaisesRegex(ValueError, 'Different executable', self.prepare, transition=changed)

    def test_response_adds_method_before_last_helper_and_preserves_the_library(self):
        text, report = self.prepare()
        expected = ['"' + obj['path'] + '"' for obj in self.objects]
        lines = text.splitlines()
        self.assertEqual([line for line in lines if line.endswith('.obj"')], expected)
        self.assertEqual(lines.index('"' + self.api['path'] + '"'), lines.index(expected[0]) + 1)
        self.assertTrue(lines[-1].endswith('new.map"'))
        self.assertTrue(any(line.startswith('/OUT:') and line.endswith('new.exe"') for line in lines))
        self.assertEqual(report['entry_object'], 0)

    def test_response_replaces_the_old_owner(self):
        prior = self.write('previous.obj', object_bytes([('boom_m4', 1)]))
        text, report = self.prepare(previous=prior)
        self.assertNotIn(prior['path'], text)
        self.assertEqual(report['required_owners']['boom_m4'], 1)

    def test_preexisting_native_helper_must_be_defined(self):
        self.entry = self.write('entry.obj', object_bytes([('boom_process_entry', 1), ('helper', 1)]))
        self.objects[0] = self.entry
        self.assertIn('/EXPORT:helper\n', self.prepare(export='helper')[0])
        self.assertRaisesRegex(ValueError, 'requested object export', self.prepare, export='missing')
        for name in ('helper=alias', 'helper,DATA', 'helper @1'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.prepare(export=name)

    def test_response_rejects_unexpected_input_and_option(self):
        for line in ('/FORCE', '@second.rsp', '"/other.obj"', '"/other.lib"', '/EXPORT:boom_m4'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.prepare(extra=[line])
        self.assertRaisesRegex(ValueError, 'object sequence', self.prepare, old_object=self.code)
        self.assertRaisesRegex(ValueError, 'Separate executable', self.prepare, output='old.exe')


if __name__ == '__main__':
    unittest.main()
