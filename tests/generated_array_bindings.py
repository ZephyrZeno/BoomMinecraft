"""Small source inventories for generated proxy arrays and loader shadowing."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'generated_arrays', Path(__file__).resolve().parents[1] / 'scripts/generated-array-bindings.py')
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


L_SPEC = importlib.util.spec_from_file_location(
    'generated_array_links', Path(__file__).resolve().parents[1] / 'scripts/generated-array-links.py')
L = importlib.util.module_from_spec(L_SPEC)
L_SPEC.loader.exec_module(L)


class ArrayImage:
    base = 0x140000000

    def __init__(self, proofs):
        self.blocks = {}
        self.symbols = {'boom_java_class_records': 0x1000}
        for proof in proofs:
            row = proof['row']
            uid, cid = row['runtime_type_id'], row['component_type_id']
            addr = self.symbols[f'boom_t{uid}'] = 0x2000 + 32 * uid
            component = self.symbols[f'boom_t{cid}'] = 0x2000 + 32 * cid
            self.blocks[addr] = struct.pack('<4IQ', 0x54595045, 1, 3, 0, self.base + component)
            app = cid == 1
            self.blocks[0x1000 + 48 * uid] = struct.pack(
                '<Q8IQ', self.base + addr, cid, 0, 2 if app else 0, 44 if app else 0, int(not app),
                0, 0, 0, 0)

    def at(self, address, size):
        return self.blocks[address][:size]


def digest(value):
    return {'digest': {'sha256': value * 64}}


class GeneratedArrayTests(unittest.TestCase):
    def setUp(self):
        self.template = dict(
            parent=dict(source_epoch='epoch'),
            provenance=dict(loader='application', module='66:jdk.proxy2', lookup_host=digest('h')),
            input=dict(capture=digest('a'), class_file=digest('b')),
            fields=[], methods=[dict(descriptor='([B[Lp/Handle;)[C', body={'instructions': []})],
            constants=[])
        self.classes = [
            dict(id=0, name='java/lang/Object', origin=dict(loader='bootstrap',
                 source_id='jdk:java.base', sha256='0' * 64)),
            dict(id=1, name='p/Handle', origin=dict(loader='vanilla-application', source_id='lib.jar',
                 binary_name='p.Handle', jar_entry='p/Handle.class', sha256='1' * 64))]
        self.originals = [dict(runtime_type_id=i, class_file=digest(str(i))) for i in range(2)]
        self.literals = dict(loader_keys=['bootstrap', 'platform', 'vanilla-application'],
                             modules=[dict(id=0, loader=0, name='java.base'),
                                      dict(id=44, loader=2, name=None)])
        self.rows, self.types, self.runtime, self.assembly = [], {}, {}, ''
        for uid, desc, cid, tag, shift, stack in [
            (12, '[B', 7, 264, 0, 'Byte'), (13, '[C', 8, 261, 1, 'Char'),
            (14, '[Lp/Handle;', 1, None, 3, None), (15, '[Ljava/lang/Object;', 0, None, 3, None)
        ]:
            app = cid == 1
            loader = 'vanilla-application' if app else 'bootstrap'
            self.rows.append(dict(id=uid, defining_loader=loader, descriptor=desc,
                                  component='I32' if tag else {'LinkedObject': cid},
                                  stack_type={'Array': stack} if tag else {'MetadataReference': uid}))
            self.types[uid] = dict(id=uid, kind=3, name=desc, parent_component=cid, defining_loader=loader)
            self.types[cid] = dict(id=cid, kind=0 if tag else 1, defining_loader=loader,
                                   parent_component=None, marker_flags=cid-6 if tag else int(not app),
                                   source_sha256=None if tag else str(cid)*64,
                                   name=desc[1] if tag else desc[2:-1])
            self.runtime[uid] = dict(type_id=uid, tag_symbol=None if tag else f'boom_t{uid}',
                                     kind=1 if tag else 2, primitive_tag=tag, shift=shift,
                                     payload_bytes=0, reference_prefix=0)
            self.assembly += (f' QWORD OFFSET boom_t{uid}\n DWORD {cid},0,{2 if app else 0},'
                              f'{44 if app else 0},{int(not app)},0,0,0\n QWORD 0\n')

    def qualify(self):
        return A.qualify(self.template, self.classes, self.originals,
                         (self.rows, self.types, self.runtime), self.literals, self.assembly)

    def links(self, proofs):
        self.files = {}

        def save(name, value):
            self.assertNotIn(name, self.files)
            self.files[name] = value
            return name

        self.template['key'] = 'current'
        bindings = L.bind(self.template, proofs, save, namespace='old', class_source='source',
                          catalogue='arrays', metadata='types', classes='classes', inputs=[])
        self.plan = dict(template_key='current', object_type=0, retained_arrays=bindings)
        self.image = ArrayImage(proofs)
        return bindings

    def verify(self):
        return L.verify(self.image, self.image.symbols, self.template, self.plan,
                        self.files.__getitem__, namespace='old', classes='classes')

    def test_array_links_do_not_require_a_character_array(self):
        self.template['methods'][0]['descriptor'] = '([Lp/Handle;)[Ljava/lang/Object;'
        bindings = self.links(list(reversed(self.qualify())))
        self.assertEqual([r['runtime_type_id'] for r in bindings], [15, 14])
        self.assertEqual(self.verify(), 2)
        self.assertEqual(L.symbols(bindings), set(self.image.symbols))

    def test_no_array_uses_require_no_catalogue_or_output(self):
        self.template['methods'][0]['descriptor'] = '()V'
        self.assertEqual(L.prepare(None, {}, self.template, [], [], self.fail), [])
        self.assertFalse(L.symbols(self.links([])))
        self.assertEqual(self.verify(), 0)

    def test_primitive_and_reference_links_reject_duplicate_or_missing_proofs(self):
        proofs = self.qualify()
        for invalid in (proofs[:-1], proofs + [proofs[0]]):
            with self.assertRaisesRegex(ValueError, 'exactly cover'):
                self.links(invalid)
            self.assertFalse(self.files)
        self.links(proofs)
        self.assertEqual(self.verify(), 3)
        self.plan['retained_arrays'].pop()
        with self.assertRaisesRegex(ValueError, 'template'):
            self.verify()

    def test_reject_reused_array_id_before_writing_links(self):
        proofs = self.qualify()
        proofs[-1]['row']['runtime_type_id'] = proofs[0]['row']['runtime_type_id']
        with self.assertRaisesRegex(ValueError, 'identity'):
            self.links(proofs)
        self.assertFalse(self.files)

    def test_reject_stale_namespace_or_loader_sources(self):
        bindings = self.links(self.qualify())
        source = self.files[bindings[0]['source_proof']]
        source['actual_namespace'] = 'other'
        with self.assertRaisesRegex(ValueError, 'Stale'):
            self.verify()
        source['actual_namespace'] = 'old'
        self.files[bindings[0]['loader_resolution']]['capture_sha256'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'resolution'):
            self.verify()

    def test_reject_missing_or_aliased_type_address(self):
        self.links(self.qualify())
        self.image.symbols['boom_t14'] = self.image.symbols['boom_t13']
        with self.assertRaisesRegex(ValueError, 'labels'):
            self.verify()
        del self.image.symbols['boom_t14']
        with self.assertRaisesRegex(ValueError, 'labels'):
            self.verify()

    def test_reject_changed_array_component_and_class_fields(self):
        self.links(self.qualify())
        slot = 0x1000 + 48 * 14
        for addr, offset in [(self.image.symbols['boom_t14'], 16), (slot, 0), (slot, 12),
                             (slot, 16), (slot, 20), (slot, 40)]:
            with self.subTest(addr=addr, offset=offset):
                original = self.image.blocks[addr]
                data = bytearray(original)
                data[offset] ^= 1
                self.image.blocks[addr] = bytes(data)
                with self.assertRaisesRegex(ValueError, 'TYPE|Class'):
                    self.verify()
                self.image.blocks[addr] = original

    def test_signature_field_constant_and_newarray_share_exact_ids(self):
        self.template['fields'] = [dict(descriptor='[B')]
        self.template['constants'] = [dict(used_symbol={'Class': '[Ljava/lang/Object;'})]
        self.template['methods'][0]['body']['instructions'] = [
            dict(opcode=188, operand={'PrimitiveArray': 5})]
        proofs = self.qualify()
        self.assertEqual({p['row']['runtime_type_id'] for p in proofs}, {12, 13, 14, 15})
        for proof in proofs:
            ref = digest('c')
            dep = A.resolution(self.template, proof, ref)
            self.assertEqual(dep['initiating_module'], '66:jdk.proxy2')
            self.assertEqual(dep['array_source_proof'], ref)
            self.assertEqual(dep['resolved_module'], '<unnamed>' if dep['runtime_type_id'] == 14 else 'java.base')
            self.assertEqual(dep['component_type_id'], proof['array_type']['parent_component'])

    def test_primitive_newarray_without_signature(self):
        self.template['methods'][0]['descriptor'] = '()V'
        self.template['methods'][0]['body']['instructions'] = [
            dict(opcode=188, operand={'PrimitiveArray': 8})]
        self.assertEqual(A.descriptors(self.template), ['[B'])
        self.template['methods'][0]['body']['instructions'][0]['operand']['PrimitiveArray'] = 42
        with self.assertRaises(ValueError):
            self.qualify()

    def test_shadowed_component_is_resolved_before_sparse_selection(self):
        self.classes.append(dict(id=2, name='p/Handle', origin=dict(loader='bootstrap',
                                 source_id='jdk:java.base', sha256='2'*64)))
        with self.assertRaisesRegex(ValueError, 'original Class bytes'):
            self.qualify()

    def test_application_array_cannot_be_resolved_by_bootstrap(self):
        self.template['provenance']['loader'] = 'bootstrap'
        with self.assertRaisesRegex(ValueError, 'Unprovided'):
            self.qualify()

    def test_defining_module_must_match_current_class(self):
        self.assembly = self.assembly.replace('1,0,2,44,', '1,0,2,66,')
        with self.assertRaisesRegex(ValueError, 'Class record'):
            self.qualify()

    def test_primitive_storage_and_component_are_exact(self):
        for record, key, bad in [(self.runtime[12], 'shift', 1),
                                 (self.runtime[13], 'primitive_tag', 264),
                                 (self.types[7], 'marker_flags', 2),
                                 (self.rows[0], 'stack_type', {'Array': 'Char'}),
                                 (self.runtime[12], 'tag_symbol', 'boom_t12')]:
            with self.subTest(key=key):
                original, record[key] = record[key], bad
                with self.assertRaises(ValueError):
                    self.qualify()
                record[key] = original

    def test_reference_layout_and_original_class_hash(self):
        self.types[1]['source_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'Reference component'):
            self.qualify()
        self.types[1]['source_sha256'] = '1' * 64
        self.runtime[14]['tag_symbol'] = 'boom_t15'
        with self.assertRaisesRegex(ValueError, 'Reference component'):
            self.qualify()

    def test_nested_or_malformed_array_is_rejected(self):
        for descriptor in ['[[I', '[[Lp/Handle;', '[V', '[', '[L;']:
            with self.subTest(descriptor=descriptor):
                self.template['fields'] = [dict(descriptor=descriptor)]
                with self.assertRaises(ValueError):
                    self.qualify()

    def test_ambiguous_rows_and_unqualified_modules_are_rejected(self):
        self.rows.append(dict(self.rows[2]))
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            self.qualify()
        self.rows.pop()
        self.literals['modules'][1]['name'] = 'jdk.proxy2'
        with self.assertRaisesRegex(ValueError, 'component module'):
            self.qualify()


if __name__ == '__main__':
    unittest.main()
