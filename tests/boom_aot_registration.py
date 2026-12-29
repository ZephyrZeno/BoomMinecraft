"""Prove callback metadata against small generated x64 objects and registry fixtures."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack, pack_into
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = spec_from_file_location('metadata_test', Path(__file__).resolve().parents[1] / 'scripts/boom-aot-metadata.py')
Z = module_from_spec(spec)
spec.loader.exec_module(Z)
R, T = Z.R, Z.TABLES
F = R.Q


def coff(*parts):
    """Assemble small, independently addressable COFF sections with external references."""
    labels, relocations = [], []
    for sid, (_, _, names, refs) in enumerate(parts, 1):
        labels.extend((name, sid, offset) for name, offset in names)
        relocations.extend(name for _, name in refs)
    defined = {name for name, _, _ in labels}
    labels.extend((name, 0, 0) for name in sorted(set(relocations) - defined))
    indices = {name: i for i, (name, _, _) in enumerate(labels)}
    data, headers = bytearray(), bytearray()
    base = 20 + 40 * len(parts)
    for name, block, _, refs in parts:
        pos = base + len(data)
        data.extend(block)
        rel = base + len(data)
        for at, target in refs:
            data.extend(pack('<IIH', at, indices[target], 1))
        flags = 0xc0000040 if name == '.data' else 0x40000040
        headers.extend(pack('<8s6I2HI', name.encode(), 0, 0, len(block), pos, rel, 0, len(refs), 0, flags))
    table = base + len(data)
    words = bytearray()
    for name, sid, pos in labels:
        text = name.encode()
        if len(text) > 8:
            name = pack('<II', 0, 4 + len(words))
            words.extend(text + b'\0')
        else:
            name = text
        data.extend(pack('<8sIhHBB', name, pos, sid, 0, 2, 0))
    return pack('<HHIIIHH', 0x8664, len(parts), 0, table, len(labels), 0, 0) + headers + data + pack(
        '<I', 4 + len(words)) + words


class DemandRegistration(unittest.TestCase):
    D = Z.B._load('boom-aot-demand-roots')

    def test_namespace_delta_preserves_prefix_and_omits_removed_keys(self):
        before = dict(keep=[1], all=[dict(id=4)], changed=4, gone=1, replaced=[1, 2])
        after = dict(keep=[1], all=[dict(id=4), dict(id=5)], changed=5, extra=True, replaced=[2])
        delta = self.D.namespace_delta(before, after)
        self.assertEqual(delta['tails'], dict(all=[dict(id=5)]))
        self.assertEqual(delta['values'], dict(changed=5, extra=True, replaced=[2]))
        self.assertEqual(self.D.restore(before, delta), after)
        self.assertEqual(before['all'], [dict(id=4)])

    def test_namespace_delta_refuses_retargeted_or_conflicting_fields(self):
        before = dict(rows=[1], extra=True)
        delta = self.D.namespace_delta(before, dict(rows=[1, 2], extra=True))
        for changed in (dict(values=dict(rows=[1])), dict(tails=dict(missing=[3])),
                        dict(omitted=['rows']), dict(tails=dict(rows=[3]))):
            with self.assertRaises(ValueError):
                self.D.restore(before, dict(delta, **changed))
        with self.assertRaises(ValueError):
            self.D.restore(dict(before, rows=[9]), delta)

    def test_every_factory_and_failure_cell_needs_the_expected_owner(self):
        records = [dict(type_id=i) for i in (8, 9)]
        code = dict(role='factories', exports=['factory'], object='code')
        bank = dict(role='failure-roots', exports=['cells', 'a', 'b'], object='data')
        capacities = dict(type_capacity=10, method_capacity=16, field_capacity=11)
        group = dict(records=records, units=[code, bank], capacities=capacities)
        owners = dict(factory='code', cells='data', a='data', b='data')
        span = dict(symbol='cells', count=2, type_ids=[8, 9])
        ns = dict(capacities, old_type_capacity=8, old_method_capacity=10, old_field_capacity=9,
                  new_normal_additions=records, new_failure_root_spans=[span], new_reference_fields=1,
                  new_scalar_fields=1, root_physical_registration_pending=True)
        self.assertEqual(self.D.exact_group(group, dict(symbol_owners=owners), ns), span)
        for change in (dict(old_method_capacity=11), dict(new_scalar_fields=2),
                       dict(new_failure_root_spans=[dict(span, type_ids=[9, 8])])):
            with self.assertRaises(ValueError):
                self.D.exact_group(group, dict(symbol_owners=owners), dict(ns, **change))
        with self.assertRaises(ValueError):
            self.D.exact_group(group, dict(symbol_owners=dict(owners, b='code')), ns)

    def test_noncontiguous_type_ids_rejected_before_writing_records(self):
        group = dict(units=[{}, {}])
        for records in ([], [dict(type_id=4)], [dict(type_id=5), dict(type_id=7)]):
            with self.assertRaisesRegex(ValueError, 'Noncontiguous'):
                R.reserve_records(None, {}, {}, dict(type_capacity=5), group, None, {}, {}, {}, records)

    def test_only_completed_symbol_proposal_enters_registration(self):
        result = dict(status='method_dependencies_paired', expansion={})
        with patch.object(F, 'analyze_methods', return_value=result), patch.object(F.B, '_load') as loader:
            for proposal in (None, dict(deferred='disk_space')):
                result['expansion']['proposal'] = proposal
                self.assertEqual(F.analyze('observation', Path('next')), result)
            loader.assert_not_called()
            proposal = dict(path='checked-proposal.json')
            result['expansion']['proposal'] = proposal
            deferred = dict(deferred='disk_space')
            loader.return_value.prepare.return_value = deferred
            actual = F.analyze('observation', Path('next'))
            loader.return_value.prepare.assert_called_once_with(Path('next/roots'), 'observation', proposal)
            self.assertEqual(actual, dict(result, demand_roots=deferred))
            roots, types = dict(path='roots.json'), dict(path='types.json')
            loader.return_value.prepare.side_effect = [roots, deferred]
            actual = F.analyze('observation', Path('next'))
            self.assertEqual(actual, dict(result, demand_roots=roots, demand_types=deferred))
            loader.return_value.prepare.assert_called_with(Path('next/types'), roots)
            loader.return_value.prepare.side_effect = [roots, types, deferred]
            actual = F.analyze('observation', Path('next'))
            self.assertEqual(actual, dict(result, demand_roots=roots, demand_types=types, demand_receivers=deferred))
            loader.return_value.prepare.assert_called_with(Path('next/receivers'), types)
            receivers = dict(path='receivers.json')
            stage = dict(result, demand_roots=roots, demand_types=types, demand_receivers=receivers)
            loader.return_value.prepare.side_effect = [roots, types, receivers, deferred]
            self.assertEqual(F.analyze('observation', Path('next')), dict(stage, demand_members=deferred))
            loader.return_value.prepare.assert_called_with(Path('next/members'), dict(stage, observation='observation'))
            members = dict(path='members.json')
            loader.return_value.prepare.side_effect = [roots, types, receivers, members, deferred]
            self.assertEqual(F.analyze('observation', Path('next')),
                             dict(stage, demand_members=members, demand_allocation=deferred))
            loader.assert_called_with('boom-aot-demand-allocation')
            loader.return_value.prepare.assert_called_with(Path('next/allocation'), members)
            allocation = dict(path='allocation.json')
            stages = [roots, types, receivers, members, allocation]
            expected = dict(stage, demand_members=members, demand_allocation=allocation)
            loader.return_value.prepare.side_effect = [*stages, deferred]
            self.assertEqual(F.analyze('observation', Path('next')), dict(expected, demand_stackwalk=deferred))
            loader.assert_called_with('boom-aot-demand-stackwalk')
            loader.return_value.prepare.assert_called_with(Path('next/stackwalk'), allocation)
            stackwalk = dict(path='stackwalk.json')
            expected['demand_stackwalk'] = stackwalk
            loader.return_value.prepare.side_effect = [*stages, stackwalk, deferred]
            self.assertEqual(F.analyze('observation', Path('next')), dict(expected, demand_runtime=deferred))
            loader.assert_called_with('boom-aot-demand-runtime')
            loader.return_value.prepare.assert_called_with(Path('next/runtime'), dict(expected, observation='observation'))
            runtime = dict(path='runtime.json')
            for constants in (dict(path='constants.json'), deferred):
                loader.return_value.prepare.side_effect = [*stages, stackwalk, runtime, constants]
                actual = F.analyze('observation', Path('next'))
                self.assertEqual(actual, dict(expected, demand_runtime=runtime, demand_constants=constants))
                loader.assert_called_with('boom-aot-demand-constants')
                loader.return_value.prepare.assert_called_with(Path('next/constants'), stackwalk, runtime_ref=runtime)


class Registration(unittest.TestCase):
    host = ' DWORD 1,2,3,4,5,6,7,8\n QWORD 0\n DWORD 9,1,11,12\n QWORD 0\n'
    proc = 'boom_test PROC FRAME\n ret\nboom_test ENDP\n'

    def test_full_host_row(self):
        row = R.host_row(self.host)
        self.assertEqual(row['pointer_QWORDs'], [0, 0])
        self.assertEqual(row['DWORDs'], [1, 2, 3, 4, 5, 6, 7, 8, 9, 1, 11, 12])
        self.assertEqual(row['complete_64_byte_source'], self.host)

    def test_reject_foreign_host_and_pointer(self):
        for before, after in [('QWORD 0', 'QWORD 5'), ('9,1', '9,0'), ('6,7,8', '6'), ('12', '4294967296')]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                R.host_row(self.host.replace(before, after))

    def test_rebind_only_pinned_paths(self):
        old = r'E:\former\.boom\unit'
        value = dict(path=old, nested=[dict(path=old, digest='kept')], unrelated=dict(path='other', digest=9))
        R.localize(value)
        self.assertEqual(value['path'], old)
        self.assertEqual(value['nested'], [dict(path=str(R.B.PAIR.ROOT / 'unit'), digest='kept')])
        self.assertEqual(value['unrelated']['path'], 'other')

    def test_project_rebinding_respects_path_components(self):
        old = r'E:\project'
        inside, outside = (dict(path=old + tail, digest='fixed') for tail in (r'\source', r'-other\source'))
        R.localize([inside, outside], old)
        self.assertEqual(inside['path'], str(R.B.PAIR.ROOT.parent) + r'\source')
        self.assertEqual(outside['path'], old + r'-other\source')

    def test_reject_ambiguous_cache_locations(self):
        for path, old in [(r'E:\old\.boom\..\file', None), (r'E:\old\.boom\more\.boom\unit', None),
                          (r'rel\.boom\file', None), (r'E:\old\..\other', r'E:\old')]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                R.localize(dict(path=path, digest=1), old)

    def test_procedures_identical_across_table_changes(self):
        R.verify_unchanged_procedures(self.proc, ' DWORD 9\n' + self.proc + ' DWORD 17\n')

    def test_reject_procedure_edits(self):
        for text in (self.proc.replace('ret', 'nop'), self.proc + self.proc.replace('_test', '_other'), ''):
            with self.assertRaises(ValueError):
                R.verify_unchanged_procedures(self.proc, text)


class Coff(unittest.TestCase):
    def setUp(self):
        self.raw = coff(('.rdata', bytes(16), [('short', 0), ('a_long_directory', 8)], [(0, 'a_long_directory')]))

    def test_short_and_long_symbol_pointer(self):
        obj = T.Object(self.raw)
        obj.pointers([('short', 0, 'a_long_directory')])
        self.assertEqual(obj.data('a_long_directory', 0, 8), bytes(8))

    def test_wrong_machine_or_short_table(self):
        for raw in (b'', self.raw[:-1], b'\x4c\x01' + self.raw[2:]):
            with self.assertRaises(ValueError):
                T.Object(raw)

    def test_extended_relocation_header(self):
        for address in (0, 76, 0xfffffff0):
            raw = bytearray(self.raw)
            pack_into('<I', raw, 44, address)
            pack_into('<H', raw, 52, 65535)
            pack_into('<I', raw, 56, 0x41000040)
            with self.assertRaises(ValueError):
                T.Object(bytes(raw))

    def test_duplicate_definition(self):
        with self.assertRaises(ValueError):
            T.Object(coff(('.rdata', bytes(16), [('same', 0), ('same', 8)], [])))

    def test_pointer_must_exist_once(self):
        for refs in ([], [(0, 'other')], [(0, 'target'), (0, 'target')]):
            obj = T.Object(coff(('.rdata', bytes(8), [('header', 0)], refs)))
            with self.assertRaises(ValueError):
                obj.pointers([('header', 0, 'target')])

    def test_pointer_addend_must_be_zero(self):
        obj = T.Object(coff(('.rdata', pack('<Q', 1), [('header', 0)], [(0, 'target')])))
        with self.assertRaises(ValueError):
            obj.pointers([('header', 0, 'target')])

    def test_immutable_nonnegative_bounds(self):
        obj = T.Object(self.raw)
        for offset, size in ((0, 9), (-1, 1), (1, -1)):
            with self.assertRaises(ValueError):
                obj.data('a_long_directory', offset, size)
        writable = T.Object(coff(('.data', bytes(8), [('short', 0)], [])))
        with self.assertRaises(ValueError):
            writable.data('short', 0, 8)


class DemandTypeTables(unittest.TestCase):
    D = Z.B._load('boom-aot-demand-types')

    def setUp(self):
        self.first = dict(type_id=2, layout=dict(payload_bytes=12, reference_prefix=1,
            fields=[dict(id=4, offset=8, reference=False), dict(id=5, offset=0, reference=True)]))
        self.last = dict(type_id=3, layout=dict(payload_bytes=0, reference_prefix=0, fields=[]))
        self.ns = dict(type_capacity=4, old_type_capacity=2, old_field_capacity=4, field_capacity=6,
                       runtime_rows=3, old_runtime_rows=1, new_normal_additions=[self.first, self.last])

    def verify(self, *, field='boom_batch_field_record4', second='boom_layout3', payload=12):
        header = pack('<4IQ', 0x52545950, 2, 3, 4, 0)
        globals_obj = T.Object(coff(
            ('.data', header, [('boom_runtime_type_map', 0)], [(16, 'boom_batch_runtime_rows')]),
            ('.rdata', bytes(80), [('boom_batch_type_descriptors', 0), ('boom_batch_field_records', 32)],
             [(16, 'boom_t2'), (24, 'boom_t3'), (64, field), (72, 'boom_batch_field_record5')])))
        rows = bytes(56) + pack('<2IQ2I', 2, 0, payload, 1, 0) + bytes(16) + pack('<2IQ2I', 3, 0, 0, 0, 0)
        rows_obj = T.Object(coff(('.rdata', rows, [('boom_batch_runtime_rows', 0)],
                                  [(40, 'boom_layout2'), (48, 'boom_t2'), (80, second), (88, 'boom_t3')])))
        with patch.object(self.D.R.CAP.PROFILE, 'member_layout') as verify:
            proof = self.D.verify_rows(globals_obj, rows_obj, self.ns)
            self.assertEqual([c.args[0] for c in verify.call_args_list], [self.first, self.last])
            return proof

    def test_reference_prefix_keeps_declaration_order_in_global_field_map(self):
        self.assertEqual(self.verify(), dict(fields=2, types=2, verified_pointers=9))
        for changed in (dict(field='boom_batch_field_record5'), dict(second='boom_layout2'), dict(payload=16)):
            with self.assertRaises(ValueError):
                self.verify(**changed)

    def test_contiguous_field_and_type_extents_required(self):
        for change in (dict(runtime_rows=2), dict(old_type_capacity=1), dict(old_field_capacity=3)):
            with self.assertRaises(ValueError):
                self.D.fields(dict(self.ns, **change))

    def test_class_names_interleave_existing_normal_and_hidden_entries(self):
        prefix = dict(generated=[dict(type_id=3)], original_ranges=dict(types=3))
        ns = dict(all_normal_additions=[dict(type_id=6)], all_slots=[dict(type_id=4)],
                  all_named_additions=[dict(type_id=5)], type_capacity=7)
        records = self.D.class_catalog(prefix, ns)['generated']
        self.assertEqual([row['type_id'] for row in records], [3, 4, 5, 6])
        self.assertEqual(prefix['generated'], [dict(type_id=3)])
        with self.assertRaises(ValueError):
            self.D.class_catalog(prefix, dict(ns, all_slots=[dict(type_id=5)]))

    def test_mirror_cannot_change_loader_or_module(self):
        for record in (self.first, self.last):
            record['class_mirror'] = dict(type_id=record['type_id'], loader=2, module=44)
        mirrors = {cid: dict(present=True, loader=2, module=44) for cid in (2, 3)}
        with patch.object(self.D.LOADER, 'mirrors', return_value=mirrors):
            self.assertEqual(self.D.verify_mirrors({}, self.ns), mirrors)
            for key in ('loader', 'module'):
                with patch.dict(mirrors[3], {key: 1}), self.assertRaises(ValueError):
                    self.D.verify_mirrors({}, self.ns)


class RuntimeTypes(unittest.TestCase):
    namespace = dict(type_capacity=3, runtime_rows=2, old_runtime_rows=1)
    callback = dict(type_id=2, layout=dict(payload_bytes=24, reference_prefix=1))

    def verify(self, *, capacity=3, target='boom_t2', payload=24, section='.data', body='boom_layout2'):
        header = pack('<4IQ', 0x52545950, 2, 2, capacity, 0)
        globals_obj = T.Object(coff(
            (section, header, [('boom_runtime_type_map', 0)], [(16, 'boom_batch_runtime_rows')]),
            ('.rdata', bytes(24), [('boom_batch_type_descriptors', 0)], [(16, target)])))
        rows = bytes(56) + pack('<2IQ2I', 2, 0, payload, 1, 0)
        rows_obj = T.Object(coff(('.rdata', rows, [('boom_batch_runtime_rows', 0)], [(40, body), (48, 'boom_t2')])))
        return T.verify_types(globals_obj, rows_obj, self.namespace, self.callback)

    def test_layout_and_type_bindings(self):
        self.assertTrue(self.verify()['layout_verified'])

    def test_stale_runtime_row(self):
        for options in (dict(capacity=2), dict(target='boom_t1'), dict(payload=32), dict(body='boom_layout1')):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.verify(**options)

    def test_type_map_must_be_writable(self):
        with self.assertRaises(ValueError):
            self.verify(section='.rdata')


class Dispatch(unittest.TestCase):
    callback = dict(type_id=6, methods=[dict(id=20)])
    table = dict(id=3, old_rows=1, new_rows=2, appended=[dict(receiver=6, target=20)])

    @staticmethod
    def directory(*, old=False, first=3, existing='boom_m10', receiver=6, bridge='boom_m20',
                  label=40, header=2, row_offset=16):
        data = pack('<4IQQ2I', 0x56445350, 1, 1 if old else header, 0, 0, 0, 13, 0)
        data += pack('<IIQ', first, 0, 0)
        refs = [(row_offset, 'boom_batch_vrows3'), (48, existing)]
        if not old:
            data += pack('<IIQ', receiver, 0, 0)
            refs.append((64, bridge))
        labels = [('boom_batch_vtable3', 0), ('boom_batch_vrows3', label)]
        return T.Object(coff(('.rdata', data, labels, refs)))

    def check(self, **options):
        proposal = dict(receivers=[6], tables=[self.table])
        return T.verify_dispatch(self.directory(**options), proposal, self.callback, self.directory(old=True))

    def test_existing_row_and_appended_callback(self):
        row = self.check()['boom_batch_vtable3']
        self.assertEqual((row['previous_rows'], row['receiver'], row['target']), (1, 6, 20))

    def test_previous_type_or_relocation_changed(self):
        for options in (dict(first=4), dict(existing='boom_m11')):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.check(**options)

    def test_reject_wrong_new_receiver_or_call(self):
        for options in (dict(receiver=7), dict(bridge='boom_m21')):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.check(**options)

    def test_header_and_row_address_must_agree(self):
        for options in (dict(label=32), dict(header=3), dict(row_offset=24)):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.check(**options)

    def test_reject_duplicated_table(self):
        review = dict(receivers=[6], tables=[self.table] * 2)
        with self.assertRaises(ValueError):
            T.verify_dispatch(self.directory(), review, self.callback, self.directory(old=True))

    def test_reject_omitted_callback(self):
        with self.assertRaises(ValueError):
            T.verify_dispatch(self.directory(), dict(receivers=[6], tables=[]), self.callback, self.directory(old=True))

    def test_metadata_ownership(self):
        units = {name: dict(object=name) for name in (Z.GLOBALS, Z.ROWS, Z.CLASSES, R.ENTRY, R.DISPATCH)}
        seen = Z.owners({'boom_m20': 'factory'}, self.check(), units)
        self.assertEqual(seen['boom_m20'], 'factory')
        self.assertEqual(seen['boom_batch_vrows3'], R.DISPATCH)
        self.assertEqual(seen['boom_selected_provider_root_spans'], R.ENTRY)
        with self.assertRaises(ValueError):
            Z.owners({'boom_batch_vrows3': 'factory'}, self.check(), units)


class DemandReceivers(unittest.TestCase):
    X = Z.B._load('boom-aot-demand-receivers')
    header = ('boom_batch_vtable3 DWORD 056445350h,1,1,0\n QWORD OFFSET boom_batch_vrows3,0\n'
              ' DWORD 13,0\nboom_batch_vrows3 LABEL BYTE\n')
    first = ' DWORD 3,0\n QWORD OFFSET boom_m10\n'
    rows = [dict(id=3, method=11, appended=[dict(receiver=6, target=20), dict(receiver=7, target=10)])]

    def project(self, source=None, rows=None):
        return self.X.project((source or self.header + self.first).encode('ascii'), rows or self.rows, {'boom_m10'})

    def test_append_existing_and_new_target_in_receiver_order(self):
        old, text, review, extra = self.project()
        self.assertEqual(extra, ['boom_m20'])
        self.assertEqual(old, self.header + self.first)
        self.assertEqual(text, 'EXTERN boom_m20:PROC\n' + self.header.replace(',1,1,0', ',1,3,0') + self.first
                         + ' DWORD 6,0\n QWORD OFFSET boom_m20\n DWORD 7,0\n QWORD OFFSET boom_m10\n')
        self.assertEqual((review[0]['old_rows'], review[0]['new_rows']), (1, 3))

    def test_reject_table_truncation_and_reused_receiver(self):
        for source in (self.header, self.header + self.first * 2, (self.header + self.first) * 2,
                       self.header.replace('vrows3,', 'vrows4,') + self.first):
            with self.assertRaises(ValueError):
                self.project(source)
        for cid in (3, 6):
            with self.assertRaises(ValueError):
                self.project(rows=[dict(id=3, appended=[dict(receiver=6, target=20), dict(receiver=cid, target=21)])])

    def test_verify_multiple_coff_rows_and_all_pointer_targets(self):
        review = self.project()[2]
        old = Dispatch.directory(old=True)
        header = pack('<4IQQ2I', 0x56445350, 1, 3, 0, 0, 0, 13, 0)
        block = header + b''.join(pack('<IIQ', cid, 0, 0) for cid in (3, 6, 7))
        refs = [(16, 'boom_batch_vrows3'), (48, 'boom_m10'), (64, 'boom_m20'), (80, 'boom_m10')]

        def verify(body, pointers):
            obj = T.Object(coff(('.rdata', body, [('boom_batch_vtable3', 0), ('boom_batch_vrows3', 40)], pointers)))
            return self.X.verify_rows(old, obj, review)

        self.assertEqual(set(verify(block, refs)), {3})
        for changed in (refs[:-1], refs[:-1] + [(80, 'boom_m11')], refs[:1] + [(48, 'boom_m23')] + refs[2:]):
            with self.assertRaises(ValueError):
                verify(block, changed)
        for pos in (40, 72, 76, 80):
            bad = bytearray(block)
            bad[pos] ^= 1
            with self.assertRaises(ValueError):
                verify(bytes(bad), refs)

    def test_local_row_label_requires_same_section_and_exact_address(self):
        header = pack('<4IQQ2I', 0x56445350, 1, 1, 0, 0, 0, 13, 0)
        rows = header + pack('<IIQ', 3, 0, 0)
        labels = [('boom_batch_vtable3', 0), ('boom_batch_vrows3', 40)]
        refs = [(16, 'boom_batch_vrows3'), (48, 'boom_m10')]
        blob = bytearray(coff(('.rdata', rows, labels, refs), ('.rdata', bytes(56), [], [])))
        symbol = int.from_bytes(blob[8:12], 'little') + 18
        blob[symbol + 16] = 3
        table = dict(id=3, old_rows=1)
        result = T.dispatch_prefixes(T.Object(bytes(blob)), [table], appended=False)
        self.assertEqual(set(result), {3})
        for offset, fmt, value in [(8, '<I', 32), (12, '<h', 2), (16, '<B', 6)]:
            bad = blob.copy()
            pack_into(fmt, bad, symbol + offset, value)
            with self.assertRaises(ValueError):
                T.dispatch_prefixes(T.Object(bytes(bad)), [table], appended=False)

    def test_replay_the_intermediate_storage_edit_before_adding_receivers(self):
        old = self.header + self.first
        combined = 'boom_s42_1 QWORD ?\n' + old
        step = R.DELTA.encode(R.DISPATCH, old, combined)
        owner = dict(object='installed')
        storage = dict(transition='step', unit=dict(role=R.DISPATCH, previous='installed', object='intermediate',
                       complete_COFF_equal=True, projected_sha256=step['result']['sha256']))
        with patch.object(self.X, 'read', return_value=step):
            source = dict(projected_digest=step['base'])
            descriptor, data = self.X.combine_storage(source, old.encode(), storage, owner)
            self.assertEqual((descriptor['object'], descriptor['installed']), ('intermediate', 'installed'))
            self.assertIn('boom_s42_1 QWORD ?\n', self.project(data.decode())[1])
            for mistake in (dict(previous='foreign'), dict(projected_sha256='wrong')):
                with patch.dict(storage['unit'], mistake), self.assertRaises(ValueError):
                    self.X.combine_storage(source, old.encode(), storage, owner)

    def test_overriding_default_requires_checked_concrete_entry(self):
        method = dict(name='test', descriptor='(Ljava/lang/Object;)Z', annotations=[])
        parent = dict(method, UID=50, access=0x401, holder=2)
        child = dict(method, UID=70, access=1, holder=3, Code_SHA256='code')
        resolver = SimpleNamespace(methods={50: parent, 70: child},
                                   types={2: dict(kind=2, ancestors=[]), 3: dict(kind=2, ancestors=[2])})
        record = dict(type=dict(ancestors=[1, 2, 3]), object_constructor=dict(class_id=1))
        proposal = dict(symbol_owners=dict(boom_m70='obj'), pack=dict(object='obj', procedures=['boom_m70', 'boom_m70_body']))
        forward = dict(method=70, class_id=3, code_sha256='code')
        uid, choice = self.X.inherited(record, parent, resolver, {}, proposal, forward)
        self.assertEqual((uid, choice['maximal']), (70, [70]))
        for wrong in (None, dict(forward, code_sha256='wrong'), dict(forward, method=50)):
            with self.assertRaises(ValueError):
                self.X.inherited(record, parent, resolver, {}, proposal, wrong)
        with patch.dict(proposal['symbol_owners'], boom_m70='other'), self.assertRaises(ValueError):
            self.X.inherited(record, parent, resolver, {}, proposal, forward)


class AutomaticSelection(unittest.TestCase):
    def test_incomplete_symbols_skip_metadata(self):
        for stage in ('unhandled_stop', 'factory_only', 'replayed', 'dispatch_paired', 'factory_paired'):
            with patch.object(F, 'analyze_methods', return_value=dict(status=stage)), \
                    patch.object(F.B, '_load') as load:
                self.assertEqual(F.analyze(None, None), dict(status=stage))
                load.assert_not_called()

    def test_low_disk_preserves_symbol_result(self):
        proposal = dict(status='symbols_verified', increment='checked', **F.B.FLAGS)
        with patch.object(F, 'analyze_methods', return_value=proposal), \
                patch.object(F.shutil, 'disk_usage', return_value=SimpleNamespace(free=(3 << 30) - 1)), \
                patch.object(F.B, '_load') as load:
            result = F.analyze(None, None)
            load.assert_not_called()
        self.assertEqual(result, dict(proposal, metadata_deferred='disk_space'))

    def test_proposal_requires_complete_metadata_and_stays_unlinked(self):
        proposal = dict(status='symbols_verified', increment=1, factory=2, methods=3, dispatch=4, **F.B.FLAGS)
        root = Path('scratch')
        with patch.object(F, 'analyze_methods', return_value=proposal), \
                patch.object(F.shutil, 'disk_usage', return_value=SimpleNamespace(free=3 << 30)), \
                patch.object(F.B, '_load') as load, patch.object(F, 'write', return_value='proof') as write:
            meta = load.return_value
            meta.R.prepare.return_value = 'registration'
            meta.assemble.return_value = 'objects'
            meta.bind_members.return_value = 'members'
            meta.bind_storage.return_value = 'storage'
            meta.bind_extension.return_value = 'extension'
            meta.verify.return_value = 'checked'
            result = F.analyze('observation', root)
            meta.R.prepare.assert_called_once_with(root / 'registration', 'observation', 1, 2, 3, 4)
            meta.assemble.assert_called_once_with(root / 'metadata', 'registration')
            meta.bind_members.assert_called_once_with(root / 'members', 'objects')
            meta.bind_storage.assert_called_once_with(root / 'storage', 'members')
            meta.bind_extension.assert_called_once_with(root / 'extension', 'storage')
            meta.verify.assert_called_once_with('objects', members='members', storage='storage', extension='extension')
            write.assert_called_once_with(root / 'metadata-checks.json', 'checked')
            self.assertEqual(result['status'], 'metadata_verified')
            self.assertFalse(any(result[k] for k in F.B.FLAGS))
            meta.verify.side_effect = ValueError('missing owner')
            with self.assertRaises(ValueError):
                F.analyze('observation', root)
            self.assertEqual(write.call_count, 1)
