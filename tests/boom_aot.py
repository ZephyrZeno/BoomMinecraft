"""BoomAOT build-time adapter, cache, diagnostic and x64 image checks."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest
from unittest.mock import patch


spec = spec_from_file_location('boom_batch_test', Path(__file__).resolve().parents[1] / 'scripts/original-server-batch.py')
B = module_from_spec(spec)
spec.loader.exec_module(B)
R = B._load('boom-aot-runtime')
L = B._load('boom-aot-link')


class Dispatch(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_7_42_185'
        self.request = dict(class_id=7, method_id=12, class_sha256='a' * 64)
        fields = dict(caller_class=7, label=self.label, constant=42, opcode=185,
                      descriptor='()I', resolved_method=65,
                      dispatch=dict(receiver_constraint=5, symbolic_owner=4, resolved_owner=2,
                                    resolved_index=3, interface=True))
        self.call = dict(deepcopy(fields), kind='virtual_dispatch', caller_method=12, implemented=False)
        self.site = dict(fields, class_sha256=self.request['class_sha256'], caller_methods=[11, 12],
                         diagnostic=None, table=2)
        self.table = dict(id=2, diagnostic=None, resolved_method=65, interface=True, array_target=80,
                          rows=[dict(target=81, error=0), dict(target=None, error=1)])
        self.selection = dict(selected_dispatch_sites={self.label: self.site},
                              selected_dispatch_tables={'2': self.table},
                              selected_function_sha256={self.label: 'b' * 64},
                              selected_dispatch_data_sha256={'boom_batch_vtable2': 'a' * 64,
                                                             'boom_batch_vconstraints_' + self.label: 'c' * 64})

    def adapter(self):
        return B.dispatch_adapter(self.call, self.request, self.selection)

    def test_exact_site_includes_array_and_receiver_targets(self):
        evidence = self.adapter()
        self.assertEqual(evidence['symbols'], [self.label, 'boom_batch_vtable2',
                                              'boom_batch_vconstraints_' + self.label, 'boom_m80', 'boom_m81'])
        self.assertTrue(B.bindings_ready(dict(bindings=[self.call]), [evidence]))

    def test_reject_changed_site_identity(self):
        for key, value in (('caller_class', 5), ('descriptor', '()J'), ('caller_method', 14),
                           ('resolved_method', 64), ('constant', 40), ('opcode', 182), ('implemented', True)):
            with self.subTest(key=key), patch.dict(self.call, {key: value}):
                self.assertIsNone(self.adapter())

    def test_reject_changed_class_or_caller_list(self):
        for key, value in (('class_sha256', 'b' * 64), ('caller_methods', [11]), ('caller_methods', [12, 12])):
            with self.subTest(key=key), patch.dict(self.site, {key: value}):
                self.assertIsNone(self.adapter())

    def test_reject_wrong_receiver_constraint(self):
        self.call['dispatch']['receiver_constraint'] = 10
        self.assertIsNone(self.adapter())

    def test_reject_diagnostic_or_unproven_table(self):
        for field, value in (('diagnostic', 'pending'), ('interface', False), ('id', 51), ('rows', []),
                             ('rows', [dict(target=None, error=0)])):
            with self.subTest(field=field), patch.dict(self.table, {field: value}):
                self.assertIsNone(self.adapter())
        self.selection['selected_dispatch_data_sha256'].clear()
        self.assertIsNone(self.adapter())

    def test_no_partial_admission_of_mixed_bindings(self):
        row = dict(selected=False, calls=[self.call], request=self.request,
                   imports={self.label}, bindings={self.label: 'virtual_dispatch'})
        self.assertIn(12, B.find_adapters({12: row}, self.selection))
        row['bindings']['different'] = 'lambda_factory'
        self.assertFalse(B.find_adapters({12: row}, self.selection))

    def test_fresh_binding_mismatch_blocks_callers(self):
        methods = [dict(UID=i, bindings=[], deferred_types=[], original_handlers=[]) for i in (12, 13)]
        methods[0]['bindings'] = [dict(self.call, constant=43)]
        units = [dict(UID=12, exports=['boom_m12'], imports=[self.label]),
                 dict(UID=13, exports=['boom_m13'], imports=['boom_m12'])]
        kept, blocked = B.filter_units(dict(original_methods=methods), units, {self.label}, set(),
                                       {12: dict(adapters=[self.adapter()]), 13: {}})
        self.assertEqual((kept, [item['blocked_by'] for item in blocked]), (set(), [12, 12]))


class PackCache(unittest.TestCase):
    def setUp(self):
        self.sources = {k: k for k in ('coverage', 'pe', 'image', 'selection', 'batch', 'catalog', 'jar',
                                       'source_units', 'input_fingerprint', 'ir_identity')}
        self.context = (self.sources, [], {}, {7: set(), 8: {7}}, {}, {}, [[7], [8]], {}, {'boom_lib'}, {'boom_m7'})
        self.pack = dict(inventory='prior', inputs=['compiler'], failed=[], blocked=[], requested=[7], packed=[7],
                         retire=['boom_m7'], pack=dict(exports=['boom_m7', 'boom_m7_body'], imports=['boom_lib']))
        self.files = dict(result=dict(verified=True, tool='BoomAOT', linked=True, development_only=True,
                                      translation='cache'),
                          cache=dict(verified=True, batches=['pack'], inventory='new', **B.FLAGS),
                          new=self.sources, prior=dict(self.sources), pack=self.pack)

    def reuse(self):
        with patch.object(B, 'read', side_effect=self.files.__getitem__):
            return B.reuse_packs('result', self.context, ['compiler'])

    def test_reuse_from_linked_receipt_only_selects_raw_packs(self):
        self.assertEqual(self.reuse(), ([[8]], ['pack'], {'boom_m7', 'boom_m7_body'}))

    def test_stale_embedded_inventory(self):
        self.files['prior']['image'] = 'different'
        with self.assertRaises(ValueError):
            self.reuse()

    def test_compiler_and_stop_identity_must_match(self):
        for key, value in (('inputs', ['changed']), ('retire', []), ('requested', [7, 7]), ('blocked', [7])):
            with self.subTest(key=key), patch.dict(self.pack, {key: value}), self.assertRaises(ValueError):
                self.reuse()

    def test_cached_caller_without_required_method(self):
        self.context[3][7].add(8)
        with self.assertRaises(ValueError):
            self.reuse()

    def test_repeated_cached_group(self):
        self.files['cache']['batches'].append('pack')
        with self.assertRaises(ValueError):
            self.reuse()


class Retirement(unittest.TestCase):
    def setUp(self):
        self.methods = {7: dict(name='<init>', Class=2, declared_slot=3, descriptor='()V', access=1,
                                Class_SHA256='a', Code_SHA256='b')}
        self.model = dict(rows=[dict(symbol='boom_m7', UID=7, Class=2, slot=3, descriptor='()V',
                                     original_Class_SHA256='a', original_Code_SHA256='b')])

    def test_constructor_owned_by_generic_diagnostic(self):
        R.confirm_retirement(R.ORDINARY, {'boom_m7'}, self.methods, None)

    def test_constructor_owned_by_typed_diagnostic(self):
        R.confirm_retirement(R.CTOR, {'boom_m7'}, self.methods, self.model)
        self.model['rows'][0]['original_Code_SHA256'] = 'c'
        with self.assertRaises(ValueError):
            R.confirm_retirement(R.CTOR, {'boom_m7'}, self.methods, self.model)

    def test_wrong_slot_or_static_constructor(self):
        for key, value in (('declared_slot', 8), ('name', 'method'), ('access', 8), ('descriptor', '()I')):
            with self.subTest(key=key), patch.dict(self.methods[7], {key: value}), self.assertRaises(ValueError):
                R.confirm_retirement(R.CTOR, {'boom_m7'}, self.methods, self.model)

    def test_do_not_retire_an_unowned_body(self):
        with self.assertRaises(ValueError):
            R.confirm_retirement(R.ORDINARY, {'boom_m7_body'}, self.methods, None)

    def test_only_requested_stub_removed(self):
        def stub(n):
            return (f'PUBLIC boom_m{n}\nboom_m{n} PROC\n lea rdx,boom_diagnostic_row{n}\n'
                    f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m{n} ENDP\n')
        before = stub(7) + stub(8)
        after, proof = R.retire_bank(R.ORDINARY, before, {'boom_m7'})
        self.assertEqual((after, proof['removed']), (stub(8), ['boom_m7']))
        with self.assertRaises(ValueError):
            R.retire_bank(R.ORDINARY, before, {'boom_m9'})


class Image(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_7_42_185'
        self.data = b'\xe8' + bytes(4)
        self.reloc = (1, 4, '', (self.label, 0, 0, 0, 2))

    def test_reconstruct_rel32(self):
        code, calls = L.relocated_code(self.data, [self.reloc], 100, {self.label: 80}, {})
        self.assertEqual(code, b'\xe8' + struct.pack('<i', -25))
        self.assertEqual(calls, [(100, self.label)])

    def test_reject_inexact_calls(self):
        for data in (b'\xe9' + bytes(4), b'\xe8\x01' + bytes(3), self.data[:-1]):
            with self.subTest(data=data), self.assertRaises(ValueError):
                L.relocated_code(data, [self.reloc], 100, {self.label: 80}, {})

    def test_reject_overlaps_and_far_target(self):
        for refs, target in (([self.reloc] * 2, 80), ([self.reloc], 1 << 33)):
            with self.assertRaises(ValueError):
                L.relocated_code(self.data, refs, 100, {self.label: target}, {})

    def test_private_symbol_cannot_replace_public_target(self):
        line = b' 0001:00000020 boom_m7 0000000140003020 f\n'
        with self.assertRaises(ValueError):
            L.map_addresses([line, line], 2, {'boom_m7'})
        self.assertEqual(L.map_addresses([line, line], 1, {'boom_m7'}), {'boom_m7': 0x140003020})
        with self.assertRaises(ValueError):
            L.map_addresses([line, line.replace(b'm7', b'm8')], 1, {'boom_m8'})

    def test_guarded_owners_must_include_both_symbols(self):
        unit = dict(raw_object='raw.obj', object='guarded.obj', exports=['boom_m7'])
        plan = dict(protected_units=[unit])
        selection = dict(additions=dict(selected_methods={'7': {}}))
        with self.assertRaises(ValueError):
            L.owners_for(plan, selection)
        unit['exports'].append('boom_m7_body')
        self.assertEqual(len(L.owners_for(plan, selection)), 2)
        plan['protected_units'].append(unit)
        with self.assertRaises(ValueError):
            L.owners_for(plan, selection)

    def image(self):
        data = bytearray(0x500)
        data[:2] = b'MZ'
        struct.pack_into('<I', data, 60, 64)
        struct.pack_into('<4sHH', data, 64, b'PE\0\0', 0x8664, 1)
        struct.pack_into('<HHH', data, 84, 240, 0, 0x20b)
        struct.pack_into('<I', data, 104, 0x1000)
        struct.pack_into('<Q', data, 112, 0x140000000)
        struct.pack_into('<I', data, 196, 16)
        struct.pack_into('<II', data, 224, 0x1100, 24)
        struct.pack_into('<4I12xI', data, 336, 0x300, 0x1000, 0x300, 0x200, 0x60000020)
        struct.pack_into('<6I', data, 0x300, 0x1020, 0x1030, 0x1140, 0x1050, 0x1060, 0x1144)
        data[0x340] = data[0x344] = 1
        names = dict(boom_process_entry=0x140001000, boom_java_check_deep_stack=0x140001010,
                     boom_m7=0x14000101a, boom_m7_body=0x140001020, boom_m8_body=0x140001050)
        return data, names

    def test_new_and_retained_unwind_frames(self):
        data, names = self.image()
        frames, _ = L.check_frames(data, names, ['7'], [8])
        self.assertEqual(set(frames), {'7', '8'})

    def test_reject_missing_unwind_or_wrong_entry(self):
        for name in ('boom_process_entry', 'boom_m7_body', 'boom_m8_body'):
            data, names = self.image()
            names[name] += 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                L.check_frames(data, names, ['7'], [8])

    def test_reject_non_executable_or_invalid_unwind(self):
        for offset in (367, 0x340):
            data, names = self.image()
            data[offset] = 0
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                L.check_frames(data, names, ['7'], [8])


if __name__ == '__main__':
    unittest.main()
