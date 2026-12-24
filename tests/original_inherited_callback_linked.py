"""Retained virtual calls from a newly compiled callback."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'inherited_callback', Path(__file__).resolve().parents[1] / 'scripts/original-inherited-callback-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(1024)

    def virtual_section(self, start, size):
        return dict(flags=0x20000000 if start < 512 else 0)

    def at(self, start, size):
        return self.data[start:start + size]

    def relative(self, start, opcode, target):
        end = start + len(opcode)
        self.data[start:end] = opcode
        struct.pack_into('<i', self.data, end, target - end - 4)


class InheritedCallback(unittest.TestCase):
    def setUp(self):
        self.label = label = 'boom_batch_call_1_3_182'
        self.image = image = Image()
        self.symbols = {label: 160, 'boom_batch_virtual_invoke': 224, 'boom_batch_vtable7': 512,
                        'boom_batch_vconstraints_' + label: 640, 'boom_t2': 768,
                        'boom_m11': 288, 'boom_m12': 320}
        image.relative(128, b'\xe8', 160)
        image.relative(160, b'\x4c\x8d\x05', 512)
        image.relative(167, b'\x4c\x8d\x0d', 640)
        image.relative(174, b'\xe9', 224)
        struct.pack_into('<4I2Q2I', image.data, 512, 0x56445350, 1, 2, 0, image.base + 552, 0, 0, 0)
        struct.pack_into('<2IQ2IQ', image.data, 552, 2, 0, image.base + 288, 4, 0, image.base + 320)
        struct.pack_into('<2Q', image.data, 640, image.base + 768, image.base + 768)
        table = dict(id=7, resolved_method=11, array_target=None, array_error=0,
                     rows=[dict(receiver=2, target=11, error=0), dict(receiver=4, target=12, error=0)])
        self.before = dict(dispatch_rows_pruned=False, selected_dispatch_tables={'7': table},
                           unprovided_diagnostic_symbols=['boom_m11', 'boom_m12'], selected_methods={})
        self.after = deepcopy(self.before)
        self.after['unprovided_diagnostic_symbols'] = ['boom_m12']
        self.after['selected_dispatch_sites'] = {label: dict(
            label=label, opcode=182, constant=3, diagnostic=None, caller_class=1, caller_methods=[10],
            class_sha256='a', descriptor='()V', resolved_method=11, table=7,
            dispatch=dict(symbolic_owner=2, receiver_constraint=2, resolved_owner=3,
                          resolved_index=0, interface=False))}
        records = [dict(method_id=10, class_id=1, name='init', descriptor='(LMap;)V',
                        class_sha256='a', code_sha256='b'),
                   dict(method_id=11, class_id=3, name='set', descriptor='()V',
                        class_sha256='c', code_sha256='d')]
        self.after['selected_methods'] = {
            '10': dict(class_id=1, name='init', descriptor='(LMap;)V', source_sha256='a', code_sha256='b'),
            '11': dict(class_id=3, name='set', descriptor='()V', source_sha256='c', code_sha256='d')}
        pos = dict(caller=10, PC=4, site=label, table=7)
        self.request = dict(
            dispatch_rows_pruned=False, compiler_requests=records,
            virtual_sites=[dict(pos, table_selected=True, error_rows=[],
                                member=dict(name='set', descriptor='()V'),
                                inherited=dict(symbolic_owner=2, resolved_owner=3,
                                               resolved_index=0, resolved_method=11))],
            dispatch_sources=[dict(pos, UID=11, receivers=[2], status='request'),
                              dict(pos, UID=12, receivers=[4], status='retained')])
        self.calls = [dict(caller=10, PC=4, end_PC=7, label=label, opcode=182, constant=3,
                           call_RVA=128, adapter_RVA=160)]

    def verify(self):
        plan = M.project(self.request, self.before, self.after)
        return M.verify(self.image, self.symbols, plan, self.calls)

    def test_deferred_override_keeps_its_own_destination(self):
        result = self.verify()
        self.assertEqual(result['deferred'], [12])
        self.assertEqual(result['dispatch'], dict(sites=1, rows=2, tables=1))
        self.assertFalse(result['execution_inferred'])

    def test_multiple_offsets_reuse_one_adapter(self):
        self.request['virtual_sites'].append(dict(self.request['virtual_sites'][0], PC=9))
        self.request['dispatch_sources'] += [dict(row, PC=9) for row in self.request['dispatch_sources']]
        self.image.relative(136, b'\xe8', 160)
        self.calls.append(dict(self.calls[0], PC=9, end_PC=12, call_RVA=136))
        self.assertEqual(self.verify()['adapters']['calls'], 2)
        self.calls.pop()
        self.assertRaises(ValueError, self.verify)

    def test_existing_override_must_stay_selected(self):
        self.request['dispatch_sources'][1]['status'] = 'selected'
        for selection in self.before, self.after:
            selection['selected_methods']['12'] = dict(class_id=4, code_sha256='e')
            selection['unprovided_diagnostic_symbols'].remove('boom_m12')
        self.assertEqual(self.verify()['deferred'], [])
        self.after['selected_methods']['12']['code_sha256'] = 'f'
        self.assertRaises(ValueError, self.verify)

    def test_compiled_method_still_diagnostic(self):
        self.after['unprovided_diagnostic_symbols'].append('boom_m11')
        self.assertRaises(ValueError, self.verify)

    def test_diagnostic_removed_from_deferred_override(self):
        self.after['unprovided_diagnostic_symbols'].clear()
        self.assertRaises(ValueError, self.verify)

    def test_override_disappears_from_selection(self):
        self.after['selected_dispatch_tables']['7']['rows'].pop()
        self.assertRaises(ValueError, self.verify)

    def test_receiver_group_missing_or_duplicated(self):
        row = self.request['dispatch_sources'].pop()
        self.assertRaises(ValueError, self.verify)
        self.request['dispatch_sources'].extend([row, row])
        self.assertRaises(ValueError, self.verify)

    def test_changed_target_code(self):
        self.after['selected_methods']['11']['code_sha256'] = 'other'
        self.assertRaises(ValueError, self.verify)

    def test_wrong_override_address_in_linked_table(self):
        struct.pack_into('<Q', self.image.data, 576, self.image.base + 288)
        self.assertRaises(ValueError, self.verify)

    def test_call_targets_another_adapter(self):
        self.image.relative(128, b'\xe8', 224)
        self.assertRaises(ValueError, self.verify)

    def test_receiver_constraint_changed_in_image(self):
        struct.pack_into('<Q', self.image.data, 648, self.image.base + 800)
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
