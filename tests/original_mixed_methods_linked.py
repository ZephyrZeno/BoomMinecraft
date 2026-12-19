"""Coverage of mixed entry batches, including static helpers and leaf methods."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location(
    'mixed_methods', Path(__file__).resolve().parents[1] / 'scripts/original-mixed-methods-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def method(uid, name, access, code, pcs):
    return dict(UID=uid, Class=7, name=name, descriptor='()V', access=access, Class_SHA256='a' * 64,
                Code_hex=code, Code_SHA256=sha256(bytes.fromhex(code)).hexdigest(), emitted_PCs=pcs,
                original_handlers=[])


class MixedMethods(unittest.TestCase):
    def setUp(self):
        self.methods = [
            method(1, 'write', 1, 'b800032ab900050100b1', [0, 3, 4, 9]),
            method(2, 'helper', 8, 'b1', [0]),
            method(3, '<init>', 1, '2ab70002b1', [0, 1, 4]),
        ]
        self.plans = {
            '1': [dict(caller=1, PC=0, end_PC=3, constant=3, opcode=184, label='boom_m2',
                       kind='original-code', target=2, defining_class=7,
                       member=dict(name='helper', descriptor='()V')),
                  dict(caller=1, PC=4, end_PC=9, constant=5, opcode=185, label='boom_batch_call_7_5_185',
                       kind='interface-dispatch')],
            '2': [],
            '3': [dict(caller=3, PC=1, end_PC=4, constant=2, opcode=183, label='boom_m9',
                       kind='selected', target=9)],
        }
        self.selected = {str(m['UID']): dict(class_id=m['Class'], name=m['name'], descriptor=m['descriptor'],
                                              code_sha256=m['Code_SHA256'], source_sha256=m['Class_SHA256'])
                         for m in self.methods}
        self.ctor = dict(owner=7, method=3, available=True, target_emitted=True, modifiers=1,
                         descriptor='()V', code_sha256=self.methods[2]['Code_SHA256'], source_sha256='a' * 64)
        self.constructors = dict(sites=[dict(index=0, row=self.ctor)])

    def check(self):
        return M.check_source(self.methods, self.plans, self.selected, self.constructors)

    def test_mixed_entries(self):
        self.assertEqual(self.check(), dict(ordinary=[1, 2], constructors=[3], leaves=[2]))

    def test_missing_leaf(self):
        del self.plans['2']
        self.assertRaises(ValueError, self.check)

    def test_duplicate_uid(self):
        self.methods.append(self.methods[0])
        self.assertRaises(ValueError, self.check)

    def test_changed_code(self):
        self.methods[1]['Code_hex'] = '00b1'
        self.assertRaises(ValueError, self.check)

    def test_incomplete_trace(self):
        self.methods[0]['emitted_PCs'].remove(3)
        self.assertRaises(ValueError, self.check)

    def test_missing_call(self):
        self.plans['1'].pop()
        self.assertRaises(ValueError, self.check)

    def test_extra_leaf_call(self):
        self.plans['2'].append(self.plans['1'][0])
        self.assertRaises(ValueError, self.check)

    def test_changed_pool_entry(self):
        self.plans['1'][1]['constant'] = 4
        self.assertRaises(ValueError, self.check)

    def test_wrong_dispatch_site(self):
        self.plans['1'][1]['label'] = 'boom_batch_call_8_5_185'
        self.assertRaises(ValueError, self.check)

    def test_static_target_marked_instance(self):
        self.methods[1]['access'] = 0
        self.assertRaises(ValueError, self.check)

    def test_wrong_direct_entry(self):
        self.plans['1'][0]['label'] = 'boom_m2_body'
        self.assertRaises(ValueError, self.check)

    def test_changed_defining_class(self):
        self.plans['1'][0]['defining_class'] = 8
        self.assertRaises(ValueError, self.check)

    def test_external_target_inside_batch(self):
        self.plans['3'][0]['kind'] = 'original-code'
        self.assertRaises(ValueError, self.check)

    def test_constructor_missing(self):
        self.constructors['sites'].clear()
        self.assertRaises(ValueError, self.check)

    def test_constructor_duplicate(self):
        self.constructors['sites'] *= 2
        self.assertRaises(ValueError, self.check)

    def test_constructor_pending(self):
        self.ctor['target_emitted'] = False
        self.assertRaises(ValueError, self.check)

    def test_changed_constructor_code(self):
        self.ctor['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.check)

    def test_static_constructor(self):
        self.methods[2]['access'] = self.ctor['modifiers'] = 8
        self.assertRaises(ValueError, self.check)

    def test_unchecked_exception_range(self):
        self.methods[0]['original_handlers'] = [dict(start=0, end=9, target=9)]
        self.assertRaises(ValueError, self.check)

    def test_abstract_leaf(self):
        self.methods[1]['access'] |= 0x400
        self.assertRaises(ValueError, self.check)


class DirectBinding(unittest.TestCase):
    def setUp(self):
        self.methods = [method(1, 'run', 1, 'b80003b1', [0, 3]), method(2, 'helper', 8, 'b1', [0])]
        self.plans = {'1': [dict(opcode=184, kind='original-code', target=2)], '2': []}
        self.changes = dict(selected_dispatch_sites={}, selected_dispatch_tables={}, selected_dispatch_data_sha256={})
        site = dict(label='boom_batch_call_5_3_182', table=4, caller_methods=[8], descriptor='()V',
                    opcode=182, constant=3)
        table = dict(id=4, rows=[dict(receiver=7, target=1, error=0),
                                 dict(receiver=9, target=1, error=0),
                                 dict(receiver=12, target=11, error=0)])
        invoke = dict(caller=8, PC=23, end_PC=26, label=site['label'], opcode=182, constant=3,
                      member=dict(name='run', descriptor='()V'))
        self.paths = dict(sites={site['label']: site.copy()}, tables={'4': table.copy()})
        self.binding = dict(verified=True, position=dict(UID=8, PC=23), invoke=invoke, table=table,
                            site=site, pending_diagnostic='boom_m1', possible_receivers=[7, 9],
                            linked_new_body=False, execution_inferred=False)

    def bind(self):
        return M.direct_binding(self.methods, self.plans, self.changes, self.paths, self.binding, 1)

    def test_retain_full_table_and_prior_call(self):
        result = self.bind()
        self.assertEqual(result['runtime_table'], self.paths['tables']['4'])
        self.assertEqual(result['linked_invoke'], self.binding['invoke'])
        self.assertEqual(len(result['runtime_table']['rows']), 3)

    def test_reused_constructor_and_repeated_helper(self):
        self.plans['1'].append(dict(opcode=183, kind='selected', target=17))
        self.plans['1'].append(self.plans['1'][0].copy())
        self.assertTrue(self.bind()['verified'])

    def test_unrelated_table_row_changed(self):
        self.paths['tables']['4']['rows'] = self.binding['table']['rows'][:2]
        self.assertRaises(ValueError, self.bind)

    def test_changed_receiver_set(self):
        self.binding['possible_receivers'].pop()
        self.assertRaises(ValueError, self.bind)

    def test_different_pending_method(self):
        self.binding['pending_diagnostic'] = 'boom_m2'
        self.assertRaises(ValueError, self.bind)

    def test_wrong_failing_instruction(self):
        self.binding['position']['PC'] = 17
        self.assertRaises(ValueError, self.bind)

    def test_changed_method_name(self):
        self.binding['invoke']['member']['name'] = 'other'
        self.assertRaises(ValueError, self.bind)

    def test_dispatch_to_static(self):
        self.methods[0]['access'] |= 8
        self.assertRaises(ValueError, self.bind)

    def test_unreachable_recursive_helper(self):
        self.plans['2'] = self.plans['1']
        self.plans['1'] = []
        self.assertRaises(ValueError, self.bind)

    def test_unverified_new_dispatch_data(self):
        self.changes['selected_dispatch_data_sha256']['adapter'] = 'a' * 64
        self.assertRaises(ValueError, self.bind)

    def test_unverified_outgoing_call(self):
        self.plans['2'].append(dict(opcode=185, kind='interface-dispatch'))
        self.assertRaises(ValueError, self.bind)

    def test_already_linked_target(self):
        self.binding['linked_new_body'] = True
        self.assertRaises(ValueError, self.bind)
