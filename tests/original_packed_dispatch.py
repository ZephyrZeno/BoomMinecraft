"""Keep both previously installed and newly assembled calls in the linked checks."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest


_spec = importlib.util.spec_from_file_location(
    'packed_dispatch', Path(__file__).resolve().parents[1] / 'scripts/original-packed-dispatch.py')
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)


class PackedDispatch(unittest.TestCase):
    def setUp(self):
        self.previous = dict(selected_dispatch_sites={}, selected_dispatch_tables={})
        self.additions = deepcopy(self.previous)
        self.new = 'boom_batch_call_4_9_182'
        self.old = 'boom_batch_call_4_7_185'
        bindings = []
        for label, op, cp, table, store in ((self.old, 185, 7, 21, self.previous),
                                            (self.new, 182, 9, 35, self.additions)):
            identity = dict(caller_class=4, opcode=op, constant=cp, descriptor='()V', resolved_method=40 + cp,
                            dispatch=dict(interface=op == 185, symbolic_owner=5, receiver_constraint=5))
            bindings.append(dict(identity, label=label, caller_method=10, kind='virtual_dispatch'))
            store['selected_dispatch_sites'][label] = dict(identity, label=label, table=table, diagnostic=None,
                                                          caller_methods=[10, 20], class_sha256='a' * 64)
            store['selected_dispatch_tables'][str(table)] = dict(
                id=table, resolved_method=40 + cp, interface=op == 185, diagnostic=None,
                rows=[dict(receiver=5, target=40 + cp, error=0)])
        # Each invoke has its receiver on the stack. The interface call repeats after the virtual call.
        code = bytes.fromhex('2a b900070100 2a b60009 2a b900070100 b1')
        self.methods = [dict(UID=10, Class=4, Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                             Class_SHA256='a' * 64, emitted_PCs=[0, 1, 6, 7, 10, 11, 16],
                             bindings=[*bindings, deepcopy(bindings[0])])]
        self.selection = deepcopy({k: {**v, **self.additions[k]} for k, v in self.previous.items()})
        self.positions = [dict(caller=10, PC=7, end_PC=10, opcode=182, label=self.new)]

    def plan(self):
        return D.plan(self.methods, self.previous, self.selection, self.additions, self.positions)

    def test_repeated_reused_calls_survive(self):
        result = self.plan()
        self.assertEqual((result['new_calls'], result['reused_calls']), (1, 2))
        self.assertEqual([p['PC'] for p in result['positions']], [1, 7, 11])
        self.assertEqual(set(result['tables']), {'21', '35'})

    def test_all_entries_can_be_reused(self):
        self.previous = deepcopy(self.selection)
        self.additions = {}
        self.positions.clear()
        result = self.plan()
        self.assertEqual((result['new_calls'], result['reused_calls']), (0, 3))

    def test_new_adapter_position_disagrees(self):
        self.positions[0]['PC'] = 1
        self.assertRaisesRegex(ValueError, 'adapter position', self.plan)

    def test_missed_existing_binding(self):
        self.methods[0]['bindings'].pop()
        self.assertRaisesRegex(ValueError, 'matching binding', self.plan)

    def test_partial_code_is_not_full_coverage(self):
        self.methods[0]['emitted_PCs'].pop()
        self.assertRaisesRegex(ValueError, 'Complete method', self.plan)

    def test_changed_retained_receiver(self):
        self.selection['selected_dispatch_tables']['21']['rows'][0]['target'] = 123
        self.assertRaisesRegex(ValueError, 'table identity', self.plan)

    def test_old_entry_is_not_a_new_site(self):
        self.additions['selected_dispatch_sites'][self.old] = self.previous['selected_dispatch_sites'][self.old]
        self.assertRaisesRegex(ValueError, 'New adapter set', self.plan)

    def test_extra_table(self):
        self.additions['selected_dispatch_tables']['56'] = self.previous['selected_dispatch_tables']['21']
        self.assertRaisesRegex(ValueError, 'Unreferenced', self.plan)

    def test_wrong_class_in_both_selections(self):
        for data in (self.previous, self.selection):
            data['selected_dispatch_sites'][self.old]['class_sha256'] = 'b' * 64
        self.assertRaisesRegex(ValueError, 'Unqualified', self.plan)


if __name__ == '__main__':
    unittest.main()
