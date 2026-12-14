"""Regression cases for combined incoming and outgoing Java dispatch paths."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'original_paths', Path(__file__).resolve().parents[1] / 'scripts/original-call-path-linked.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


class CallPath(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_8_6_182'
        self.iface = 'boom_batch_call_8_3_185'
        table = dict(id=24, resolved_method=30, interface=False, diagnostic=None, array_target=None,
                     rows=[dict(receiver=8, target=30, error=0), dict(receiver=9, target=31, error=0)])
        site = dict(label=self.label, caller_class=8, caller_methods=[30, 32], class_sha256='a',
                    opcode=182, table=24, resolved_method=30, diagnostic=None,
                    dispatch=dict(symbolic_owner=8, receiver_constraint=8, interface=False))
        self.selection = dict(
            dispatch_rows_pruned=False,
            selected_methods={'30': dict(class_id=8, code_sha256='b', source_sha256='a')},
            selected_dispatch_sites={self.label: site,
                                     self.iface: dict(site, label=self.iface, table=25, opcode=185,
                                                      caller_methods=[30], dispatch=dict(
                                                          symbolic_owner=4, receiver_constraint=4, interface=True))},
            selected_dispatch_tables={'24': table, '25': dict(table, id=25, interface=True, array_target=46)})
        self.incoming = dict(execution_inferred=False, tables={'24': deepcopy(table)},
                             sites={self.label: deepcopy(site)},
                             selected_calls=[dict(UID=30, label=self.label, PCs=[6, 15], Code_SHA256='b')],
                             unselected_calls=[dict(UID=32, label=self.label, PCs=[6], Code_SHA256='c')])
        self.outgoing = [dict(caller=30, label=self.iface, table=25, PC=0, end_PC=5),
                         dict(caller=30, label=self.label, table=24, PC=6, end_PC=9),
                         dict(caller=30, label=self.label, table=24, PC=15, end_PC=18)]

    def plan(self):
        return P.project(self.selection, self.incoming, self.outgoing)

    def test_overlap_keeps_each_location_once(self):
        before = deepcopy((self.selection, self.incoming, self.outgoing))
        plan = self.plan()
        self.assertEqual([(r['PC'], r['incoming'], r['outgoing']) for r in plan['calls']],
                         [(0, False, True), (6, True, True), (15, True, True)])
        self.assertEqual(len(plan['tables']), 2)
        self.assertTrue({'boom_m30_body', 'boom_m31', 'boom_m46', 'boom_t4'} <= set(plan['symbols']))
        self.assertNotIn('boom_m32_body', plan['symbols'])
        self.assertFalse(plan['execution_inferred'])
        self.assertEqual(before, (self.selection, self.incoming, self.outgoing))

    def test_incoming_only(self):
        self.outgoing.clear()
        plan = self.plan()
        self.assertEqual([r['PC'] for r in plan['calls']], [6, 15])
        self.assertEqual(list(plan['tables']), ['24'])

    def test_changed_incoming_code(self):
        self.incoming['selected_calls'][0]['Code_SHA256'] = 'wrong'
        self.assertRaises(ValueError, self.plan)

    def test_missing_unselected_declaration(self):
        self.incoming['unselected_calls'].clear()
        self.assertRaises(ValueError, self.plan)

    def test_wrong_selection_and_size(self):
        for key, value in [('end_PC', 3), ('table', 24), ('PC', -1)]:
            with self.subTest(key=key), patch.dict(self.outgoing[0], {key: value}):
                self.assertRaises(ValueError, self.plan)
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.plan)

    def test_two_targets_at_same_position(self):
        self.outgoing[0].update(PC=6, end_PC=11)
        self.assertRaises(ValueError, self.plan)

    def test_caller_repeated_on_one_side(self):
        self.incoming['selected_calls'][0]['PCs'].append(6)
        self.assertRaises(ValueError, self.plan)

    def test_missing_receiver(self):
        self.incoming['tables']['24']['rows'].pop()
        self.assertRaises(ValueError, self.plan)

    def test_batch_frame_coverage(self):
        plan = self.plan()
        symbols = dict.fromkeys(plan['symbols'], 2048)
        image = SimpleNamespace(frames=[(2048, 4000, 0), (4000, 4500, 0)])
        linked = [dict(row, call_RVA=2100 + row['PC']) for row in plan['calls']]
        changed = deepcopy(linked)
        changed[0]['call_RVA'] += 1
        with patch.object(P.TABLES, 'verify_linked'), patch.object(P.BRIDGES, 'verify'), \
                patch.object(P.CALLS, 'verify', side_effect=[linked, changed]) as calls:
            self.assertRaises(ValueError, P.verify, image, symbols, plan, {})
        self.assertEqual(calls.call_args_list[0].args[2]['runtime_functions'], image.frames[:1])


if __name__ == '__main__':
    unittest.main()
