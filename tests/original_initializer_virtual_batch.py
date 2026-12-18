"""Independent pre-Main failures at the same virtual call can share one replay batch."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts/original-initializer-virtual-batch.py'
spec = importlib.util.spec_from_file_location('initializer_virtual_batch', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InitializerVirtualBatch(unittest.TestCase):
    def lookup(self, loader, name):
        return self.files[name].cls if loader == 'bootstrap' else None

    def raw(self, cls):
        return self.files[cls['name']]

    def setUp(self):
        caller = ClassFile('Caller', 1, [(10, '<clinit>', '()V', 8, '01 b60001 b1')])
        api = ClassFile('API', 2, [(20, 'query', '()V', 1025, None)])
        first = ClassFile('First', 3, [(30, 'query', '()V', 1, 'b1')])
        second = ClassFile('Second', 4, [(40, 'query', '()V', 1, 'b1')])
        self.files = {f.name: f for f in (caller, api, first, second)}
        caller.refs[1] = dict(name='query', owner='API', descriptor='()V', interface=False)
        label = 'boom_batch_call_1_1_182'
        self.site = dict(label=label, constant=1, table=2, opcode=182, diagnostic=None,
                         caller_class=1, class_sha256=caller.cls['origin']['sha256'], caller_methods=[10],
                         dispatch=dict(symbolic_owner=2, resolved_owner=2, resolved_index=0, interface=False),
                         resolved_method=20, descriptor='()V')
        self.table = dict(id=2, diagnostic=None, interface=False, resolved_method=20,
                          rows=[dict(receiver=2, target=None, error=1), dict(receiver=3, target=30, error=0),
                                dict(receiver=4, target=40, error=0)])
        selected = {'10': caller.selection(0)}
        self.selection = dict(selected_methods=selected, dispatch_rows_pruned=False,
                              selected_dispatch_sites={label: self.site}, selected_dispatch_tables={'2': self.table})
        original, raw, code = M.VIRTUAL.CALLS._method(self, caller.cls, 0, selected)
        location = dict(original=original, operation=list(M.VIRTUAL.CALLS.IR.stream(code['bytes']))[1],
                        member=raw.member(1))
        self.stops = {}
        for i, provider in enumerate((first, second, first)):
            target = M.VIRTUAL.CALLS._method(self, provider.cls, 0, selected)[0]
            uid = target['UID']
            diag = dict(row=uid, DWORDs=[uid, 1, target['ClassID'], uid, 0, 0], canonical_symbol=f'boom_m{uid}')
            request = dict(target=target, rows=[uid], scopes=['main', 'first_process'], kind='bytecode')
            route = dict(verified=True, distinct=False, caller_inferred=False, execution=i,
                         main=uid, first_process=uid, requests=[request])
            failure = dict(class_id=1, UID=10, PC=1, kind=0xb001)
            self.stops[i] = dict(verified=True, before_main=True, next_is_original_Java_Code_gap=True,
                                 initial_failure=failure, failures=[failure], direct_caller_inferred=False,
                                 full_game_ready=False, diagnostic=diag, routing=route, target=target,
                                 actual_execution=i, actual_observation=i, actual_build='build', actual_PE='pe',
                                 class_failure_locations={'1': deepcopy(location)})

    def part(self, sources, selection, stop, *, max_methods):
        target = stop['target']
        root = dict(target, owner=target['Class'], loader=target['origin']['loader'])
        return dict(original_method_roots=[root], calls=[], dispatch_rows_pruned=False,
                    execution_inferred=False, deferred_UIDs=[], required_interface_tables=[],
                    pending_interface_targets=[])

    def prepare(self, limit=512):
        with patch.object(M.DIAG, 'prepare', side_effect=self.part):
            return M.prepare(self, self.selection, self.stops, max_methods=limit)

    def test_group_by_implementation_preserving_all_receipts(self):
        before = deepcopy(self.selection)
        plan = self.prepare()
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [30, 40])
        self.assertEqual([t['reports'] for t in plan['observed_targets']], [[0, 2], [1]])
        self.assertEqual(plan['executions'], [0, 1, 2])
        self.assertFalse(plan['execution_inferred'])
        self.assertEqual(self.selection, before)

    def test_reverse_order_retains_the_observed_first_target(self):
        self.stops = {i: self.stops[i] for i in (1, 2)}
        self.assertEqual([r['method_id'] for r in self.prepare()['compiler_requests']], [40, 30])

    def test_target_must_be_in_the_complete_table(self):
        self.table['rows'][2].update(target=None, error=1)
        self.assertRaises(ValueError, self.prepare)

    def test_different_build(self):
        self.stops[1]['actual_PE'] = 'changed'
        self.assertRaises(ValueError, self.prepare)

    def test_same_execution_cannot_corroborate_itself(self):
        self.stops[2]['actual_execution'] = self.stops[2]['routing']['execution'] = 0
        self.assertRaises(ValueError, self.prepare)

    def test_distinct_main_and_process_diagnostics(self):
        self.stops[1]['routing']['distinct'] = True
        self.assertRaises(ValueError, self.prepare)

    def test_disallow_pruned_receiver_table(self):
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.prepare)

    def test_budget_applies_to_union(self):
        self.assertRaises(ValueError, self.prepare, 1)

    def test_changed_original_call_bytecode(self):
        self.files['Caller'].bodies[0] = bytes.fromhex('01 b60002 b1')
        self.assertRaises(ValueError, self.prepare)

    def test_reject_different_failure_pc(self):
        self.stops[1]['initial_failure']['PC'] = 2
        self.assertRaises(ValueError, self.prepare)
