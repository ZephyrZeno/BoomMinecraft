"""Check combined Java replay with overlapping main/worker dependencies."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

import original_entry_stop_routing as stops
import original_invocation_batch as invocation


spec = importlib.util.spec_from_file_location(
    'test_routed_methods', Path(__file__).resolve().parents[1]/'scripts/original-routed-method-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class RoutedMethods(unittest.TestCase):
    def setUp(self):
        self.f = invocation.InvocationBatch()
        self.f.setUp()
        self.routes = stops.StopRouting()
        self.routes.setUp()
        self.set_target(78, 'Impl', 0)
        self.set_target(44, 'Recursive', 1)

    def set_target(self, row, cls, slot):
        f = self.f
        target = M.B._method(f, f.files[cls].cls, slot, f.selection['selected_methods'])[0]
        diag = dict(row=row, DWORDs=[row, 1, target['ClassID'], target['UID'], 0, 0],
                    canonical_symbol=f"boom_m{target['UID']}")
        self.routes.sources[row].update(diagnostic=diag, target=target, next_is_original_Java_Code_gap=True)

    def plan(self, limit=16):
        f, r = self.f, self.routes
        with patch.object(M.Q.V.I, '_cache', return_value=f.cache), patch.object(
                M.I.V.I, '_cache', return_value=f.cache):
            return M.discover(f, f.selection, r.report, r.obs, r.sources, max_methods=limit)

    def test_combined_dependencies(self):
        before = deepcopy(self.f.selection)
        plan = self.plan()
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [2, 5, 4])
        self.assertEqual(plan['additional_interface_ids'], [4])
        self.assertEqual(plan['direct_method_ids'], [2, 5])
        self.assertFalse(plan['dispatch_rows_pruned'])
        self.assertEqual(before, self.f.selection)
        self.assertFalse(plan['compiled'] or plan['executed'])
        self.assertEqual(plan['interface_sites'][0]['error_rows'], [dict(receiver=8, target=None, error=13)])
        cases = {x['UID']: x for x in plan['dispatch_sources']}
        self.assertEqual(cases[4]['receivers'], [4, 7])
        self.assertEqual(cases[6]['status'], 'native')
        self.assertEqual(cases[7]['status'], 'selected')

    def test_recursive_implementation_is_already_a_root(self):
        self.set_target(44, 'Recursive', 0)
        plan = self.plan()
        self.assertFalse(plan['additional_interface_ids'])
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [2, 4, 5])
        self.assertEqual(len(plan['interface_sites']), 2)

    def test_merge_same_uid(self):
        self.set_target(44, 'Impl', 0)
        plan = self.plan()
        self.assertEqual(plan['route']['requests'][0]['scopes'], ['main', 'first_process'])
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [2, 4, 5])

    def test_separate_native_request(self):
        self.routes.setUp()
        self.set_target(44, 'Impl', 0)
        plan = self.plan()
        self.assertEqual(plan['native_requests'][0]['rows'], [78])
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [2, 4, 5])

    def test_stale_stop(self):
        self.routes.sources[44]['actual_execution'] = 'other'
        self.assertRaises(ValueError, self.plan)

    def test_combined_limit(self):
        self.assertRaises(ValueError, self.plan, 2)

    def test_changed_receiver(self):
        self.f.tables[3]['rows'].pop()
        self.assertRaises(ValueError, self.plan)

    def test_pruning(self):
        self.f.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.plan)


if __name__ == '__main__':
    unittest.main()
