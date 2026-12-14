"""Validate new dispatch dependencies against the original class and receiver cache."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

import original_invocation_batch as invocation


spec = importlib.util.spec_from_file_location(
    'test_dispatch_closure', Path(__file__).resolve().parents[1]/'scripts/original-new-dispatch-closure.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ReceiverClosure(unittest.TestCase):
    def setUp(self):
        f = self.f = invocation.InvocationBatch()
        f.setUp()
        del f.selection['selected_dispatch_tables']['3']
        self.changes = dict(selected_dispatch_sites={f.inner: deepcopy(f.sites[f.inner])},
                            selected_dispatch_tables={'3': deepcopy(f.tables[3])})
        f.selection['selected_runtime_provider_natives'] = {'6': {}}
        self.initial = M.B.discover(f, f.selection, f.stop)
        self.delta = dict(verified_unchanged_prefix_and_explicit_additions=True, new_method_ids=[2],
                          source_map_additions=self.changes)

    def expand(self, pending=('boom_m4',), limit=8):
        f = self.f
        with patch.object(M.R.Q.V.I, '_cache', return_value=f.cache):
            return M.expand(f, f.selection, self.initial, self.delta, pending, max_methods=limit)

    def test_shared_receivers_and_direct_dependencies(self):
        before = deepcopy(self.changes)
        plan = self.expand()
        self.assertEqual(plan['additional_targets'], [
            dict(UID=4, rows=[dict(table=3, receiver=4), dict(table=3, receiver=7)])])
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [2, 4, 5])
        self.assertEqual(before, self.changes)
        self.assertFalse(plan['dispatch_rows_pruned'] or plan['actual_graph_installed'])

    def test_wrong_raw_dispatch(self):
        self.changes['selected_dispatch_tables']['3']['rows'].pop()
        self.assertRaises(ValueError, self.expand)

    def test_wrong_caller(self):
        self.changes['selected_dispatch_sites'][self.f.inner]['caller_methods'] = [4]
        self.assertRaises(ValueError, self.expand)

    def test_unexplained_lazy_targets(self):
        for names in ([], ['boom_m5'], ['boom_m4', 'boom_m4'], ['boom_m4', 'boom_m6']):
            self.assertRaises(ValueError, self.expand, names)

    def test_retained_table(self):
        self.f.selection['selected_dispatch_tables']['3'] = self.f.tables[3]
        self.assertRaises(ValueError, self.expand)

    def test_deferred_methods(self):
        self.assertRaises(ValueError, self.expand, limit=2)

    def test_unbound_native(self):
        self.f.selection['selected_runtime_provider_natives'].clear()
        self.assertRaises(ValueError, self.expand, ['boom_m4', 'boom_m6'])

    def test_wrong_method_name(self):
        self.f.files['Recursive'].methods[0]['name'] = 'other'
        self.assertRaises(ValueError, self.expand)


if __name__ == '__main__':
    unittest.main()
