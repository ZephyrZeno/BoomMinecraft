"""Test retained interface planning independently of a local game installation."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'retained_interfaces', Path(__file__).resolve().parents[1] / 'scripts/original-retained-interface-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class RetainedInterfaces(unittest.TestCase):
    def setUp(self):
        self.ops = [dict(opcode=185, pc=pc, operand={'Interface': {'constant': 9}}) for pc in (4, 10)]
        self.plan = dict(verified=True, deferred_UIDs=[], dispatch_rows_pruned=False,
                         original_method_roots=[dict(UID=81, owner='Example', loader='app')],
                         calls=[dict(caller=81, PC=op['pc'], constant=9, opcode=185, member='get',
                                     kind='interface-dispatch') for op in self.ops])
        self.selection = dict(dispatch_rows_pruned=False)
        self.sources = SimpleNamespace(
            lookup=lambda loader, owner: dict(method_ids=[81]),
            raw=lambda cls: SimpleNamespace(methods=[{}], code=lambda method: {'bytes': b'code'}))
        self.sites = [dict(caller=81, PC=pc, site='site', table=42, table_selected=True, site_selected=False,
                           groups={90: [3, 4]}, error_rows=[dict(receiver=7, target=None)], member='get')
                      for pc in (4, 10)]
        for owner, name, value in [(M.Q.V.I, '_cache', lambda sources: {}),
                                   (M.Q.B.IR, 'stream', lambda data: self.ops),
                                   (M.Q.J, '_interface_site', lambda *args: self.sites[args[-1]['pc'] == 10])]:
            item = patch.object(owner, name, value)
            item.start()
            self.addCleanup(item.stop)

    def plan_calls(self):
        return M.retained_calls(self.sources, self.selection, self.plan)

    def test_shared_site_preserves_both_calls_and_error_rows(self):
        before = deepcopy(self.plan)
        with patch.object(M.Q, 'discover', return_value=self.plan) as walker:
            result = M.discover(self.sources, self.selection, {}, max_methods=8)
        self.assertEqual(walker.call_count, 1)
        self.assertEqual(result['verified_interface_calls'], self.sites)
        self.assertEqual(result['required_interface_sites'], ['site'])
        self.assertEqual(self.plan, before)

    def test_existing_adapter_needs_no_new_site(self):
        for s in self.sites:
            s['site_selected'] = True
        with patch.object(M.Q, 'discover', return_value=self.plan):
            result = M.discover(self.sources, self.selection, {})
        self.assertEqual(result['required_interface_sites'], [])

    def test_unselected_table_uses_full_discovery(self):
        self.sites[1]['table_selected'] = False
        with patch.object(M.Q, 'discover', side_effect=[self.plan, {'full': True}]) as walker:
            result = M.discover(self.sources, self.selection, {}, max_methods=10)
        self.assertEqual(result, {'full': True})
        self.assertEqual(walker.call_args.kwargs, dict(max_methods=10, include_interfaces=True, follow_new_tables=True))

    def test_duplicate_missing_and_extra_instructions(self):
        original = self.plan['calls']
        for edges in (original[:1], original + [original[0]], original + [dict(original[0], PC=20)]):
            self.plan['calls'] = edges
            self.assertRaises(ValueError, self.plan_calls)

    def test_different_operand_or_caller_rejected(self):
        for item, key, value in [(self.plan['calls'][0], 'constant', 8), (self.sites[0], 'caller', 83),
                                 (self.sites[0], 'member', 'put'), (self.sites[1], 'PC', 4)]:
            old = item[key]
            item[key] = value
            self.assertRaises(ValueError, self.plan_calls)
            item[key] = old

    def test_partial_plan_rejected(self):
        for item, key, value in [(self.plan, 'verified', False), (self.plan, 'deferred_UIDs', [1]),
                                 (self.plan, 'dispatch_rows_pruned', True),
                                 (self.selection, 'dispatch_rows_pruned', True)]:
            old = item[key]
            item[key] = value
            self.assertRaises(ValueError, self.plan_calls)
            item[key] = old


if __name__ == '__main__':
    unittest.main()
