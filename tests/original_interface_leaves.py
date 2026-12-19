"""Batch leaf declarations without inferring a receiver from an inherited target."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location(
    'interface_leaves', Path(__file__).resolve().parents[1] / 'scripts/original-interface-leaves.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class InterfaceLeaves(unittest.TestCase):
    def setUp(self):
        self.sites, self.tables = {}, {}

        def invoke(label, tid, pc, targets):
            self.sites[label] = dict(label=label, table=tid, opcode=185, caller_methods=[9], caller_class=3,
                                     diagnostic=None, resolved_method=tid,
                                     dispatch=dict(interface=True, symbolic_owner=6))
            rows = [dict(receiver=cid, target=uid, error=0) for cid, uid in enumerate(targets, start=12)]
            self.tables[str(tid)] = dict(id=tid, rows=rows, interface=True, diagnostic=None, resolved_method=tid)
            return dict(caller=9, PC=pc, end_PC=pc + 5, label=label, table=tid, outgoing=True,
                        call_RVA=200 + pc, adapter_RVA=300 + tid)

        self.anchor = invoke('read', 1, 8, [41, 41, 41, 60])
        self.key = invoke('key', 2, 21, [42, 42, 42, 42])
        self.next_call = invoke('next', 3, 47, [43, 55, 43, 60])
        self.target = dict(UID=41, ClassID=12)
        self.selection = dict(dispatch_rows_pruned=False, selected_dispatch_sites=self.sites,
                              selected_dispatch_tables=self.tables, selected_methods={},
                              unprovided_diagnostic_symbols=['boom_m41', 'boom_m42', 'boom_m43', 'boom_m55'])
        self.binding = dict(verified=True, execution_inferred=False, site=deepcopy(self.sites['read']),
                            original_table=deepcopy(self.tables['1']), linked_invoke=dict(self.anchor, opcode=185))
        self.linked = dict(calls=[self.next_call, self.key, self.anchor], execution_inferred=False)

    def candidates(self):
        return M.candidates(self.selection, self.binding, self.linked, self.target)

    def test_excludes_overrides_and_unrelated_receivers(self):
        before = deepcopy(self.selection)
        self.assertEqual(self.candidates(), [
            dict(method=42, receivers=[12, 13, 14], call=self.key),
            dict(method=43, receivers=[12, 14], call=self.next_call)])
        self.assertEqual(before, self.selection)

    def test_no_repeated_request(self):
        self.linked['calls'].append(dict(self.key, PC=30, end_PC=35, call_RVA=230))
        self.assertEqual([p['method'] for p in self.candidates()], [42, 43])

    def test_missing_observed_site(self):
        self.linked['calls'].remove(self.anchor)
        self.assertRaises(ValueError, self.candidates)

    def test_changed_observed_address(self):
        self.anchor['call_RVA'] += 1
        self.assertRaises(ValueError, self.candidates)

    def test_changed_receiver_table(self):
        self.tables['1']['rows'].pop()
        self.assertRaises(ValueError, self.candidates)

    def test_unrelated_interface(self):
        self.sites['key']['dispatch']['symbolic_owner'] = 5
        self.assertEqual([p['method'] for p in self.candidates()], [43])

    def test_outside_caller(self):
        self.key['caller'] = 10
        self.assertEqual([p['method'] for p in self.candidates()], [43])

    def test_overlapping_pc(self):
        self.next_call['PC'] = 10
        self.assertEqual([p['method'] for p in self.candidates()], [42])

    def test_no_replacement_of_ready_method(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m43')
        self.assertEqual([p['method'] for p in self.candidates()], [42])

    def test_pending_and_selected_conflict(self):
        self.selection['selected_methods']['42'] = {}
        self.assertRaises(ValueError, self.candidates)

    def test_duplicate_receiver(self):
        self.tables['3']['rows'].append(self.tables['3']['rows'][0])
        self.assertRaises(ValueError, self.candidates)

    def test_pruned_dispatch(self):
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.candidates)

    def test_compiler_root_retains_identity(self):
        target = dict(self.target, Class='x/Holder', origin=dict(loader='app'))
        self.assertEqual(M._root(target), dict(target, loader='app', owner='x/Holder'))
        self.assertNotIn('loader', target)
