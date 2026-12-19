"""Keep shared implementations, overrides and error rows distinct during discovery."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location(
    'implementations', Path(__file__).resolve().parents[1] / 'scripts/original-interface-implementations.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Implementations(unittest.TestCase):
    def setUp(self):
        self.sites, self.tables = {}, {}

        def add(label, owner, table, pc, targets):
            self.sites[label] = dict(label=label, opcode=185, table=table, caller_methods=[10], diagnostic=None,
                                     dispatch=dict(interface=True, symbolic_owner=owner), resolved_method=table)
            rows = [dict(receiver=cid, target=t, error=0 if t is not None else 1)
                    for cid, t in enumerate(targets, 4)]
            self.tables[str(table)] = dict(id=table, rows=rows, interface=True, diagnostic=None, resolved_method=table)
            return dict(label=label, caller=10, PC=pc, end_PC=pc+5, table=table,
                        call_RVA=pc+88, adapter_RVA=table+56, outgoing=True)

        self.anchor = add('next', 7, 3, 9, [21, 21, 23, None])
        self.other = add('value', 7, 4, 20, [35, 35, 38, 38])
        self.foreign = add('read', 8, 5, 2, [55])
        self.selection = dict(selected_dispatch_sites=self.sites, selected_dispatch_tables=self.tables,
                              dispatch_rows_pruned=False, selected_methods={'21': {}},
                              unprovided_diagnostic_symbols=['boom_m23', 'boom_m35', 'boom_m38', 'boom_m55'])
        self.binding = dict(verified=True, execution_inferred=False, site=deepcopy(self.sites['next']),
                            original_table=deepcopy(self.tables['3']), linked_invoke=deepcopy(self.anchor))
        self.path = dict(calls=[self.other, self.foreign, self.anchor], execution_inferred=False)

    def collect(self):
        return M.collect(self.selection, self.binding, [self.path], 23)

    def test_same_interface_only(self):
        before = deepcopy(self.selection)
        result = self.collect()
        self.assertEqual(result['candidates'], [dict(UID=23, sites={'next': [6]}),
                                                dict(UID=35, sites={'value': [4, 5]}),
                                                dict(UID=38, sites={'value': [6, 7]})])
        self.assertEqual(self.selection, before)
        self.assertFalse(result['execution_inferred'])

    def test_observed_first(self):
        self.tables['4']['rows'][0]['target'] = 15
        self.selection['unprovided_diagnostic_symbols'].append('boom_m15')
        self.assertEqual([r['UID'] for r in self.collect()['candidates']], [23, 15, 35, 38])

    def test_repeated_identical_path(self):
        result = M.collect(self.selection, self.binding, [self.path, deepcopy(self.path)], 23)
        self.assertEqual(result, self.collect())

    def test_conflicting_relocation(self):
        self.path['calls'].append(dict(self.other, call_RVA=500))
        self.assertRaises(ValueError, self.collect)

    def test_wrong_observed_call(self):
        self.anchor['adapter_RVA'] += 8
        self.assertRaises(ValueError, self.collect)

    def test_missing_observation(self):
        self.anchor['outgoing'] = False
        self.assertRaises(ValueError, self.collect)

    def test_skip_available_implementations(self):
        self.selection['selected_methods']['38'] = {}
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m38')
        self.assertEqual([r['UID'] for r in self.collect()['candidates']], [23, 35])

    def test_pending_target_missing(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m23')
        self.assertRaises(ValueError, self.collect)

    def test_changed_observed_table(self):
        self.tables['3']['rows'].pop()
        self.assertRaises(ValueError, self.collect)

    def test_rejected_pruned_selection(self):
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.collect)

    def test_duplicate_receiver(self):
        self.tables['4']['rows'].append(self.tables['4']['rows'][0])
        self.assertRaises(ValueError, self.collect)

    def test_reject_inferred_paths(self):
        self.path['execution_inferred'] = True
        self.assertRaises(ValueError, self.collect)
