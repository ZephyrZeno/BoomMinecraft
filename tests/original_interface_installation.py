"""Check replacement of pending interface calls after a native relink."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location(
    'interface_installation', Path(__file__).resolve().parents[1] / 'scripts/original-interface-installation.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Installation(unittest.TestCase):
    def setUp(self):
        previous = dict(caller=9, PC=4, end_PC=9, label='copy', table=1, outgoing=True,
                        call_RVA=10, adapter_RVA=11)
        group = dict(dispatch_rows_pruned=False, execution_inferred=False,
                     candidates=[dict(UID=20, sites={'copy': [7, 8]}), dict(UID=21, sites={'copy': [9]})],
                     sites={'copy': previous})
        self.request = dict(verified=True, dispatch_rows_pruned=False, interface_implementations=group,
                            original_method_roots=[dict(UID=20), dict(UID=21)])
        self.pending = dict(lookup=[dict(symbol='boom_m20', row=5), dict(symbol='boom_m22', row=6)],
                            insert=[dict(symbol='boom_m21', row=7)])
        self.retired = ['boom_m21', 'boom_m20']
        rows = [dict(receiver=c, target=t, error=0) for c, t in [(7, 20), (8, 20), (9, 21), (10, 22)]]
        table = dict(id=1, diagnostic=None, resolved_method=3, interface=True, rows=rows)
        site = dict(label='copy', table=1, caller_methods=[9], diagnostic=None, resolved_method=3,
                    dispatch=dict(interface=True), opcode=185)
        call = dict(caller=9, PC=4, end_PC=9, label='copy', table=1, outgoing=False, incoming=True)
        self.paths = dict(calls=[call], sites={'copy': site}, tables={'1': table}, execution_inferred=False)
        linked = dict(call, call_RVA=80, adapter_RVA=90)
        self.symbols = dict(copy=90, boom_m20=120, boom_m21=121)
        directory = [dict(UID=k, state=1, diagnostic_RVA=0, entry_RVA=k + 100) for k in [20, 21]]
        self.linked = dict(entries={20: {}, 21: {}}, directory=directory, execution_inferred=False,
                           paths=dict(calls=[linked], execution_inferred=False))

    def plan(self):
        return M.plan(self.request, self.pending, self.retired, self.paths)

    def verify(self):
        return M.verify_linked(self.plan(), self.linked, self.symbols)

    def test_preserve_unrelated_targets_across_relocation(self):
        result = self.verify()
        self.assertEqual(result['remaining'], dict(lookup=[dict(symbol='boom_m22', row=6)], insert=[]))
        self.assertEqual([r['previous_diagnostic'] for r in result['implementations']], [5, 7])
        self.assertEqual([r['entry_RVA'] for r in result['implementations']], [120, 121])
        self.assertFalse(result['execution_inferred'])

    def test_unrelated_outgoing_site_does_not_require_a_new_entry(self):
        group = self.request['interface_implementations']
        group['sites']['read'] = dict(group['sites']['copy'], label='read', caller=2)
        self.assertEqual(list(self.plan()['sites']), ['copy'])

    def test_no_additional_retirement(self):
        self.retired.append('boom_m22')
        self.assertRaises(ValueError, self.plan)

    def test_missing_diagnostic(self):
        self.pending['insert'].clear()
        self.assertRaises(ValueError, self.plan)

    def test_duplicate_diagnostic(self):
        self.pending['insert'][0]['row'] = 5
        self.assertRaises(ValueError, self.plan)

    def test_repeated_symbol_between_banks(self):
        self.pending['insert'].append(dict(symbol='boom_m22', row=8))
        self.assertRaises(ValueError, self.plan)

    def test_duplicate_target(self):
        group = self.request['interface_implementations']
        group['candidates'].append(group['candidates'][0])
        self.assertRaises(ValueError, self.plan)

    def test_receiver_changed(self):
        self.paths['tables']['1']['rows'][0]['target'] = 21
        self.assertRaises(ValueError, self.plan)

    def test_pruned_dispatch(self):
        self.request['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.plan)

    def test_missing_incoming_call(self):
        self.paths['calls'][0]['incoming'] = False
        self.assertRaises(ValueError, self.plan)

    def test_changed_bytecode_extent(self):
        self.paths['calls'][0]['end_PC'] = 10
        self.assertRaises(ValueError, self.plan)

    def test_duplicate_incoming_call(self):
        self.paths['calls'] *= 2
        self.assertRaises(ValueError, self.plan)

    def test_changed_adapter(self):
        self.linked['paths']['calls'][0]['adapter_RVA'] = 11
        self.assertRaises(ValueError, self.verify)

    def test_duplicate_linked_call(self):
        self.linked['paths']['calls'] *= 2
        self.assertRaises(ValueError, self.verify)

    def test_directory_still_points_to_diagnostic(self):
        self.linked['directory'][1]['diagnostic_RVA'] = 12
        self.assertRaises(ValueError, self.verify)

    def test_changed_entry(self):
        self.linked['directory'][1]['entry_RVA'] = 120
        self.assertRaises(ValueError, self.verify)

    def test_missing_entry(self):
        self.linked['entries'].pop(20)
        self.assertRaises(ValueError, self.verify)

    def test_duplicate_directory_row(self):
        self.linked['directory'].append(self.linked['directory'][0])
        self.assertRaises(ValueError, self.verify)

    def test_no_inference_from_metadata(self):
        self.linked['paths']['execution_inferred'] = True
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
