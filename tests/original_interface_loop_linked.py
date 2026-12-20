"""Linked interface calls must preserve the predicate's entire receiver group."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = spec_from_file_location('interface_loop', ROOT / 'scripts/original-interface-loop-linked.py')
LOOP = module_from_spec(spec)
spec.loader.exec_module(LOOP)


class LoopLinkTests(unittest.TestCase):
    def setUp(self):
        self.plan = dict(sites={}, tables={})
        self.edges = []
        self.test_site = self.site(4, 21, 11, 'has', '()Z', [7, 8])
        self.read_site = self.site(14, 22, 12, 'take', '()LItem;', [7, 8, 9])
        self.loop = dict(caller=1, predicate_PC=4, read_PC=14, receivers=[7, 8], target=12,
                         dispatch=self.read_site, local=0, execution_inferred=False)
        self.request = dict(loop_companion=self.loop, incoming_interface=self.test_site,
                            dispatch_rows_pruned=False,
                            compiler_requests=[dict(method_id=uid, name=site['member']['name'],
                                                    descriptor=site['member']['descriptor'])
                                               for uid, site in [(11, self.test_site), (12, self.read_site)]])
        self.result = dict(entries={11: 'jump', 12: 'jump'}, execution_inferred=False,
                           paths=dict(calls=self.edges, execution_inferred=False),
                           retained_call=self.edges[0].copy())

    def site(self, pc, table, uid, name, desc, receivers):
        label = 'adapter_' + name
        self.plan['sites'][label] = dict(opcode=185, label=label, caller_methods=[1], descriptor=desc,
                                         table=table, resolved_method=uid+20)
        errors = [dict(receiver=10, target=None, error=13)]
        rows = [dict(receiver=cid, target=uid, error=0) for cid in receivers] + [errors[0].copy()]
        self.plan['tables'][str(table)] = dict(id=table, interface=True, resolved_method=uid+20, rows=rows)
        self.edges.append(dict(caller=1, PC=pc, end_PC=pc+5, label=label, table=table, incoming=True,
                               outgoing=False, call_RVA=100+pc, adapter_RVA=300+pc))
        return dict(caller=1, PC=pc, site=label, table=table, site_selected=True, table_selected=True,
                    member=dict(name=name, descriptor=desc, owner='Sequence', interface=True),
                    groups={str(uid): receivers}, error_rows=errors)

    def verify(self):
        return LOOP.join(self.request, self.plan, self.result, 11)

    def test_read_can_be_shared_with_unrelated_receiver(self):
        result = self.verify()
        self.assertEqual(result['receivers'], [7, 8])
        self.assertEqual((result['predicate_target'], result['read_target']), (11, 12))
        self.assertEqual(result['read']['call_RVA'], 114)
        self.assertFalse(result['execution_inferred'])

    def test_missing_or_repeated_read(self):
        read = self.edges.pop()
        self.assertRaisesRegex(ValueError, 'unique', self.verify)
        self.edges.extend([read, read.copy()])
        self.assertRaisesRegex(ValueError, 'unique', self.verify)

    def test_wrong_address_or_instruction(self):
        for change in (dict(end_PC=18), dict(incoming=False), dict(outgoing=True),
                       dict(adapter_RVA=304), dict(call_RVA=104), dict(table=21)):
            old = self.edges[1]
            with self.subTest(change=change):
                self.edges[1] = dict(old, **change)
                self.assertRaises(ValueError, self.verify)
                self.edges[1] = old

    def test_full_receiver_set_must_be_preserved(self):
        self.loop['receivers'] = [7]
        self.assertRaisesRegex(ValueError, 'every predicate', self.verify)

    def test_reject_ambiguous_implementation_even_with_consistent_tables(self):
        self.plan['tables']['22']['rows'][1]['target'] = 13
        self.read_site['groups'] = {'12': [7, 9], '13': [8]}
        self.assertRaisesRegex(ValueError, 'every predicate', self.verify)

    def test_stale_receiver_or_error_row(self):
        self.read_site['groups']['12'].pop()
        self.assertRaisesRegex(ValueError, 'receiver group', self.verify)
        self.read_site['groups']['12'].append(9)
        self.plan['tables']['22']['rows'][-1]['error'] = 14
        self.assertRaisesRegex(ValueError, 'error rows', self.verify)

    def test_reject_duplicate_receivers(self):
        rows = self.plan['tables']['21']['rows']
        rows.append(rows[0].copy())
        self.assertRaisesRegex(ValueError, 'Ambiguous', self.verify)

    def test_require_both_roots_and_previous_call(self):
        del self.result['entries'][12]
        self.assertRaises(ValueError, self.verify)
        self.result['entries'][12] = 'jump'
        self.result['retained_call']['call_RVA'] += 1
        self.assertRaises(ValueError, self.verify)

    def test_execution_cannot_be_inferred_from_conditional_read(self):
        for record in (self.loop, self.result, self.result['paths']):
            record['execution_inferred'] = True
            self.assertRaises(ValueError, self.verify)
            record['execution_inferred'] = False
        self.request['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
