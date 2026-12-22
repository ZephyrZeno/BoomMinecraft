"""Callback queues must preserve the complete caller inventory and method identity."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from management_library import load


Q = load('original-callback-queue')


def request(uid):
    return dict(method_id=uid, class_id=9, name='target', descriptor='()V',
                class_sha256='a' * 64, code_sha256='b' * 64)


class CallbackQueue(unittest.TestCase):
    def setUp(self):
        self.primary = dict(requests=[request(11), request(8)], deferred={'21': dict(flags=0x100)})
        self.selected = dict(selected_methods={'1': {}, '2': {}})
        self.units = {uid: dict(UID=uid, complete_COFF_equal=True, imports=['label']) for uid in (1, 2)}
        self.rows = [dict(kind='invokedynamic', symbol='label',
                          binding=dict(label='label', opcode=186, caller_method=uid, protocol=Q.FACTORY.PROTOCOL))
                     for uid in (1, 2)]
        self.contract = dict(binding_label='label')
        self.dependencies = dict(targets={'label': 12}, dispatch={}, requests=[request(12)], caller_count=2)

    def plan(self, **kwargs):
        return Q.plan(None, self.selected, self.units, self.rows, self.primary, **kwargs)

    def test_stable_order_and_equal_target_shared_with_ordinary_dependency(self):
        previous = deepcopy(self.primary)
        self.dependencies['requests'].append(request(8))
        result = Q.merge(self.primary, self.dependencies, {1, 2})
        self.assertEqual([i['method_id'] for i in result['requests']], [8, 11, 12])
        self.assertEqual(result['additional'], [12])
        self.assertEqual(result['overlap'], [8])
        self.assertEqual(result['deferred'], self.primary['deferred'])
        self.assertEqual(previous, self.primary)
        self.assertFalse(result['selection_complete'] or result['linked'] or result['executed'])

    def test_conflicting_body_duplicate_selected_and_native_fail(self):
        for rows in [[dict(request(8), code_sha256='e' * 64)], [request(9)] * 2, [request(1)],
                     [request(True)], [request(-1)], [request(21)]]:
            with self.subTest(rows=rows):
                self.assertRaises(ValueError, Q.merge, self.primary, dict(requests=rows), {1, 2})

    def test_shared_constant_keeps_both_callers_for_one_request(self):
        with patch.object(Q.FACTORY.Expansion, 'qualify', return_value=dict(contract=self.contract)) as check, \
                patch.object(Q.META, '_supported', return_value=True), \
                patch.object(Q.META, 'implementation_requests', return_value=self.dependencies) as jobs:
            result = self.plan()
            self.assertEqual(check.call_count, 2)
            self.assertEqual(jobs.call_args.args[-1], self.rows)
            self.assertEqual(result['additional'], [12])
            self.dependencies['caller_count'] = 1
            self.assertRaises(ValueError, self.plan)

    def test_missing_or_duplicated_caller_fails_before_discovery(self):
        for change in [dict(UID=22), dict(imports=[]), dict(complete_COFF_equal=False)]:
            with patch.dict(self.units[1], change):
                self.assertRaises(ValueError, self.plan)
        self.rows.append(self.rows[0])
        self.assertRaises(ValueError, self.plan)

    def test_new_unsupported_sites_remain_visible_and_existing_sites_cannot_disappear(self):
        with patch.object(Q.FACTORY.Expansion, 'qualify', side_effect=ValueError('unsupported')):
            result = self.plan()
            self.assertEqual(result['unsupported'], {'label': 'unsupported'})
            self.assertEqual(result['additional'], [])
            self.assertRaises(ValueError, self.plan, records=[dict(contract=self.contract)])
        self.rows.clear()
        self.assertRaises(ValueError, self.plan, records=[dict(contract=self.contract)])

    def test_retained_contract_requires_the_original_target(self):
        with patch.object(Q.FACTORY.Expansion, 'qualify', return_value=dict(contract=self.contract)), \
                patch.object(Q.META, '_supported', return_value=True), \
                patch.object(Q.FACTORY, '_target', return_value='selected') as target:
            result = self.plan(records=[dict(contract=self.contract)])
            self.assertEqual(result['retained'], {'label': 'selected'})
            target.assert_called_once_with(None, self.contract, self.selected)
            self.assertRaises(ValueError, self.plan, records=[dict(contract=dict(self.contract, constant=9))])
            self.assertRaises(ValueError, self.plan, records=[dict(contract=self.contract)] * 2)

    def test_absent_object_stays_visible_but_cannot_qualify_an_entry(self):
        self.units.pop(2)
        with patch.object(Q.FACTORY.Expansion, 'qualify', side_effect=ValueError('unsupported')):
            result = self.plan()
            self.assertEqual(result['unpaired'], {'label': [2]})
            self.assertEqual(result['unsupported'], {'label': 'unsupported'})
            self.assertFalse(result['selection_complete'])
        with patch.object(Q.FACTORY.Expansion, 'qualify', return_value=dict(contract=self.contract)), \
                patch.object(Q.META, '_supported', return_value=True):
            self.assertRaises(ValueError, self.plan)
            self.assertRaises(ValueError, self.plan, records=[dict(contract=self.contract)])

    def test_distinct_contracts_cannot_share_a_label(self):
        with patch.object(Q.FACTORY.Expansion, 'qualify',
                          side_effect=[dict(contract=dict(self.contract, constant=i)) for i in (1, 2)]):
            self.assertRaises(ValueError, self.plan)

    def test_request_only_missing_default_bodies_once_across_factories(self):
        defaults = {str(i): dict(method=i, class_id=9, access=1, name='target', descriptor='()V',
                                 class_sha256='a' * 64, code_sha256='b' * 64) for i in (10, 11)}
        defaults['abstract'] = dict(method=15, access=0x401)
        contract = dict(long_function_declarations=defaults)
        self.selected['selected_methods']['10'] = {}
        jobs = {}
        with patch.object(Q.FACTORY.M.STATIC.F, 'long_function', return_value=True), \
                patch.object(Q.FACTORY.M, 'selected_member') as selected:
            Q._default_requests(contract, self.selected, jobs)
            Q._default_requests(contract, self.selected, jobs)
            self.assertEqual(jobs, {11: request(11)})
            self.assertEqual(selected.call_count, 2)
            selected.assert_called_with(defaults['10'], self.selected)
            defaults['11']['code_sha256'] = 'd' * 64
            self.assertRaises(ValueError, Q._default_requests, contract, self.selected, jobs)
        self.assertRaises(ValueError, Q._default_requests, contract, self.selected, jobs)


if __name__ == '__main__':
    unittest.main()
