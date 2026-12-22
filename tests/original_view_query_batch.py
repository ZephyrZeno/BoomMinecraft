"""Regression coverage for dependency selection after a view-returning virtual call."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'view_plan', Path(__file__).resolve().parents[1] / 'scripts/original-view-query-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Raw:
    def __init__(self):
        self.members = {
            1: dict(owner='View', name='outer', descriptor='LOuter;'),
            2: dict(owner='Outer', name='source', descriptor='LItems;'),
            3: dict(owner='Items', name='size', descriptor='()I', interface=True),
        }

    def member(self, index):
        return self.members[index]


class FieldQuery(unittest.TestCase):
    def setUp(self):
        self.method = dict(UID=2, Class='View', name='size', descriptor='()I', access=1,
                           already_selected_Code=False)
        self.member = dict(owner='Set', name='size', descriptor='()I', interface=True)
        self.raw = Raw()
        self.body = dict(handlers=[], bytes=bytes.fromhex('2a b40001 b40002 b900030100 ac'))

    def check(self):
        return M._field_query(self.method, self.raw, self.body, self.member)

    def test_field_chain(self):
        self.assertEqual(self.check()['pc'], 7)

    def test_no_field_or_different_op(self):
        for code in ('2ab900030100ac', '2ab40001b60002b900030100ac', '2ab40001b40002b900030100b0'):
            self.body['bytes'] = bytes.fromhex(code)
            self.assertIsNone(self.check())

    def test_wrong_intermediate_receiver(self):
        self.raw.members[1]['descriptor'] = 'LOther;'
        self.assertIsNone(self.check())

    def test_wrong_final_receiver(self):
        self.raw.members[3]['owner'] = 'Other'
        self.assertIsNone(self.check())

    def test_primitive_or_array_field(self):
        for desc in ('I', '[LItems;'):
            self.raw.members[2]['descriptor'] = desc
            self.assertIsNone(self.check())

    def test_mismatched_query(self):
        self.raw.members[3]['name'] = 'length'
        self.assertIsNone(self.check())

    def test_non_candidate(self):
        for access in (0, 2, 9, 33, 257, 1025):
            self.method['access'] = access
            self.assertIsNone(self.check())
        self.method.update(access=1, already_selected_Code=True)
        self.assertIsNone(self.check())
        self.method['already_selected_Code'] = False
        self.body['handlers'] = [dict(start=0, end=4)]
        self.assertIsNone(self.check())


class QueryPlan(unittest.TestCase):
    def setUp(self):
        self.stop = dict(target=dict(UID=3, descriptor='()LSet;'),
                         actual_build='build', actual_PE='PE', actual_observation='seen')
        self.seed = dict(original_method_roots=[dict(UID=3), dict(UID=4)],
                         calls=[dict(caller=3), dict(caller=4)], direct_method_ids=[3],
                         additional_virtual_ids=[4], required_interface_tables=[],
                         virtual_sites=[dict(caller=3, member=dict(descriptor='()LSet;'))],
                         dispatch_sources=[dict(UID=4, receivers=[7, 8])],
                         pending_interface_targets=[], compiler_requests=[dict(method_id=3), dict(method_id=4)])
        self.plan = dict(self.seed, direct_method_ids=[3, 5],
                         original_method_roots=[dict(UID=3), dict(UID=5), dict(UID=4)],
                         calls=[dict(caller=3), dict(caller=5), dict(caller=4)],
                         verified_interface_calls=[dict(caller=5, table_selected=True)])
        self.witnesses = [dict(target=5, receiver=8)]

    def expand(self, limit=3):
        def requests(stop, plan):
            return [dict(method_id=m['UID']) for m in plan['original_method_roots']]

        with patch.object(M.D.REPLAY, 'requests', requests), patch.object(M.J.V.I, '_cache'), \
                patch.object(M, '_consumer', return_value=({}, {})), \
                patch.object(M, '_companions', return_value=([dict(UID=5)], self.witnesses)), \
                patch.object(M.B, 'partition', return_value=self.plan):
            return M.expand(None, {}, self.stop, self.seed, max_methods=limit)

    def test_preserves_observed_prefix_and_dispatch(self):
        result = self.expand()
        self.assertEqual(result['compiler_requests'], self.seed['compiler_requests'] + [dict(method_id=5)])
        self.assertEqual(result['calls'][:2], self.seed['calls'])
        self.assertEqual(result['dispatch_sources'][0]['receivers'], [7, 8])
        self.assertFalse(result['view_queries']['execution_inferred'])
        self.assertEqual(result['view_queries']['witnesses'], self.witnesses)

    def test_budget_preserves_initial_batch(self):
        self.assertIsNone(self.expand(limit=2))
        self.assertEqual(self.seed['direct_method_ids'], [3])

    def test_rejects_pruned_receivers(self):
        self.plan['dispatch_sources'] = [dict(UID=4, receivers=[8])]
        with self.assertRaises(ValueError):
            self.expand()

    def test_rejects_changed_calls(self):
        self.plan['calls'][-1]['PC'] = 1
        with self.assertRaises(ValueError):
            self.expand()

    def test_rejects_new_table(self):
        self.plan['verified_interface_calls'][0]['table_selected'] = False
        with self.assertRaises(ValueError):
            self.expand()

    def test_no_factory_or_other_route(self):
        self.seed['additional_virtual_ids'] = []
        self.assertIsNone(self.expand())
        native = dict(kind='native')
        with patch.object(M.AUTO, 'prepare', return_value=native):
            self.assertIs(M.prepare(None, {}, {}, None, '', None), native)


class FailureLocation(unittest.TestCase):
    def setUp(self):
        self.deep = dict(class_id=2, depth=8)
        self.other = dict(class_id=9, depth=3)
        self.stop = dict(failures=[self.deep, self.other])

    def test_live_and_persisted_keys(self):
        for key in (2, '2'):
            self.stop['class_failure_locations'] = {key: 'host', 9: 'wrapper'}
            self.assertEqual(M._location(self.stop), (self.deep, 'host'))

    def test_equal_depth_skips_expansion(self):
        self.other['depth'] = 8
        self.assertIsNone(M._location(self.stop))
        self.assertIsNone(M._location({}))

    def test_invalid_location_keys(self):
        for locations in ({}, {2: 'one', '2': 'other'}):
            with self.assertRaises(ValueError):
                M._location(dict(self.stop, class_failure_locations=locations))
