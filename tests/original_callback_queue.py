"""Callback queues must preserve the complete caller inventory and method identity."""
from copy import deepcopy
from contextlib import ExitStack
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

    def prepare_batch(self, *, missing=None, selected=False, dispatch=False, callers=(1, 2)):
        self.selected['selected_function_sha256'] = {'boom_m12': 'a' * 64}
        if selected:
            self.selected['selected_methods']['12'] = {}
        member = dict(method=12, class_id=9, name='target', descriptor='()V',
                      class_sha256='a' * 64, code_sha256='b' * 64)
        contract = dict(self.contract, implementation_member=member, host=dict(class_id=4), constant=16)
        deps = dict(self.dependencies, requests=[] if selected or dispatch else [request(12)])
        if dispatch:
            deps.update(targets={}, dispatch={'label': 12})
        positions = [dict(method=uid, pc=i * 5) for i, uid in enumerate(callers)]
        with ExitStack() as stack:
            def mock(obj, name, result):
                return stack.enter_context(patch.object(obj, name, return_value=result))
            mock(Q.FACTORY.Expansion, 'qualify', dict(contract=contract))
            mock(Q.META, '_supported', True)
            mock(Q.META, 'implementation_requests', deps)
            mock(Q.FACTORY.PROFILE, 'instructions', positions)
            self.check_callers = mock(Q.FACTORY.PROFILE, 'selected_callers', positions)
            self.target = mock(Q.FACTORY, '_target', 'original')
            self.target.side_effect = missing
            return Q.prepare(None, self.selected, self.units, self.rows, self.primary)

    def test_one_batch_coordinate_for_shared_callers_and_repeated_positions(self):
        result = self.prepare_batch(selected=True, callers=(1, 1, 2))
        self.assertEqual(result['requests'], [(4, 16)])
        self.assertEqual(result['targets'], {'label': 'original'})
        self.assertEqual(result['waiting'], {})
        self.assertFalse(result['actual_graph_installed'] or result['linked'] or result['executed'])
        self.check_callers.assert_called_once()
        self.assertEqual(self.target.call_args.args[-1], {'boom_m12'})

    def test_missing_concrete_target_keeps_request_but_no_factory(self):
        result = self.prepare_batch()
        self.assertEqual(result['waiting'], {'label': dict(kind='methods', methods=[12])})
        self.assertEqual(result['requests'], [])
        self.assertEqual(result['queue']['additional'], [12])
        self.target.assert_not_called()

    def test_only_proven_final_target_adds_a_direct_compiler_request(self):
        result = self.prepare_batch(missing=Q.FACTORY.PUBLIC.MissingFinalEntry(), dispatch=True)
        self.assertEqual(result['waiting'], {'label': dict(kind='methods', methods=[12])})
        self.assertEqual(result['queue']['callbacks']['requests'], [request(12)])
        self.assertEqual(result['queue']['additional'], [12])
        self.primary['requests'].append(request(12))
        shared = self.prepare_batch(missing=Q.FACTORY.PUBLIC.MissingFinalEntry(), dispatch=True)
        self.assertEqual(shared['queue']['overlap'], [12])
        self.assertEqual(shared['queue']['additional'], [])
        self.primary['requests'][-1]['name'] = 'different'
        self.assertRaises(ValueError, self.prepare_batch, dispatch=True,
                          missing=Q.FACTORY.PUBLIC.MissingFinalEntry())

    def test_missing_virtual_dispatch_never_calls_the_declaration(self):
        result = self.prepare_batch(dispatch=True, missing=Q.FACTORY.PUBLIC.A.MissingDispatch())
        self.assertEqual(result['waiting'], {'label': dict(kind='dispatch', declaration=12)})
        self.assertEqual(result['queue']['additional'], [])
        self.assertEqual(result['targets'], {})
        self.assertRaisesRegex(ValueError, 'bad row', self.prepare_batch, dispatch=True,
                               missing=ValueError('bad row'))

    def test_mismatched_callers_and_unreported_imports_fail(self):
        self.assertRaisesRegex(ValueError, 'caller inventory', self.prepare_batch, callers=(1,))
        self.units[3] = dict(self.units[1], UID=3)
        self.assertRaisesRegex(ValueError, 'caller inventory', self.prepare_batch)

    def test_one_representative_binding_still_requires_all_object_imports(self):
        self.rows.pop()
        other = dict(UID=3, imports=['unrelated'], complete_COFF_equal=True)
        objects = [other, *self.units.values()]
        self.assertEqual(Q.caller_units({'label'}, objects), self.units)
        self.assertRaises(ValueError, Q.caller_units, {'label'}, objects + [objects[-1]])
        self.dependencies['caller_count'] = 1
        result = self.prepare_batch(selected=True)
        self.assertEqual(result['requests'], [(4, 16)])
        self.units[2]['complete_COFF_equal'] = False
        self.assertRaises(ValueError, Q.caller_units, {'label'}, objects)
        self.assertRaises(ValueError, self.prepare_batch, selected=True)
        self.units.pop(2)
        self.assertRaisesRegex(ValueError, 'caller inventory', self.prepare_batch, selected=True)

    def test_damaged_dispatch_table_is_not_a_missing_dispatch(self):
        assembly = Q.FACTORY.PUBLIC.A
        target = dict(class_sha256='b' * 64, class_id=8, method=12)
        plan = dict(implementation_member=target, implementation=dict(reference_kind=5, descriptor='()I'),
                    ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False,
                                         class_sha256=target['class_sha256']))
        row = dict(opcode=182, resolved_method=12, descriptor='()I', label='site', table=6,
                   dispatch=dict(symbolic_owner=8, receiver_constraint=8, resolved_owner=8, interface=False))
        selection = dict(selected_dispatch_sites={'site': row}, selected_dispatch_tables={})
        self.assertRaises(assembly.MissingDispatch, assembly.original_dispatch, plan, selection, set())
        with self.assertRaisesRegex(ValueError, 'table') as failure:
            assembly.original_dispatch(plan, selection, {'site'})
        self.assertNotIsInstance(failure.exception, assembly.MissingDispatch)


if __name__ == '__main__':
    unittest.main()
