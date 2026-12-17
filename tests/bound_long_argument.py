"""Field-backed BMH calls with category-2 arguments and one logical x64 value."""
import copy
import unittest
from unittest.mock import patch

import bound_double as base
import bound_double_integration as integration


F, ROUTE, OBJ = base.F, base.ROUTE, base.OBJECT
PLAN = base.load('lookup-typed-invoke-plan')
REVIEW = base.load('lookup-typed-call-review')


class LongInput(base.BoundCall):
    def __init__(self, parameters=OBJ + 'J', loads='2b 20', result='V', end=177, local=4, peak=4):
        super().__init__(parameters, result, end)
        self.body = (self.body[:7] + bytes([58, local, 25, local, 192, 0, 3])
                     + bytes.fromhex(loads) + bytes([182, 0, 4, end]))
        self.limit, self.max_stack = local + 1, peak

    def code(self, method):
        return dict(super().code(method), max_locals=self.limit)


def definition(raw):
    return dict(integration.definition(raw), schema=F.LONG_ARGUMENT_SCHEMA,
                entry_result_descriptor=raw.methods[0]['descriptor'].split(')')[1],
                category2_slots_source_checked=True, long_values_are_GC_references=False)


class LongArgument(unittest.TestCase):
    def test_jvm_slot_and_invocation_counts(self):
        raw = LongInput()
        shape = F.entry_shape(raw)
        self.assertEqual(ROUTE.family_for_raw(raw), 'bound_long')
        self.assertEqual(ROUTE.proof_schema('bound_long', shape), F.LONG_ARGUMENT_SCHEMA)
        self.assertEqual(shape['parameter_local_slots'], [0, 1, 2])
        self.assertEqual((shape['parameter_slot_count'], shape['maximum_operand_slots']), (4, 4))
        self.assertEqual(shape['ordered_call_expressions'][0]['arguments'], [dict(parameter=1), dict(parameter=2)])
        self.assertEqual(shape['expected_reference_maps'][-2:],
                         [dict(pc=16, local_slots=[0, 1, 4], operand_values=[0, 1]),
                          dict(pc=19, local_slots=[0, 1, 4], operand_values=[])])

    def test_reference_after_two_longs(self):
        raw = LongInput('JJ' + OBJ, '1f 21 19 05', local=6, peak=6)
        shape = F.entry_shape(raw)
        self.assertEqual(shape['parameter_local_slots'], [0, 1, 3, 5])
        self.assertEqual(shape['expected_reference_maps'][-2]['operand_values'], [0, 3])
        self.assertEqual(shape['expected_reference_maps'][-2]['local_slots'], [0, 5, 6])
        site = PLAN.plan(definition(raw), 6, 'source')[0][2]
        self.assertEqual(site['raw_parameter_type_ids'], [4941, 109941, 109941, 4591])

    def test_typed_long_reload_preserves_input(self):
        raw = LongInput(loads='20 37 04 2b 16 04', local=6)
        shape = F.entry_shape(raw)
        self.assertEqual(shape['ordered_call_expressions'], F.entry_shape(LongInput())['ordered_call_expressions'])
        self.assertEqual(shape['expected_reference_maps'][-2]['local_slots'], [0, 1, 6])

    def test_high_half_and_overwritten_locals_rejected(self):
        for loads in ('2b 21', '2b 1c', '2b 28', '2a 4d 2b 20', '2a 4e 2b 20',
                      '20 37 03 2b 20', '20 59 2b'):
            with self.subTest(loads=loads), self.assertRaises(ValueError):
                F.entry_shape(LongInput(loads=loads))

    def test_wide_budget(self):
        for raw in (LongInput(peak=3), LongInput(local=2), LongInput(loads='20 37 04 2b 20')):
            self.assertRaises(ValueError, F.entry_shape, raw)

    def test_owner_receiver_and_primitive_type(self):
        for change in ('owner', 'name', 'call', 'receiver'):
            raw = LongInput()
            if change == 'owner':
                raw.name = 'java/lang/invoke/LambdaForm$MH'
            elif change == 'name':
                raw.methods[0]['name'] = 'invoke'
            elif change == 'call':
                raw.call['descriptor'] = '(' + OBJ + 'D)V'
            else:
                raw.methods[0]['descriptor'] = '(J' + OBJ + 'J)V'
            with self.subTest(change=change), self.assertRaises(ValueError):
                F.entry_shape(raw)

    def test_exact_return_and_maps(self):
        for descriptor, op, type_id in (('V', 177, 109944), ('J', 173, 109941), ('I', 172, 109940), (OBJ, 176, 4591)):
            raw = LongInput(result=descriptor, end=op)
            shape = F.entry_shape(raw)
            method = dict(raw.methods[0], reference_maps=copy.deepcopy(shape['expected_reference_maps']))
            REVIEW.check_long_maps(shape, method)
            self.assertEqual(PLAN.plan(definition(raw), 6, 'source')[0][2]['return_type_id'], type_id)
            self.assertEqual(method['reference_maps'][-1]['operand_values'], [0] if op == 176 else [])
            method['reference_maps'][-2]['operand_values'].append(2)
            self.assertRaises(ValueError, REVIEW.check_long_maps, shape, method)
        self.assertRaises(ValueError, F.entry_shape, LongInput(end=173))

    def test_generation_requires_long_profile(self):
        proof = definition(LongInput())
        for change in (dict(schema=F.LONG_SCHEMA), dict(raw_class_name='java/lang/invoke/LambdaForm$MH'),
                       dict(long_values_are_GC_references=True), dict(category2_slots_source_checked=False)):
            with self.subTest(change=change), patch.dict(proof, change), self.assertRaises(ValueError):
                PLAN.plan(proof, 6, 'source')
        with patch.dict(proof['entry_shape'], category2_TOP_loads_forbidden=False):
            self.assertRaises(ValueError, PLAN.plan, proof, 6, 'source')

    def test_link_plan_rejects_drift_in_argument_order_and_width(self):
        fixture = integration.OriginalCalls()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        raw = LongInput()
        proof = definition(raw)
        fixture.slot['methods'][0].update(raw.methods[0])
        site = PLAN.plan(proof, 6, 'source')[0][2]
        fixture.compiled['call_sites'] = [site]
        fixture.table['canonical_type_ids']['J'] = 109941
        fixture.review[0]['pc'] = 16

        def plan():
            return integration.PLAN.bound_calls(proof, [fixture.slot], [fixture.compiled], fixture.review,
                                                fixture.table, family='bound_long')

        calls, sites = plan()
        self.assertEqual([item['pc'] for item in calls], [16, 2])
        self.assertEqual(sites[0]['arguments'], [4591, 109941])
        self.assertEqual(sites[0]['result'], 109944)
        for change in (dict(raw_parameter_type_ids=[4941, 109941, 4591]), dict(raw_argument_count=4),
                       dict(user_parameter_type_ids=[4591, 109943]), dict(return_type_id=109941)):
            with self.subTest(change=change), patch.dict(site, change), self.assertRaises(ValueError):
                plan()

    def test_runtime_slot_uses_original_owner_and_schema(self):
        raw = LongInput()
        fixture = integration.BoundDefinition()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.slot['methods'][0].update(raw.methods[0])
        source = dict(definition(raw), class_file=fixture.slot['class_file'])
        cls = integration.CLASS
        with patch.object(cls, 'read', return_value=source), patch.object(cls, 'checked', return_value='pin'):
            cls._typed_wide_pair(fixture.slot, long_result=True)
            self.assertRaises(ValueError, cls._bound_double_pair, fixture.slot)
            for change in (dict(schema=F.LONG_SCHEMA), dict(category2_slots_source_checked=False),
                           dict(raw_class_name='java/lang/invoke/LambdaForm$MH')):
                with patch.dict(source, change), self.assertRaises(ValueError):
                    cls._typed_wide_pair(fixture.slot, long_result=True)


if __name__ == '__main__':
    unittest.main()
