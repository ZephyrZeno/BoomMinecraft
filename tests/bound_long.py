"""Exercise a field-backed bound method handle with a primitive long result."""
import copy
import unittest
from unittest.mock import patch

import bound_double as base
import bound_double_integration as integration


REVIEW = base.load('lookup-typed-call-review')
R = base.ROUTE
F = R.BOUND


def call(parameters=F.OBJECT):
    return base.BoundCall(parameters, result='J', exit_op=173)


class LongFlow(unittest.TestCase):
    def test_reference_intermediate_and_wide_terminal(self):
        raw = call()
        shape = F.entry_shape(raw)
        self.assertEqual(R.family_for_raw(raw), 'bound_long')
        self.assertEqual(R.proof_schema('bound_long', shape), F.LONG_SCHEMA)
        self.assertEqual(shape['result_expression'], shape['ordered_call_expressions'][0])
        self.assertEqual(shape['result_expression']['arguments'], [dict(parameter=1)])
        self.assertEqual(shape['expected_reference_maps'][-2:], [
            dict(pc=11, local_slots=[0, 1], operand_values=[0, 1]),
            dict(pc=14, local_slots=[0, 1], operand_values=[])])
        self.assertEqual(base.SUPPORT.return_type_id(raw.call['descriptor']), 109941)
        self.assertEqual(base.SUPPORT.argument_types(raw.call['descriptor']), [4591])

    def test_zero_user_arguments_still_need_two_stack_slots(self):
        raw = call('')
        self.assertEqual(R.family_for_raw(raw), 'bound_long')
        self.assertEqual(base.SUPPORT.argument_types('()J', allow_zero_user=True), [])
        raw.max_stack = 1
        self.assertRaises(ValueError, R.family_for_raw, raw)

    def test_terminal_profile_stays_separate_from_wide_arguments(self):
        self.assertRaises(ValueError, F.long_signature, '(J)J')
        self.assertEqual(base.SUPPORT.return_type_id('(J)J'), base.SUPPORT.LONG_ID)
        for desc in ('(D)J', '(I)J', '([J)J', '(J)D'):
            with self.subTest(descriptor=desc), self.assertRaises(ValueError):
                base.SUPPORT.return_type_id(desc)
        self.assertRaises(ValueError, R.proof_schema, 'bound_double', F.entry_shape(call()))
        self.assertRaises(ValueError, R.proof_schema, 'bound_long', F.entry_shape(base.BoundCall()))

    def test_owner_method_and_field(self):
        raw = call()
        raw.name = 'java/lang/invoke/LambdaForm$MH'
        self.assertRaises(ValueError, F.entry_shape, raw)
        for target, change in (('field', dict(descriptor='J')), ('call', dict(name='invokeExact')),
                               ('call', dict(descriptor='(' + F.OBJECT + ')D'))):
            raw = call()
            getattr(raw, target).update(change)
            self.assertRaises(ValueError, R.family_for_raw, raw)
        raw = call()
        raw.methods[0]['name'] = 'invoke'
        self.assertRaises(ValueError, R.family_for_raw, raw)

    def test_invoke_must_feed_only_lreturn(self):
        for tail in ([172], [175], [176], [177], [89, 173], [88, 173], [173, 173]):
            raw = call()
            raw.body = raw.body[:-1] + bytes(tail)
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                F.entry_shape(raw)

    def test_emitted_maps_and_untraced_result(self):
        raw = call()
        shape = F.entry_shape(raw)
        maps = copy.deepcopy(shape['expected_reference_maps'])
        method = dict(raw.methods[0], reference_maps=maps)
        REVIEW.check_long_maps(shape, method)
        for index, change in ((-1, dict(operand_values=[0])), (-2, dict(operand_values=[1])),
                              (0, dict(local_slots=[])), (-1, dict(pc=13))):
            with patch.dict(maps[index], change), self.assertRaises(ValueError):
                REVIEW.check_long_maps(shape, method)
        maps.pop()
        self.assertRaises(ValueError, REVIEW.check_long_maps, shape, method)


class LongIntegration(unittest.TestCase):
    def setUp(self):
        self.raw = call()
        self.proof = dict(integration.definition(self.raw), schema=F.LONG_SCHEMA, entry_result_descriptor='J')

    def test_bound_slot_cannot_be_consumed_as_double(self):
        fixture = integration.BoundDefinition()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.ns['source_families'] = ['bound_long']
        fixture.slot['methods'][0].update(self.raw.methods[0])
        tables = integration.T
        view = tables.R.group_view(fixture.ns, fixture.prep, 'prep', family='bound_long')
        bank, slots = tables.append_bound_long(fixture.bank, fixture.old, fixture.ns, ['old', F.BOUND])
        self.assertEqual(slots[-1]['first_method_uid'], 20)
        self.assertEqual(bank['template_internal_names'][-1], F.BOUND)
        self.assertEqual(integration.API.bound_long_partition(view)[0]['slots'], [fixture.slot])
        self.assertRaises(ValueError, integration.API.bound_partition, view)
        self.assertRaises(ValueError, fixture.append)
        cls = integration.CLASS
        source = dict(self.proof, class_file=fixture.slot['class_file'])
        with patch.object(cls, 'read', return_value=source), patch.object(cls, 'checked', return_value='pin'):
            cls._typed_wide_pair(fixture.slot, long_result=True)
            self.assertRaises(ValueError, cls._bound_double_pair, fixture.slot)
            for key in ('schema', 'initializer_Code_SHA256', 'entry_Code_SHA256', 'raw_class_name'):
                with patch.dict(source, {key: 'wrong'}), self.assertRaises(ValueError):
                    cls._typed_wide_pair(fixture.slot, long_result=True)

    def test_declaration_signature_and_terminal_opcode(self):
        fix = integration.OriginalCalls()
        fix.setUp()
        self.addCleanup(fix.doCleanups)
        fix.slot['methods'][0].update(self.raw.methods[0])
        fix.site.update(return_type_id=109941, invocation_descriptor=self.raw.call['descriptor'])
        fix.table['canonical_type_ids']['J'] = 109941

        def plan():
            return integration.PLAN.bound_calls(self.proof, [fix.slot], [fix.compiled], fix.review,
                                                fix.table, family='bound_long')

        calls, sites = plan()
        self.assertEqual(len(calls), 2)
        self.assertEqual(sites[0]['result'], 109941)
        for target, change in ((fix.site, dict(return_type_id=109943)),
                               (fix.table['canonical_type_ids'], dict(J=109940)),
                               (self.proof['entry_shape']['program'][-1], dict(opcode=175))):
            with patch.dict(target, change), self.assertRaises(ValueError):
                plan()


if __name__ == '__main__':
    unittest.main()
