"""Exercise category-2 invokeBasic inputs at the bytecode, ABI and link boundaries."""
import struct
import unittest
from unittest.mock import patch

import bound_double as bound
import bound_double_integration as integration
import reference_double as reference


F, OBJECT = bound.F, bound.OBJECT
ROUTE, SUPPORT = bound.ROUTE, bound.SUPPORT


class InputCall(bound.BoundCall):
    """Synthetic CP numbers, variable parameter order and explicit local-slot budgets."""

    def __init__(self, types=OBJECT + 'D', operations='2b 28', *, result='V', terminal=177,
                 locals_count=4, stack=4):
        super().__init__(types, result, terminal)
        self.body = self.body[:10] + bytes.fromhex(operations + ' b6 00 04') + bytes([terminal])
        self.locals_count, self.max_stack = locals_count, stack

    def code(self, method):
        return dict(super().code(method), max_locals=self.locals_count)


class InputDataflow(unittest.TestCase):
    def test_preserves_raw_argv_order_and_gc_roots(self):
        raw = InputCall()
        shape = F.entry_shape(raw)
        self.assertEqual(ROUTE.family_for_raw(raw), 'bound_double')
        self.assertEqual(ROUTE.proof_schema('bound_double', shape), F.DOUBLE_ARGUMENT_SCHEMA)
        self.assertEqual(shape['ordered_call_expressions'][0]['arguments'], [dict(parameter=1), dict(parameter=2)])
        self.assertEqual(shape['expected_reference_maps'][-2:], [
            dict(pc=12, local_slots=[0, 1], operand_values=[0, 1]),
            dict(pc=15, local_slots=[0, 1], operand_values=[])])
        self.assertEqual(shape['result_expression'], dict(void_effects=shape['ordered_call_expressions']))

    def test_adjacent_doubles_and_trailing_reference(self):
        shape = F.entry_shape(InputCall('DD' + OBJECT, '27 29 19 05', locals_count=6, stack=6))
        self.assertEqual(shape['used_parameter_locals'], [0, 1, 3, 5])
        self.assertEqual(shape['expected_reference_maps'][-2]['operand_values'], [0, 3])
        self.assertEqual(shape['expected_reference_maps'][-2]['local_slots'], [0, 5])
        self.assertEqual(shape['ordered_call_expressions'][0]['arguments'], [dict(parameter=i) for i in (1, 2, 3)])

    def test_unused_parameters_keep_physical_slot_indices(self):
        raw = InputCall('D' + OBJECT, '27', locals_count=4)
        raw.call['descriptor'] = '(D)V'
        shape = F.entry_shape(raw)
        self.assertEqual(shape['dropped_parameter_locals'], [3])
        self.assertEqual(shape['expected_reference_maps'][-2]['operand_values'], [0])

    def test_double_and_int_do_not_alias(self):
        shape = F.entry_shape(InputCall('DI', '27 1d'))
        self.assertEqual(shape['expected_reference_maps'][-2]['local_slots'], [0])
        self.assertEqual(SUPPORT.argument_types('(DI)V'), [109943, 109940])
        self.assertEqual(SUPPORT.return_type_id('(DI)V'), 109944)
        with self.assertRaisesRegex(ValueError, 'local load'):
            F.entry_shape(InputCall('DI', '27 29'))

    def test_store_reload_and_overlap(self):
        for code in ('28 49 2b 28', '28 39 04 2b 18 04'):
            with self.subTest(code=code):
                shape = F.entry_shape(InputCall(operations=code, locals_count=6))
                self.assertEqual(shape['ordered_call_expressions'], F.entry_shape(InputCall())['ordered_call_expressions'])
        for code in ('2a 4d 2b 28', '2a 4e 2b 28', '28 48 2b 27', '28 39 03 2b 28'):
            with self.subTest(code=code), self.assertRaises(ValueError):
                F.entry_shape(InputCall(operations=code))

    def test_no_read_of_second_slot(self):
        for instruction in ('29', '2d', '1d', '18 03'):
            with self.subTest(instruction=instruction), self.assertRaisesRegex(ValueError, 'local load'):
                F.entry_shape(InputCall(operations='2b ' + instruction))

    def test_operand_and_local_slot_budgets(self):
        for raw in (InputCall(stack=3), InputCall(locals_count=3)):
            with self.assertRaises(ValueError):
                F.entry_shape(raw)
        with self.assertRaisesRegex(ValueError, 'category-2'):
            F.entry_shape(InputCall(operations='2b 28 59', stack=6))

    def test_terminal_must_match_entry_and_actual_call(self):
        for result, opcode in [('I', 172), ('D', 175), (OBJECT, 176), ('V', 177)]:
            with self.subTest(result=result):
                raw = InputCall(result=result, terminal=opcode)
                self.assertEqual(F.entry_shape(raw)['entry_result_descriptor'], result)
                raw.call['descriptor'] = '(' + OBJECT + 'D)' + ('D' if result == 'V' else 'V')
                with self.assertRaises(ValueError):
                    F.entry_shape(raw)

    def test_call_cannot_relabel_double(self):
        for replacement in ('I', 'J', 'F', OBJECT, '[D'):
            raw = InputCall()
            raw.call['descriptor'] = '(' + OBJECT + replacement + ')V'
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                F.entry_shape(raw)

    def test_reference_composition_keeps_intermediate_object(self):
        raw = reference.Composition()
        raw.methods[0]['descriptor'] = '(' + OBJECT * 2 + 'D)V'
        raw.members[6]['descriptor'] = '(' + OBJECT + 'D)V'
        # Keep the first call result in local 4 so the double in 2/3 is intact.
        raw.body = raw.body[:16] + bytes.fromhex('3a 04 2a b4 00 04 c0 00 02 19 04 28 b6 00 06 b1')
        raw.code = lambda _: dict(bytes=raw.body, max_stack=4, max_locals=5, handlers=[])
        shape = reference.REF.entry_shape(raw)
        self.assertEqual(ROUTE.family_for_raw(raw), 'reference_double')
        self.assertEqual(reference.REF.schema_for(shape), reference.REF.DOUBLE_ARGUMENT_SCHEMA)
        self.assertNotEqual(reference.REF.schema_for(shape), F.schema_for(shape))
        self.assertEqual(shape['expected_reference_maps'][-2]['local_slots'], [0, 1, 4])
        self.assertEqual(shape['ordered_call_expressions'][1]['arguments'],
                         [shape['ordered_call_expressions'][0], dict(parameter=2)])
        with self.assertRaises(ValueError):
            F.entry_shape(raw)


def proof_for(raw):
    shape = F.entry_shape(raw)
    return dict(integration.definition(raw), schema=F.schema_for(shape), entry_result_descriptor='V')


class InputBinding(unittest.TestCase):
    def setUp(self):
        raw = self.raw = InputCall()
        sample = self.sample = integration.OriginalCalls()
        sample.setUp()
        sample.proof = proof_for(raw)
        sample.slot['methods'][0].update(raw.methods[0])
        sample.review[0]['pc'] = 12
        sample.site.update(invocation_descriptor=raw.call['descriptor'], raw_parameter_type_ids=[4941, 4591, 109943],
                           user_parameter_type_ids=[4591, 109943], raw_argument_count=3, user_argument_count=2,
                           return_type_id=109944, occurrences=[dict(method_ordinal=0, PC=12, opcode=182)])

    def test_link_and_classdata(self):
        plan = self.sample.plan()
        self.assertEqual([r['pc'] for r in plan['ordinary_calls']], [12, 2])
        self.assertEqual(plan['bound_sites'][0]['arguments'], [4591, 109943])
        self.assertEqual(plan['bound_sites'][0]['result'], 109944)

    def test_count_and_signature_guards(self):
        self.sample.plan()
        for change in (dict(user_argument_count=3), dict(raw_argument_count=4),
                       dict(user_parameter_type_ids=[109943, 4591]), dict(return_type_id=109943)):
            with self.subTest(change=change), patch.dict(self.sample.site, change), self.assertRaises(ValueError):
                self.sample.plan()
        with patch.dict(self.sample.proof, schema=F.DOUBLE_SCHEMA), self.assertRaises(ValueError):
            self.sample.plan()
        self.sample.slot['methods'][0]['descriptor'] = '(' + OBJECT + 'D)V'
        with self.assertRaises(ValueError):
            self.sample.plan()

    def test_table_and_exact_runtime_identity(self):
        fixture = integration.BoundDefinition()
        fixture.setUp()
        fixture.slot['methods'][0].update(self.raw.methods[0])
        fixture.append()
        self.assertEqual(integration.API.bound_partition(fixture.view())[0]['slots'], [fixture.slot])
        proof = dict(self.sample.proof, class_file=fixture.slot['class_file'])
        api = integration.CLASS
        with patch.object(api, 'read', return_value=proof), patch.object(api, 'checked', return_value='proof'):
            api._bound_double_pair(fixture.slot)
            with patch.dict(proof, schema=F.DOUBLE_SCHEMA), self.assertRaises(ValueError):
                api._bound_double_pair(fixture.slot)

    def test_binary_packet_counts_values_not_jvm_slots(self):
        fixture = integration.BoundWrapper()
        fixture.setUp()
        fixture.site.update(arguments=[4591, 109943], result=109944)
        struct.pack_into('<2I', fixture.image.data, 2064, 2, 109944)
        struct.pack_into('<I', fixture.image.data, 2308, 109943)
        fixture.check()
        for offset, value in [(2064, 3), (2068, 109943), (2308, 109940)]:
            before = bytes(fixture.image.data)
            struct.pack_into('<I', fixture.image.data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                fixture.check()
            fixture.image.data[:] = before


if __name__ == '__main__':
    unittest.main()
