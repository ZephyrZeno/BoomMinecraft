"""Exercise the bound invokeBasic path with independent synthetic constant-pool indices."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUTE = load('lookup-request-preflight-source')
F = ROUTE.BOUND
SUPPORT = load('derived-lambdaform-bound-typed-support-source')
OBJECT = F.OBJECT
HOLDER = 'java/lang/invoke/BoundMethodHandle$Species_L'
HANDLE = 'java/lang/invoke/MethodHandle'


class BoundCall:
    """Load a bound field and invoke a handle with zero or one user argument."""
    name = 'java/lang/invoke/LambdaForm$BMH'

    def __init__(self, parameters=OBJECT, result='D', exit_op=175):
        self.methods = [dict(name='reinvoke', descriptor='(' + OBJECT + parameters + ')' + result, access=8),
                        dict(name='<clinit>', descriptor='()V', access=8)]
        self.cp = [None, (7,), (9,), (7,), (10,)]
        self.field = dict(owner=HOLDER, name='argL0', descriptor=OBJECT)
        self.call = dict(owner=HANDLE, name='invokeBasic', descriptor='(' + parameters + ')' + result, interface=False)
        self.body = bytes([42, 192, 0, 1, 180, 0, 2, 192, 0, 3])
        if parameters:
            self.body += bytes([27 if parameters == 'I' else 43])
        self.body += bytes([182, 0, 4, exit_op])
        self.max_stack = 2

    def code(self, method):
        return dict(bytes=self.body, max_locals=2, max_stack=self.max_stack, handlers=[])

    def class_name(self, index):
        return {1: HOLDER, 3: HANDLE}[index]

    def member(self, index):
        return {2: self.field, 4: self.call}[index]


class DoubleResult(unittest.TestCase):
    def test_precise_maps_at_call_and_return(self):
        raw = BoundCall()
        shape = F.entry_shape(raw)
        self.assertEqual(ROUTE.family_for_raw(raw), 'bound_double')
        self.assertEqual(ROUTE.proof_schema('bound_double'), F.schema_for(shape))
        self.assertEqual(shape['expected_reference_maps'][-2:], [
            dict(pc=11, local_slots=[0, 1], operand_values=[0, 1]),
            dict(pc=14, local_slots=[0, 1], operand_values=[])])
        self.assertEqual(shape['result_expression'], shape['ordered_call_expressions'][0])
        self.assertEqual(shape['result_expression']['arguments'], [dict(parameter=1)])
        self.assertEqual(shape['invoke_sites'][0]['constant'], 4)

    def test_primitive_argument_is_not_a_root(self):
        shape = F.entry_shape(BoundCall('I'))
        self.assertEqual(shape['expected_reference_maps'][-2:],
                         [dict(pc=11, local_slots=[0], operand_values=[0]),
                          dict(pc=14, local_slots=[0], operand_values=[])])
        self.assertEqual(SUPPORT.argument_types('(I)D'), [109940])
        self.assertEqual(SUPPORT.return_type_id('(I)D'), 109943)

    def test_double_return_takes_two_slots_even_without_arguments(self):
        raw = BoundCall('')
        self.assertEqual(F.entry_shape(raw)['return_PC'], 13)
        raw.max_stack = 1
        with self.assertRaisesRegex(ValueError, 'two Java stack slots'):
            F.entry_shape(raw)

    def test_only_double_is_admitted_as_a_wide_argument_and_result(self):
        self.assertEqual(SUPPORT.argument_types('(D)D'), [109943])
        self.assertEqual(SUPPORT.return_type_id('(D)D'), 109943)
        for descriptor in ('([D)D', '(J)D', '(F)D', '(I)J', '(I)F'):
            with self.subTest(descriptor=descriptor), self.assertRaises(ValueError):
                SUPPORT.return_type_id(descriptor)

    def test_no_double_authority_for_other_families(self):
        raw = BoundCall()
        for name in ('java/lang/invoke/LambdaForm$MH', 'java/lang/invoke/LambdaForm$DMH'):
            raw.name = name
            with self.subTest(name=name), self.assertRaises(ValueError):
                F.entry_shape(raw)
        with self.assertRaises(ValueError):
            F.signature('(' + OBJECT + ')D')

    def test_wrong_terminal_opcode(self):
        for opcode in (172, 173, 174, 176, 177):
            with self.subTest(opcode=opcode), self.assertRaises(ValueError):
                F.entry_shape(BoundCall(exit_op=opcode))

    def test_reference_or_integer_cannot_supply_a_double(self):
        for result in (OBJECT, 'I', 'V'):
            raw = BoundCall()
            raw.call['descriptor'] = '(' + OBJECT + ')' + result
            with self.subTest(result=result), self.assertRaises(ValueError):
                F.entry_shape(raw)

    def test_cannot_duplicate_or_discard_double(self):
        for tail in ([89, 175], [87, 175], [175, 177], [76, 43, 175]):
            raw = BoundCall()
            raw.body = raw.body[:-1] + bytes(tail)
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                F.entry_shape(raw)

    def test_existing_bound_results(self):
        for result, opcode in ((OBJECT, 176), ('I', 172), ('V', 177)):
            with self.subTest(result=result):
                shape = F.entry_shape(BoundCall(result=result, exit_op=opcode))
                self.assertEqual(F.schema_for(shape), F.SCHEMA)
                roots = shape['expected_reference_maps'][-1]['operand_values']
                self.assertEqual(roots, [0] if result == OBJECT else [])

    def test_preserve_original_field_and_method_checks(self):
        for attr, key, value in [('field', 'owner', HANDLE), ('field', 'descriptor', 'D'),
                                 ('call', 'name', 'invokeExact'), ('call', 'interface', True)]:
            raw = BoundCall()
            getattr(raw, attr)[key] = value
            with self.subTest(attr=attr, key=key), self.assertRaises(ValueError):
                F.entry_shape(raw)

    def test_exact_return_type_and_occurrence(self):
        shape = F.entry_shape(BoundCall())
        label = 'boom_derived_basic_30_4'
        declaration = dict(holder=4941, declared_slot=4, declaration_uid=46746)
        data = dict(label=label, invocation_descriptor='(' + OBJECT + ')D', source_opcode=182)
        site = dict(data, constant=4, mode=2, user_parameter_type_ids=[4591], user_argument_count=1,
                    raw_parameter_type_ids=[4941, 4591], raw_argument_count=2, return_type_id=109943,
                    caller_type_id=30, original_declaration_uid=46746,
                    occurrences=[dict(method_ordinal=0, PC=11, opcode=182)],
                    entry_point='boom_mhn_invoke_exact_external')
        proof = dict(data, declaration_uid=46746, source_callsite_mode=2, original_source='source',
                     original_declaration=declaration, source_PC_occurrences=[11])
        binding = dict(declaration, label=label, constant=4, kind='SignaturePolymorphic', source_proof='proof')
        slot = dict(definition=dict(runtime_type_id=30), bindings=[binding], call_sites=[site])
        with patch.object(SUPPORT.F.N, 'read', return_value=proof):
            SUPPORT.validate_sites(slot, shape, 'source', declaration)
            for change in (dict(return_type_id=4591), dict(return_type_id=109940), dict(occurrences=[]),
                           dict(raw_parameter_type_ids=[4591, 4591])):
                slot['call_sites'] = [dict(site, **change)]
                with self.subTest(change=change), self.assertRaises(ValueError):
                    SUPPORT.validate_sites(slot, shape, 'source', declaration)


if __name__ == '__main__':
    unittest.main()
