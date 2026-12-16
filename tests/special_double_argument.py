"""Double inputs use two JVM slots and a single raw x64 argument."""
import hashlib
import struct
import unittest
from unittest.mock import patch

import special_double as base
import special_double_integration as integration


F, OBJECT, MEMBER = base.F, base.OBJECT, base.MEMBER
ENTRY = f'({OBJECT * 3}D)V'
TARGET = f'({OBJECT * 2}D{MEMBER})V'


def original(*, entry=ENTRY, target=TARGET, instructions='2b 2c 29', temp=5, extra=0, stack=5):
    raw = base.original('V', 177)
    raw.methods[0]['descriptor'] = entry
    old = raw.member
    raw.member = lambda cp: dict(old(cp), descriptor=target) if cp == 3 else old(cp)
    # Store the derived MemberName above the incoming arguments.
    raw.code(None).update(max_locals=temp+1+extra, max_stack=stack,
                          bytes=bytes.fromhex(f'2a b80001 3a {temp:02x} {instructions} 19 {temp:02x} c00002 b80003 b1'))
    return raw


class DoubleArguments(unittest.TestCase):
    def test_slot_maps_and_argument_indices(self):
        raw = original()
        self.assertEqual(base.FLOW.FLOW.ROUTE.family_for_raw(raw), 'special')
        shape = F.entry_shape(raw)
        self.assertEqual(shape['input_reference_locals'], [0, 1, 2])
        self.assertEqual(shape['argument_count'], 4)
        self.assertEqual(shape['ordered_call_expressions'][-1]['arguments'][:-1],
                         [dict(parameter=i) for i in (1, 2, 3)])
        self.assertEqual(shape['expected_reference_maps'][-2:],
                         [dict(pc=14, local_slots=[0, 1, 2, 5], operand_values=[0, 1, 3]),
                          dict(pc=17, local_slots=[0, 1, 2, 5], operand_values=[])])

    def test_reference_after_two_doubles(self):
        shape = F.entry_shape(original(entry=f'({OBJECT * 2}DD{OBJECT})V',
                                       target=f'({OBJECT}DD{OBJECT}{MEMBER})V',
                                       instructions='2b 28 18 04 19 06', temp=7, stack=7))
        self.assertEqual(shape['input_reference_locals'], [0, 1, 6])
        self.assertEqual(shape['expected_reference_maps'][-2]['operand_values'], [0, 3, 4])
        self.assertEqual(shape['ordered_call_expressions'][-1]['arguments'][-2], dict(parameter=4))

    def test_double_store_and_reload(self):
        for code in ('29 4a 2b 2c 29', '29 39 06 2b 2c 18 06'):
            with self.subTest(code=code):
                shape = F.entry_shape(original(instructions=code, extra=2))
                self.assertEqual(shape['ordered_call_expressions'], F.entry_shape(original())['ordered_call_expressions'])

    def test_storing_on_either_half_invalidates_double(self):
        for index in (3, 4):
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, 'local load'):
                F.entry_shape(original(instructions=f'2a 3a {index:02x} 2b 2c 29'))

    def test_no_load_from_trailing_slot(self):
        for opcode in ('18', '19', '15'):
            with self.subTest(op=opcode), self.assertRaisesRegex(ValueError, 'local load'):
                F.entry_shape(original(instructions=f'2b 2c {opcode} 04'))

    def test_double_store_must_fit(self):
        with self.assertRaisesRegex(ValueError, 'local bound'):
            F.entry_shape(original(instructions='29 39 05 2b 2c 29'))

    def test_stack_and_local_budgets(self):
        with self.assertRaisesRegex(ValueError, 'maximum operand stack'):
            F.entry_shape(original(stack=4))
        with self.assertRaisesRegex(ValueError, 'input locals'):
            F.entry_shape(original(temp=3))

    def test_call_type_mismatch(self):
        with self.assertRaisesRegex(ValueError, 'operand type'):
            F.entry_shape(original(target=TARGET.replace('D', 'I')))

    def test_double_argument_does_not_make_an_ordinary_void_key_eligible(self):
        shape = F.entry_shape(original())
        self.assertTrue(F.double_proof(dict(entry_shape=shape, entry_result_descriptor='V')))
        shape['target_descriptor'] = TARGET.replace('D', 'I')
        self.assertFalse(F.double_proof(dict(entry_shape=shape, entry_result_descriptor='V')))


class SignatureAndLink(unittest.TestCase):
    def test_raw_count_and_jvm_slots(self):
        model = base.project(TARGET)
        raw = base.KEY.validate_model(model)
        self.assertEqual(struct.unpack_from('<3I', raw, 20), (4, 5, 12))
        self.assertEqual(model['full_parameter_type_IDs'], [1, 1, 11, 2])
        self.assertEqual(integration.INLINE.validate_model(model), raw)
        self.assertEqual(base.FLOW.SPECIAL._key(dict(invocation_descriptor=TARGET, key_model=model))[1], raw)
        self.assertEqual(base.FLOW.SPECIAL._descriptor(TARGET, terminal_member=True, allow_int_result=True),
                         [4591, 4591, 109943, 4939])

    def test_double_is_not_counted_as_one_jvm_slot_or_two_arguments(self):
        for offset, count in ((24, 4), (20, 5)):
            model = base.project(TARGET)
            raw = bytearray.fromhex(model['canonical_BSGN_hex'])
            struct.pack_into('<I', raw, offset, count)
            model.update(canonical_BSGN_hex=raw.hex(), canonical_BSGN_SHA256=hashlib.sha256(raw).hexdigest())
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, 'header'):
                base.KEY.validate_model(model)

    def test_results_and_consecutive_doubles(self):
        for result, ident in [('V', 12), ('D', 11), ('I', 8), (OBJECT, 1)]:
            with self.subTest(result=result):
                model = base.project(f'({OBJECT}DID{MEMBER}){result}')
                raw = base.KEY.validate_model(model)
                self.assertEqual(struct.unpack_from('<3I', raw, 20), (5, 7, ident))

    def test_ordinary_signature_domain_unchanged(self):
        with self.assertRaises(ValueError):
            base.BASE.project(base.BASE.fixture(TARGET))

    def test_original_identity_and_initializer(self):
        fixture = integration.API
        slot = dict(definition_profile=fixture.PROFILE, special_entry_source='proof', class_file='class',
                    runtime_class_name='java.lang.invoke.LambdaForm$DMH/0x0000000000000010', type_id=16,
                    methods=[dict(name='invokeSpecial', access=8, descriptor=ENTRY, code_sha256='entry'),
                             dict(name='<clinit>', access=8, descriptor='()V', code_sha256='init')])
        proof = dict(verified=True, profile=fixture.PROFILE, class_file='class', signature_kind=3,
                     entry_result_descriptor='V', entry_Code_SHA256='entry', initializer_Code_SHA256='init',
                     entry_shape=F.entry_shape(original()))
        api = integration.CLASS
        with patch.object(api, 'read', return_value=proof), patch.object(api, 'checked', return_value='proof'):
            api._special_double_pair(slot)
            slot['methods'][0]['descriptor'] = ENTRY.replace('D', 'I')
            with self.assertRaises(ValueError):
                api._special_double_pair(slot)


if __name__ == '__main__':
    unittest.main()
