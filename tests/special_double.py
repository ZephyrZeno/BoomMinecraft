"""Data flow and full signature keys for double-returning DMH calls."""
import copy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HERE = Path(__file__).resolve().parent
BASE = load('double_special_fixtures', HERE / 'method_handle_link_special_source.py')
FLOW = load('double_flow', HERE.parent / 'scripts/lookup-field-flow-support.py')
F = FLOW.SPECIAL.F
KEY = FLOW.SPECIAL.D
OBJECT, MEMBER = F.OBJECT, F.MEMBER
SITE = f'({OBJECT}{OBJECT}{MEMBER})D'


def original(result='D', opcode=175):
    # Synthetic constant pool and locals. The entry supplies the receiver and
    # a second user argument, followed by the helper's MemberName.
    calls = {
        1: ('DirectMethodHandle', 'internalMemberName', f'({OBJECT}){OBJECT}'),
        3: ('MethodHandle', 'linkToSpecial', SITE[:-1] + result),
    }

    def member(index):
        owner, name, descriptor = calls[index]
        return dict(owner='java/lang/invoke/' + owner, name=name, descriptor=descriptor, interface=False)

    body = dict(handlers=[], max_locals=4, max_stack=3,
                bytes=bytes.fromhex('2a b80001 4e 2b 2c 2d c00002 b80003') + bytes([opcode]))
    method = dict(name='invokeSpecial', access=8, descriptor=f'({OBJECT * 3}){result}')
    return SimpleNamespace(name='java/lang/invoke/LambdaForm$DMH', methods=[method], code=lambda _: body,
                           cp=[None, (10,), (7,), (10,)], class_name=lambda _: 'java/lang/invoke/MemberName',
                           member=member)


def project(descriptor=SITE, **overrides):
    fixture = BASE.fixture(descriptor)
    with patch.object(BASE, 'API', KEY):
        return BASE.project(fixture, **overrides)


class SpecialDoubleFlow(unittest.TestCase):
    def test_dispatch_and_return_roots(self):
        raw = original()
        self.assertEqual(FLOW.FLOW.ROUTE.family_for_raw(raw), 'special')
        shape = F.entry_shape(raw)
        self.assertEqual(shape['target_descriptor'], SITE)
        maps = shape['expected_reference_maps']
        self.assertEqual(maps[-2]['operand_values'], [0, 1, 2])
        self.assertEqual(maps[-1], dict(pc=14, local_slots=[0, 1, 2, 3], operand_values=[]))

    def test_other_special_returns_remain_distinct(self):
        for descriptor, opcode, roots in [('V', 177, []), (OBJECT, 176, [0]), ('I', 172, [])]:
            with self.subTest(result=descriptor):
                shape = F.entry_shape(original(descriptor, opcode))
                self.assertEqual(shape['expected_reference_maps'][-1]['operand_values'], roots)

    def test_no_wrong_return_opcode(self):
        for opcode in (172, 173, 174, 176, 177):
            with self.subTest(opcode=opcode), self.assertRaises(ValueError):
                F.entry_shape(original('D', opcode))

    def test_result_must_match_call(self):
        raw = original()
        raw.methods[0]['descriptor'] = f'({OBJECT * 3})I'
        with self.assertRaisesRegex(ValueError, 'matching result'):
            F.entry_shape(raw)

    def test_category_two_cannot_be_duplicated_as_one_slot(self):
        raw = original()
        body = raw.code(None)
        body['bytes'] = body['bytes'][:-1] + bytes([89, 175])
        with self.assertRaisesRegex(ValueError, 'category-1'):
            F.entry_shape(raw)

    def test_stack_budget_is_in_slots(self):
        raw = original()
        body = raw.code(None)
        # Two scalar pushes after linkToSpecial would use four slots, not three.
        body['bytes'] = body['bytes'][:-1] + bytes([3, 3, 59, 59, 175])
        with self.assertRaisesRegex(ValueError, 'maximum operand stack'):
            F.entry_shape(raw)
        body['max_stack'] = 4
        self.assertEqual(F.entry_shape(raw)['entry_result_descriptor'], 'D')

    def test_does_not_widen_input_types(self):
        for kind in ('J', 'F', 'Z', '[D'):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                F.entry_parameters(f'({OBJECT}{OBJECT}{kind})D')

    def test_control_must_come_from_original_helper(self):
        raw = original()
        body = raw.code(None)
        body['bytes'] = body['bytes'].replace(b'\x2d', b'\x2a')
        with self.assertRaisesRegex(ValueError, 'unrelated MemberName'):
            F.entry_shape(raw)

    def test_dmh_name_required(self):
        raw = original()
        raw.name = 'java/lang/invoke/LambdaForm$MH'
        with self.assertRaises(ValueError):
            FLOW.FLOW.ROUTE.family_for_raw(raw)


class SpecialDoubleKey(unittest.TestCase):
    def test_original_signature_and_result(self):
        model = project()
        self.assertEqual(model['full_parameter_type_IDs'], [1, 1, 2])
        self.assertEqual(model['full_return_type_ID'], 11)
        self.assertEqual(model['signature_kind'], 3)
        self.assertEqual(KEY.validate_model(model), bytes.fromhex(model['canonical_BSGN_hex']))
        self.assertEqual(FLOW.SPECIAL._key(dict(key_model=model, invocation_descriptor=SITE))[0], model)

    def test_requires_double_result_without_double_inputs(self):
        for result in ('F', 'J', 'I', 'V', OBJECT):
            with self.subTest(result=result), self.assertRaises(ValueError):
                project(SITE[:-1] + result)

    def test_wrong_sort(self):
        fixture = BASE.fixture(SITE)
        fixture.sorts[11] = 8
        with self.assertRaises(ValueError):
            project(sorts=bytes(fixture.sorts))

    def test_no_relabelled_key(self):
        model = project()
        for change in [dict(descriptor=SITE[:-1] + 'I'), dict(full_return_type_ID=8),
                       dict(signature_kind=1), dict(canonical_return_type_ID=1),
                       dict(canonical_BSGN_SHA256='0'*64), dict(name='linkToVirtual')]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                KEY.validate_model(dict(model, **change))

    def test_canonical_id_cannot_alias_reference(self):
        model = copy.deepcopy(project())
        model['canonical_type_ids']['Object'] = model['canonical_type_ids']['D']
        with self.assertRaises(ValueError):
            KEY.validate_model(model)

    def test_key_requires_exact_parameter_order(self):
        model = project(f'({OBJECT}I{OBJECT}{MEMBER})D')
        self.assertEqual(model['user_parameter_type_IDs'], [1, 8, 1])
        model['descriptor'] = f'({OBJECT}{OBJECT}I{MEMBER})D'
        with self.assertRaisesRegex(ValueError, 'descriptor'):
            KEY.validate_model(model)

    def test_does_not_widen_other_profiles(self):
        with self.assertRaises(ValueError):
            BASE.project(BASE.fixture(SITE))
        with self.assertRaises(ValueError):
            FLOW.SPECIAL._descriptor(SITE, terminal_member=True)
        self.assertEqual(FLOW.SPECIAL._descriptor(SITE, terminal_member=True, allow_int_result=True),
                         [4591, 4591, 4939])


if __name__ == '__main__':
    unittest.main()
