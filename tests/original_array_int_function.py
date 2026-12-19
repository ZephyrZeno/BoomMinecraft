"""Static IntFunction factories that capture one array of references."""
import unittest

from original_static_lambda import load, sample


F = load('normal-lambda-static-cohort-source')
ELEMENT = 'Lexample/Item;'
ARRAY = '[' + ELEMENT
FACTORY = '(' + ARRAY + ')Ljava/util/function/IntFunction;'
TARGET = '(' + ARRAY + 'I)' + ELEMENT


def contract():
    plan = sample()[0]['contract']
    plan.update(rule=F.E.RULE, captures=[ARRAY], capture_layout=F.E.capture_layout([ARRAY]),
                factory_descriptor=FACTORY, sam_name='apply', sam_descriptor='(I)Ljava/lang/Object;',
                sam_arguments=['I'], sam_result='Ljava/lang/Object;', instantiated_arguments=['I'],
                instantiated_descriptor='(I)' + ELEMENT, instantiated_result=ELEMENT,
                implementation_arguments=[ARRAY, 'I'], implementation_result=ELEMENT,
                primitive_type_adaptation='exact_descriptor_identity_only',
                ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False))
    plan['interface']['name'] = 'java/util/function/IntFunction'
    plan['implementation'].update(name='at', descriptor=TARGET, interface=False)
    plan['implementation_member'].update(name='at', descriptor=TARGET)
    return plan


class ArrayIntFunction(unittest.TestCase):
    def test_array_capture_and_int_parameter(self):
        plan = contract()
        self.assertTrue(F.array_int_function(plan))
        raw = F.C.I.Source(F.generated_class(plan))
        self.assertEqual([m['descriptor'] for m in raw.methods],
                         ['(' + ARRAY + ')V', FACTORY, '(I)Ljava/lang/Object;'])
        self.assertEqual([f['descriptor'] for f in raw.fields], [ARRAY])
        code = raw.code(raw.methods[2])['bytes']
        ops = list(F.C.I.stream(code))
        self.assertEqual([(op['pc'], op['opcode']) for op in ops],
                         [(0, 42), (1, 180), (4, 21), (6, 184), (9, 176)])
        self.assertEqual(code[5], 1)
        self.assertEqual(raw.member(ops[3]['operand']['Constant'])['descriptor'], TARGET)
        self.assertEqual(F.capture_layout(plan)['reference_prefix'], 1)

    def test_reject_wrong_array_and_result_type(self):
        for key, value in [('captures', []), ('captures', ['[I']), ('captures', [ARRAY, ARRAY]),
                           ('implementation_result', 'Ljava/lang/Object;'), ('instantiated_result', '[I'),
                           ('instantiated_result', 'L;'), ('implementation_arguments', ['I', ARRAY]),
                           ('factory_descriptor', '()Ljava/util/function/IntFunction;')]:
            with self.subTest(key=key, value=value):
                self.assertFalse(F.domain(dict(contract(), **{key: value})))

    def test_reject_boxing_or_numeric_changes(self):
        for key, value in [('sam_arguments', ['J']), ('sam_descriptor', '(I)I'),
                           ('instantiated_arguments', ['Ljava/lang/Integer;']),
                           ('instantiated_descriptor', '(J)' + ELEMENT),
                           ('primitive_type_adaptation', 'boxing')]:
            with self.subTest(key=key):
                self.assertFalse(F.domain(dict(contract(), **{key: value})))

    def test_reject_mismatched_layout(self):
        for key, value in [('payload_bytes', 4), ('reference_prefix', 0), ('physical_field_order', [1])]:
            plan = contract()
            plan['capture_layout'][key] = value
            with self.subTest(key=key):
                self.assertFalse(F.domain(plan))

    def test_reject_unsafe_or_unrelated_target(self):
        for section, key, value in [('implementation', 'reference_kind', 5),
                                    ('implementation_member', 'access', 0x108),
                                    ('implementation_member', 'name', 'other'),
                                    ('implementation', 'owner', 'other/Host'),
                                    ('ordinary_target', 'CallerSensitive', True),
                                    ('ordinary_target', 'signature_polymorphic', True)]:
            plan = contract()
            plan[section][key] = value
            with self.subTest(section=section, key=key):
                self.assertFalse(F.domain(plan))


if __name__ == '__main__':
    unittest.main()
