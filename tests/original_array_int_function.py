"""Static IntFunction factories producing object references and arrays."""
import unittest

import original_static_lambda as fixture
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


def batch(*, bounded=False, fallback=False):
    data = fixture.batch()
    record = data[0][0]
    p = record['contract'] = contract()
    p['interface']['source_sha256'] = 'iface'
    p['implementation_member'].update(code_sha256='method', class_sha256='host')
    if bounded or fallback:
        captures = ['I', ARRAY, ELEMENT] if fallback else [ARRAY, 'I']
        prefix = '(' + ''.join(captures)
        p.update(captures=captures, capture_layout=F.E.capture_layout(captures),
                 factory_descriptor=prefix + ')Ljava/util/function/IntFunction;',
                 implementation_arguments=[*captures, 'I'])
        p['implementation']['descriptor'] = p['implementation_member']['descriptor'] = prefix + 'I)' + ELEMENT
    record['layout'] = F.capture_layout(p)
    for i, field in enumerate(record['layout']['fields']):
        field['id'] = 10 + i
    ctor, create, sam = record['methods']
    count = len(p['captures'])
    ctor.update(descriptor='(' + ''.join(p['captures']) + ')V', code_length=5 + 6 * count)
    create.update(descriptor=p['factory_descriptor'], code_length=8 + 2 * count)
    sam.update(descriptor=p['sam_descriptor'], code_length=6 + 4 * count)
    data[1]['per_record']['20'].update(type_ids={fixture.OBJ: 2, ELEMENT: 5, ARRAY: 8, 'I': 9},
        SAM_original_declarations=[dict(UID=16, holder=3, name='apply', descriptor=p['sam_descriptor'],
                                        access=0x401, original_Class_SHA256='iface')])
    data[1]['original_array_types'] = [dict(id=8, name=ARRAY, kind=3, parent_component=5)]
    data[4]['selected_methods']['13'] = dict(class_id=4, name='at', descriptor=p['implementation']['descriptor'],
                                              code_sha256='method', source_sha256='host')
    return data


BINDINGS = {'example/Host$Fn': 20, 'java/lang/Object': 2, 'example/Host': 4, fixture.L.INT_FUNCTION: 3}


def array_factory():
    data = batch()
    record = data[0][0]
    plan = record['contract']
    target = '(I)' + ARRAY
    plan.update(captures=[], capture_layout=F.E.capture_layout([]),
                factory_descriptor='()Ljava/util/function/IntFunction;',
                instantiated_descriptor=target, instantiated_result=ARRAY,
                implementation_arguments=['I'], implementation_result=ARRAY)
    plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = target
    record['layout'] = F.capture_layout(plan)
    ctor, create, sam = record['methods']
    ctor.update(descriptor='()V', code_length=5)
    create.update(descriptor=plan['factory_descriptor'], code_length=8)
    sam.update(code_length=6)
    data[4]['selected_methods']['13']['descriptor'] = target
    return data


def object_mapper(captures=()):
    data = array_factory()
    record = data[0][0]
    plan = record['contract']
    prefix = '(' + ''.join(captures)
    target = prefix + 'I)' + ELEMENT
    if captures:
        plan.update(captures=list(captures), capture_layout=F.E.capture_layout(list(captures)),
                    factory_descriptor=prefix + ')Ljava/util/function/IntFunction;',
                    implementation_arguments=[*captures, 'I'])
        record['layout'] = F.capture_layout(plan)
        for i, field in enumerate(record['layout']['fields']):
            field['id'] = 10 + i
        ctor, create, sam = record['methods']
        ctor.update(descriptor=prefix + ')V', code_length=5 + 6 * len(captures))
        create.update(descriptor=plan['factory_descriptor'], code_length=8 + 2 * len(captures))
        sam.update(code_length=6 + 4 * len(captures))
        ids = data[1]['per_record']['20']['type_ids']
        data[1]['original_classes'] = [dict(name=t[1:-1], type_id=ids[t]) for t in set(captures) | {ELEMENT}]
        plan['reference_loader_constraints'] = [
            dict(descriptor=t, host_type_id=ids[t], declaring_loader_type_id=ids[t])
            for t in [*captures, ELEMENT]]
    plan.update(instantiated_descriptor='(I)' + ELEMENT, instantiated_result=ELEMENT, implementation_result=ELEMENT)
    plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = target
    data[4]['selected_methods']['13']['descriptor'] = target
    del data[1]['per_record']['20']['type_ids'][ARRAY]
    del data[1]['original_array_types']
    return data


class ReferenceIntFunction(unittest.TestCase):
    def test_object_captures_precede_the_dynamic_int(self):
        for count in (1, 5, 15):
            with self.subTest(count=count):
                data = object_mapper([ELEMENT] * count)
                record = data[0][0]
                p = record['contract']
                self.assertTrue(F.reference_int_function(p))
                self.assertFalse(F.array_int_function(p))
                self.assertEqual(record['layout']['reference_prefix'], count)
                self.assertEqual(record['layout']['payload_bytes'], count * 8)
                raw = F.C.I.Source(F.generated_class(p))
                self.assertEqual([f['descriptor'] for f in raw.fields], [ELEMENT] * count)
                body = raw.code(raw.methods[2])['bytes']
                ops = list(F.C.I.stream(body))
                self.assertEqual([r['opcode'] for r in ops], [42, 180] * count + [21, 184, 176])
                self.assertEqual(body[4 * count + 1], 1)
                self.assertEqual(raw.member(ops[-2]['operand']['Constant'])['descriptor'],
                                 '(' + ELEMENT * count + 'I)' + ELEMENT)
                self.assertEqual(fixture.S.check_bindings(record, BINDINGS, data[1]), BINDINGS)
                self.assertEqual(fixture.L.project(*data)['edges'], [(40, 7), (41, 40), (42, 13)])

    def test_mapper_rejects_wrong_layout_or_illegal_capture(self):
        p = object_mapper([ELEMENT] * 5)[0][0]['contract']
        p['capture_layout']['fields'][2]['offset'] = 8
        self.assertFalse(F.reference_int_function(p))
        for captures in (['I'], [ARRAY], ['L;'], ['Lexample//Item;'], ['Lexample.Item;'], [ELEMENT] * 16):
            with self.subTest(captures=captures):
                plan = contract()
                prefix = '(' + ''.join(captures)
                plan.update(captures=captures, capture_layout=F.E.capture_layout(captures),
                            factory_descriptor=prefix + ')Ljava/util/function/IntFunction;',
                            implementation_arguments=[*captures, 'I'])
                target = prefix + 'I)' + ELEMENT
                plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = target
                self.assertFalse(F.reference_int_function(plan))

    def test_noncapturing_object_mapper(self):
        data = object_mapper()
        record = data[0][0]
        plan = record['contract']
        self.assertTrue(F.reference_int_function(plan))
        self.assertFalse(F.array_int_function(plan))
        self.assertTrue(F.domain(plan))
        raw = F.C.I.Source(F.generated_class(plan))
        self.assertFalse(raw.fields)
        body = raw.code(raw.methods[2])['bytes']
        ops = list(F.C.I.stream(body))
        self.assertEqual([(r['pc'], r['opcode']) for r in ops], [(0, 21), (2, 184), (5, 176)])
        self.assertEqual(body[1], 1)
        self.assertEqual(raw.member(ops[1]['operand']['Constant'])['descriptor'], '(I)' + ELEMENT)
        self.assertEqual(fixture.S.check_bindings(record, BINDINGS, data[1]), BINDINGS)
        self.assertEqual(fixture.L.project(*data)['edges'], [(40, 7), (41, 40), (42, 13)])

    def test_mapper_argument_and_result_are_distinct(self):
        for desc, bad in [('I', 5), (ELEMENT, 9), (ELEMENT, None), ('I', True), ('I', 3), (ELEMENT, -1)]:
            data = object_mapper()
            data[1]['per_record']['20']['type_ids'][desc] = bad
            with self.subTest(desc=desc, bad=bad), self.assertRaises(ValueError):
                fixture.S.check_bindings(data[0][0], BINDINGS, data[1])

    def test_reject_wrong_target_type_and_missing_ordinary_method(self):
        for section, key, value in [('implementation_member', 'descriptor', '(I)Ljava/lang/Object;'),
                                    ('implementation', 'reference_kind', 5),
                                    ('ordinary_target', 'CallerSensitive', True),
                                    ('ordinary_target', 'signature_polymorphic', True),
                                    ('implementation_member', 'access', 0x108)]:
            data = object_mapper()
            plan = data[0][0]['contract']
            plan[section][key] = value
            with self.subTest(section=section, key=key):
                self.assertFalse(F.reference_int_function(plan))
                with self.assertRaises(ValueError):
                    fixture.L.project(*data)

    def test_mapper_does_not_box_or_narrow(self):
        plan = object_mapper()[0][0]['contract']
        for key, bad in [('sam_arguments', ['J']), ('implementation_arguments', ['Ljava/lang/Integer;']),
                         ('captures', [ARRAY]), ('instantiated_result', 'Ljava/lang/Object;'),
                         ('primitive_type_adaptation', 'boxing'), ('sam_result', ELEMENT)]:
            with self.subTest(key=key):
                self.assertFalse(F.int_function(dict(plan, **{key: bad})))

    def test_mapper_rejects_bad_descriptors_and_array_results(self):
        for bad in ('V', '[I', 'L;', 'Lfoo//Bar;', 'Lfoo.Bar;', ARRAY):
            plan = object_mapper()[0][0]['contract']
            plan.update(instantiated_result=bad, implementation_result=bad, instantiated_descriptor='(I)' + bad)
            plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = '(I)' + bad
            with self.subTest(result=bad):
                self.assertFalse(F.reference_int_function(plan))


class ArrayIntFunction(unittest.TestCase):
    def test_array_result_passes_length_to_original_method(self):
        data = array_factory()
        record = data[0][0]
        plan = record['contract']
        self.assertTrue(F.array_int_function(plan))
        raw = F.C.I.Source(F.generated_class(plan))
        self.assertFalse(raw.fields)
        code = raw.code(raw.methods[2])['bytes']
        ops = list(F.C.I.stream(code))
        self.assertEqual([(op['pc'], op['opcode']) for op in ops], [(0, 21), (2, 184), (5, 176)])
        self.assertEqual(code[1], 1)
        self.assertEqual(raw.member(ops[1]['operand']['Constant'])['descriptor'], '(I)' + ARRAY)
        self.assertEqual(fixture.S.check_bindings(record, BINDINGS, data[1]), BINDINGS)
        self.assertEqual(fixture.L.project(*data)['edges'][-1], (42, 13))

    def test_array_result_requires_bound_component_and_distinct_int(self):
        for field, value in [('parent_component', 4), ('kind', 1), ('id', 7), ('name', '[I')]:
            data = array_factory()
            data[1]['original_array_types'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                fixture.S.check_bindings(data[0][0], BINDINGS, data[1])
        data = array_factory()
        data[1]['per_record']['20']['type_ids']['I'] = 8
        with self.assertRaises(ValueError):
            fixture.S.check_bindings(data[0][0], BINDINGS, data[1])

    def test_array_result_rejects_other_signatures_even_if_consistent(self):
        for result in [ELEMENT, '[I', '[[Lexample/Item;', '[L;', '[Lexample.Item;']:
            plan = array_factory()[0][0]['contract']
            target = '(I)' + result
            plan.update(instantiated_descriptor=target, instantiated_result=result, implementation_result=result)
            plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = target
            with self.subTest(result=result):
                self.assertFalse(F.array_int_function(plan))

    def test_array_result_rejects_mismatched_capture_or_conversion(self):
        plan = array_factory()[0][0]['contract']
        for key, value in [('captures', [ARRAY]), ('implementation_arguments', ['J']),
                           ('implementation_result', ELEMENT), ('primitive_type_adaptation', 'boxing'),
                           ('factory_descriptor', FACTORY), ('capture_layout', F.E.capture_layout([ARRAY]))]:
            with self.subTest(key=key):
                self.assertFalse(F.domain(dict(plan, **{key: value})))

    def test_bound_array_and_fallback_keep_declaration_order(self):
        data = batch(fallback=True)
        record = data[0][0]
        plan = record['contract']
        self.assertTrue(F.array_int_function(plan))
        self.assertTrue(load('normal-lambda-static-primitive-sam-source').primitive_sam_domain(plan))
        raw = F.C.I.Source(F.generated_class(plan))
        self.assertEqual([f['descriptor'] for f in raw.fields], ['I', ARRAY, ELEMENT])
        self.assertEqual([f['offset'] for f in record['layout']['fields']], [16, 0, 8])
        self.assertEqual(record['layout']['physical_field_order'], [1, 2, 0])
        code = raw.code(raw.methods[2])['bytes']
        self.assertEqual([op['opcode'] for op in F.C.I.stream(code)], [42, 180] * 3 + [21, 184, 176])
        self.assertEqual(code[13], 1)
        self.assertEqual(fixture.S.check_bindings(record, BINDINGS, data[1]), BINDINGS)
        self.assertEqual(fixture.L.project(*data)['edges'][-1], (42, 13))

    def test_fallback_must_match_element_and_capture_order(self):
        for captures in (['I', ARRAY, fixture.OBJ], ['I', ELEMENT, ARRAY], [ARRAY, 'I', ELEMENT],
                         ['I', '[' + fixture.OBJ, ELEMENT], ['J', ARRAY, ELEMENT]):
            p = batch(fallback=True)[0][0]['contract']
            prefix = '(' + ''.join(captures)
            p.update(captures=captures, capture_layout=F.E.capture_layout(captures),
                     factory_descriptor=prefix + ')Ljava/util/function/IntFunction;',
                     implementation_arguments=[*captures, 'I'])
            p['implementation']['descriptor'] = p['implementation_member']['descriptor'] = prefix + 'I)' + ELEMENT
            with self.subTest(captures=captures):
                self.assertFalse(F.array_int_function(p))

    def test_fallback_requires_original_component_binding(self):
        data = batch(fallback=True)
        data[1]['original_array_types'][0]['parent_component'] = 2
        with self.assertRaises(ValueError):
            fixture.S.check_bindings(data[0][0], BINDINGS, data[1])

    def test_integer_capture_precedes_dynamic_index(self):
        data = batch(bounded=True)
        record = data[0][0]
        plan = record['contract']
        self.assertTrue(F.array_int_function(plan))
        self.assertTrue(load('normal-lambda-static-primitive-sam-source').primitive_sam_domain(plan))
        raw = F.C.I.Source(F.generated_class(plan))
        self.assertEqual([f['descriptor'] for f in raw.fields], [ARRAY, 'I'])
        code = raw.code(raw.methods[2])['bytes']
        self.assertEqual([(op['pc'], op['opcode']) for op in F.C.I.stream(code)],
                         [(0, 42), (1, 180), (4, 42), (5, 180), (8, 21), (10, 184), (13, 176)])
        self.assertEqual(code[9], 1)
        self.assertEqual(fixture.S.check_bindings(record, BINDINGS, data[1]), BINDINGS)
        self.assertEqual(fixture.L.project(*data)['edges'][-1], (42, 13))

    def test_reject_integer_capture_substitution_or_reordering(self):
        plan = batch(bounded=True)[0][0]['contract']
        for key, value in [('captures', ['I', ARRAY]), ('captures', [ARRAY, 'Z']),
                           ('implementation_arguments', [ARRAY, 'I']), ('factory_descriptor', FACTORY)]:
            with self.subTest(key=key):
                self.assertFalse(F.domain(dict(plan, **{key: value})))
        plan['capture_layout']['fields'][1]['reference'] = True
        self.assertFalse(F.array_int_function(plan))

    def test_capture_field_and_component_binding(self):
        data = batch()
        record = data[0][0]
        old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        new = dict(type_capacity=21, method_capacity=43, field_capacity=11, new_capture_fields=1,
                   new_reference_fields=1, new_scalar_fields=0, **{'old_' + k: v for k, v in old.items()})
        self.assertEqual(fixture.S.check_tail([record], old, new), [20])
        self.assertEqual(fixture.S.check_bindings(record, BINDINGS, data[1]), BINDINGS)
        record['layout']['fields'][0]['offset'] = 8
        with self.assertRaises(ValueError):
            fixture.S.check_tail([record], old, new)

    def test_reject_wrong_component_or_index(self):
        for key, value in [('parent_component', 6), ('id', 9), ('kind', 2), ('name', '[I')]:
            data = batch()
            data[1]['original_array_types'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                fixture.S.check_bindings(data[0][0], BINDINGS, data[1])
        data = batch()
        data[1]['per_record']['20']['type_ids']['I'] = 5
        with self.assertRaises(ValueError):
            fixture.S.check_bindings(data[0][0], BINDINGS, data[1])

    def test_verified_dispatch_calls_original_static_target(self):
        data = batch()
        projected = fixture.L.project(*data)
        self.assertEqual(projected['edges'], [(40, 7), (41, 40), (42, 13)])
        self.assertEqual(projected['tables'][0]['appended'], [dict(receiver=20, target=42)])
        data[4]['selected_methods']['13']['code_sha256'] = 'other'
        with self.assertRaises(ValueError):
            fixture.L.project(*data)

    def test_dispatch_requires_exact_array_callback(self):
        for key, value in [('captures', []), ('instantiated_result', 'Ljava/lang/Object;'),
                           ('primitive_type_adaptation', 'boxing')]:
            data = batch()
            data[0][0]['contract'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                fixture.L.project(*data)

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
