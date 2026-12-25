"""Boolean captures through static Function.apply, including the normal class layout."""
from copy import deepcopy
import unittest

import original_static_lambda as fixture


META = fixture.load('original-callback-metadata')
ASM = fixture.load('normal-lambda-static-cohort-assembly')
F = ASM.F
ARG, RESULT = 'Lexample/Key;', 'Lexample/Value;'


def sample(captures=('Z',)):
    record, normal = fixture.sample()
    p = record['contract']
    captures = list(captures)
    prefix = '(' + ''.join(captures) + ')'
    descriptor = '(' + ''.join(captures) + ARG + ')' + RESULT
    classes = {fixture.OBJ: 2, ARG: 5, RESULT: 6}
    p.update(rule=F.E.RULE, captures=captures, factory_descriptor=prefix + 'L' + fixture.FUNCTION + ';',
             instantiated_arguments=[ARG], instantiated_descriptor='(' + ARG + ')' + RESULT,
             instantiated_result=RESULT, implementation_arguments=captures + [ARG], implementation_result=RESULT,
             ordinary_target=dict(class_sha256='owner', CallerSensitive=False, signature_polymorphic=False),
             primitive_type_adaptation='exact_descriptor_identity_only', capture_layout=F.E.capture_layout(captures))
    p['implementation'].update(name='convert', interface=False, descriptor=descriptor)
    p['implementation_member'].update(name='convert', descriptor=descriptor, access=0x100a,
                                      class_sha256='owner', code_sha256='code')
    p['reference_loader_constraints'] = [
        dict(descriptor=d, host_type_id=classes[d], declaring_loader_type_id=classes[d])
        for d in captures + [ARG, RESULT] if d in classes]
    record['methods'][0]['descriptor'] = prefix + 'V'
    record['methods'][1]['descriptor'] = p['factory_descriptor']
    record['layout'] = deepcopy(p['capture_layout'])
    for i, field in enumerate(record['layout']['fields']):
        field['id'] = 10 + i
    normal['original_classes'] = [dict(name=d[1:-1], type_id=i) for d, i in classes.items()]
    normal['per_record']['20']['type_ids'] = {**classes, 'Z': 7}
    bindings = {'example/Host$Fn': 20, 'example/Host': 4, 'java/lang/Object': 2,
                fixture.FUNCTION: 3, 'example/Key': 5}
    return record, bindings, normal


class BooleanFunction(unittest.TestCase):
    def test_generated_code_reads_capture_before_cast_and_static_call(self):
        plan = sample()[0]['contract']
        self.assertTrue(F.boolean_capture_function(plan))
        self.assertTrue(ASM.BOOLEAN.domain(plan))
        raw = F.C.I.Source(F.generated_class(plan))
        self.assertEqual([(m['name'], m['descriptor']) for m in raw.methods],
                         [('<init>', '(Z)V'), ('$capture', plan['factory_descriptor']), fixture.L.APPLY])
        ctor, factory, apply = [list(F.C.I.stream(raw.code(m)['bytes'])) for m in raw.methods]
        self.assertEqual([o['opcode'] for o in ctor], [42, 183, 42, 21, 181, 177])
        self.assertEqual([o['opcode'] for o in factory], [187, 89, 21, 183, 176])
        self.assertEqual([o['opcode'] for o in apply], [42, 180, 25, 192, 184, 176])
        self.assertEqual(raw.member(apply[1]['operand']['Constant'])['descriptor'], 'Z')
        self.assertEqual(raw.member(apply[4]['operand']['Constant'])['descriptor'], '(Z' + ARG + ')' + RESULT)
        self.assertEqual(apply[4]['pc'], 9)

    def test_boolean_field_is_one_byte_outside_the_gc_prefix(self):
        record, bindings, normal = sample()
        old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        new = dict(type_capacity=21, method_capacity=43, field_capacity=11, new_capture_fields=1,
                   new_reference_fields=0, new_scalar_fields=1, **{'old_' + k: v for k, v in old.items()})
        self.assertEqual(META.check_tail([record], old, new), [20])
        self.assertEqual(META.check_bindings(record, bindings, normal), bindings)
        self.assertEqual(record['layout']['payload_bytes'], 1)
        for key, value in [('storage_bytes', 4), ('reference', True), ('offset', 1)]:
            other = deepcopy(record)
            other['layout']['fields'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                META.check_bindings(other, bindings, normal)

    def test_mixed_captures_keep_declaration_order_and_reference_prefix(self):
        record, bindings, normal = sample(['Z', fixture.OBJ, 'Z'])
        self.assertEqual(META.check_bindings(record, bindings, normal), bindings)
        self.assertEqual(record['layout']['reference_prefix'], 1)
        self.assertEqual([f['offset'] for f in record['layout']['fields']], [8, 0, 9])
        self.assertEqual(record['contract']['implementation_arguments'], ['Z', fixture.OBJ, 'Z', ARG])
        self.assertEqual(ASM.BOOLEAN.marshal_bounds(record['contract'])['SAM_target_cells'], 4)

    def test_exact_boolean_and_reference_types_only(self):
        for captures in (['I'], ['B'], ['Z', 'I'], ['Z', 'J'], [fixture.OBJ]):
            with self.subTest(captures=captures):
                self.assertFalse(F.boolean_capture_function(sample(captures)[0]['contract']))
        for key, value in [('implementation_arguments', [ARG, 'Z']), ('instantiated_result', 'Z'),
                           ('implementation_result', fixture.OBJ), ('sam_result', RESULT),
                           ('sam_name', 'accept'), ('instantiated_arguments', ['I']),
                           ('primitive_type_adaptation', 'boxing'), ('factory_descriptor', fixture.FACTORY)]:
            p = sample()[0]['contract']
            p[key] = value
            with self.subTest(key=key):
                self.assertFalse(F.domain(p))
                self.assertFalse(META._supported(p))

    def test_target_must_match_ordinary_static_method(self):
        for key, field, value in [('implementation', 'reference_kind', 5), ('implementation', 'interface', True),
                                  ('implementation_member', 'name', 'other'), ('implementation_member', 'access', 2),
                                  ('implementation_member', 'access', 0x109), ('implementation_member', 'code_sha256', None),
                                  ('ordinary_target', 'CallerSensitive', True), ('ordinary_target', 'class_sha256', 'other'),
                                  ('ordinary_target', 'signature_polymorphic', True)]:
            p = sample()[0]['contract']
            p[key][field] = value
            with self.subTest(key=key, field=field):
                self.assertFalse(F.boolean_capture_function(p))

    def test_reject_primitive_id_alias_or_mismatched_argument_and_return_loaders(self):
        for value in (2, 3, 5, 6, 20, None):
            record, bindings, normal = sample()
            normal['per_record']['20']['type_ids']['Z'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                META.check_bindings(record, bindings, normal)
        for index in range(2):
            record, bindings, normal = sample()
            record['contract']['reference_loader_constraints'][index]['declaring_loader_type_id'] = 15
            with self.subTest(index=index), self.assertRaises(ValueError):
                META.check_bindings(record, bindings, normal)

    def test_constructor_and_target_share_sixteen_cell_limit(self):
        plan = sample(['Z'] * 15)[0]['contract']
        self.assertTrue(F.boolean_capture_function(plan))
        self.assertEqual(ASM.BOOLEAN.marshal_bounds(plan)['argv_end_exclusive'], 192)
        self.assertFalse(F.boolean_capture_function(sample(['Z'] * 16)[0]['contract']))
