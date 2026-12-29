"""Generated callback identities are checked independently of the assembly writer."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load
from original_boolean_constructor import REFERENCE, VALUE, mixed_factory
from original_captured_factories import OBJECT, SET, consumer, interface_plan, private_supplier


META = load('original-callback-metadata')


def fixture(bound=True):
    p = interface_plan() if bound else consumer()
    p.update(host=dict(class_id=3, name='p/Host'), constant=6, binding_label='boom_batch_call_3_6_186')
    p['interface']['class_id'] = 4
    p['implementation_member']['class_id'] = 5 if bound else 3
    p['reference_loader_constraints'] = [dict(descriptor=SET, host_type_id=5, declaring_loader_type_id=5)]
    if bound:
        p['invocation'].update(effective_arguments=[SET, OBJECT], declared_arguments=[OBJECT])
        p['reference_loader_constraints'].append(dict(descriptor=OBJECT, host_type_id=1, declaring_loader_type_id=1))
    layout = META.M.capture_layout(p)
    layout['fields'] = [dict(field, id=20 + i) for i, field in enumerate(layout['fields'])]
    signatures = [('<init>', '(' + ''.join(p['captures']) + ')V'),
                  ('$capture', p['factory_descriptor']), ('accept', p['sam_descriptor'])]
    methods = [dict(class_id=10, id=30 + i, name=name, descriptor=d)
               for i, (name, d) in enumerate(signatures)]
    record = dict(type_id=10, class_id=10, contract=p, methods=methods, layout=layout,
                  object_constructor=dict(class_id=1))
    ids = {OBJECT: 1, 'Lp/Host;': 3, SET: 5, 'Lp/Key;': 6, '[Lp/Value;': 7}
    classes = [dict(name=name[1:-1], type_id=uid) for name, uid in ids.items() if name.startswith('L')]
    proof = dict(host_type_id=3, interface_type_id=4, type_ids=ids)
    normal = dict(per_record={'10': proof}, original_classes=classes,
                  original_array_types=[dict(name='[Lp/Value;', id=7, kind=3)])
    bindings = {p['generated_name']: 10, 'java/lang/Object': 1, p['interface']['name']: 4, 'p/Key': 6}
    bindings.update({'java/util/Set': 5} if bound else {'p/Host': 3, '[Lp/Value;': 7})
    return record, bindings, normal


def repeated_interface():
    plan = private_supplier()
    api = 'Lp/Api;'
    plan.update(captures=[api, api], implementation_arguments=[api, api],
                factory_descriptor='(' + api + api + ')Ljava/util/function/Supplier;')
    for key in ('implementation', 'implementation_member'):
        plan[key]['descriptor'] = '(' + api + ')' + OBJECT
    plan['invocation'].update(declared_arguments=[api], effective_arguments=[api, api])
    plan['interface']['class_id'] = 4
    plan['reference_loader_constraints'] = [
        dict(descriptor=d, host_type_id=i, declaring_loader_type_id=i)
        for d, i in ((api, 2), (api, 2), (OBJECT, 1))]
    record, _, normal = fixture()
    layout = META.M.capture_layout(plan)
    layout['fields'] = [dict(field, id=20 + i) for i, field in enumerate(layout['fields'])]
    record.update(contract=plan, layout=layout)
    for method, (name, descriptor) in zip(record['methods'], (
            ('<init>', '(' + api + api + ')V'), ('$capture', plan['factory_descriptor']),
            ('get', plan['sam_descriptor'])), strict=True):
        method.update(name=name, descriptor=descriptor)
    proof = normal['per_record']['10']
    proof['host_type_id'] = proof['type_ids'][api] = 2
    normal['original_classes'].append(dict(name='p/Api', type_id=2))
    bindings = {plan['generated_name']: 10, 'java/lang/Object': 1, 'p/Api': 2, plan['interface']['name']: 4}
    return record, bindings, normal


class PrivateIntCapture(unittest.TestCase):
    def setUp(self):
        from original_captured_factories import bound_transformer

        p = bound_transformer()
        host = 'Lp/Host;'
        captures = [host, OBJECT, 'I', OBJECT]
        p.update(captures=captures, capture_layout=META.CAPTURED.BASE.F.F.EXACT.capture_layout(captures),
                 interface=dict(name='java/lang/Runnable', class_id=4), sam_name='run', sam_descriptor='()V',
                 object_overrides=[], factory_descriptor='(' + ''.join(captures) + ')Ljava/lang/Runnable;',
                 sam_arguments=[], instantiated_arguments=[], sam_result='V', instantiated_result='V',
                 instantiated_descriptor='()V', implementation_arguments=captures, implementation_result='V',
                 generated_name='p/Host$$Callback')
        p['invocation'].update(declared_arguments=captures[1:], effective_arguments=captures)
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = '(' + ''.join(captures[1:]) + ')V'
        ids = {host: 2, OBJECT: 1, 'I': 7}
        p['reference_loader_constraints'] = [dict(descriptor=d, host_type_id=ids[d], declaring_loader_type_id=ids[d])
                                             for d in captures if d != 'I']
        layout = META.M.capture_layout(p)
        layout['fields'] = [dict(field, id=20 + i) for i, field in enumerate(layout['fields'])]
        signatures = [('<init>', '(' + ''.join(captures) + ')V'), ('$capture', p['factory_descriptor']), ('run', '()V')]
        methods = [dict(class_id=10, id=i, name=name, descriptor=desc)
                   for i, (name, desc) in enumerate(signatures, 30)]
        self.record = dict(type_id=10, class_id=10, contract=p, methods=methods, layout=layout,
                           object_constructor=dict(class_id=1))
        self.bindings = {p['generated_name']: 10, 'java/lang/Object': 1, 'java/lang/Runnable': 4, 'p/Host': 2}
        self.normal = dict(per_record={'10': dict(host_type_id=2, interface_type_id=4, type_ids=ids)},
                           original_classes=[dict(name='java/lang/Object', type_id=1), dict(name='p/Host', type_id=2)],
                           original_array_types=[])

    def test_integer_has_no_loader_constraint(self):
        self.assertEqual(META.check_bindings(self.record, self.bindings, self.normal), self.bindings)

    def test_missing_or_aliased_integer_rejected(self):
        for value in (None, 1, 2, 4, 10, True, -1):
            normal = deepcopy(self.normal)
            normal['per_record']['10']['type_ids']['I'] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'scalar'):
                META.check_bindings(self.record, self.bindings, normal)

    def test_repeated_references_keep_all_loader_checks(self):
        for change in ('extra', 'missing', 'different_loader'):
            record = deepcopy(self.record)
            constraints = record['contract']['reference_loader_constraints']
            if change == 'extra':
                constraints.insert(2, dict(descriptor='I', host_type_id=7, declaring_loader_type_id=7))
            elif change == 'missing':
                constraints.pop()
            else:
                constraints[-1]['declaring_loader_type_id'] = 8
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'loader'):
                META.check_bindings(record, self.bindings, self.normal)


class ObjectMapperMetadata(unittest.TestCase):
    def setUp(self):
        from original_array_int_function import BINDINGS, ELEMENT, object_mapper

        self.bindings = BINDINGS
        records, self.normal, *_ = object_mapper([ELEMENT] * 5)
        self.normal['original_array_types'] = []
        self.record, = records

    def test_repeated_type_keeps_all_five_reference_slots(self):
        old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        new = dict(type_capacity=21, method_capacity=43, field_capacity=15,
                   new_capture_fields=5, new_reference_fields=5, new_scalar_fields=0,
                   **{'old_' + k: v for k, v in old.items()})
        self.assertEqual(META.check_tail([self.record], old, new), [20])
        self.assertEqual(META.check_bindings(self.record, self.bindings, self.normal), self.bindings)

    def test_loader_constraint_per_capture_and_result(self):
        for index in range(6):
            record = deepcopy(self.record)
            record['contract']['reference_loader_constraints'][index]['declaring_loader_type_id'] = 2
            with self.subTest(index=index), self.assertRaises(ValueError):
                META.check_bindings(record, self.bindings, self.normal)
        self.record['contract']['reference_loader_constraints'].pop()
        with self.assertRaises(ValueError):
            META.check_bindings(self.record, self.bindings, self.normal)


class ArrayIndexMetadata(unittest.TestCase):
    def setUp(self):
        from original_array_int_function import ARRAY, ELEMENT, BINDINGS, batch

        records, self.normal, *_ = batch(fallback=True)
        self.record, = records
        self.bindings = BINDINGS
        self.normal['original_classes'] = [dict(type_id=2, name='java/lang/Object'),
                                            dict(type_id=5, name='example/Item')]
        self.plan = self.record['contract']
        self.plan['reference_loader_constraints'] = [
            dict(descriptor=d, host_type_id=i, declaring_loader_type_id=i)
            for d, i in [(ARRAY, 8), (ELEMENT, 5), (ELEMENT, 5)]]

    def test_bound_array_and_fallback_in_callback_batch(self):
        old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        new = dict(type_capacity=21, method_capacity=43, field_capacity=13,
                   new_capture_fields=3, new_reference_fields=2, new_scalar_fields=1,
                   **{'old_' + k: v for k, v in old.items()})
        self.assertEqual(META.check_tail([self.record], old, new), [20])
        self.assertEqual(META.check_bindings(self.record, self.bindings, self.normal), self.bindings)

    def test_array_component_must_match_fallback(self):
        self.normal['original_array_types'][0]['parent_component'] = 2
        with self.assertRaisesRegex(ValueError, 'original component'):
            META.check_bindings(self.record, self.bindings, self.normal)

    def test_array_fallback_and_return_each_need_both_loader_ids(self):
        for index in range(3):
            for key in ('host_type_id', 'declaring_loader_type_id'):
                with self.subTest(index=index, key=key):
                    record = deepcopy(self.record)
                    record['contract']['reference_loader_constraints'][index][key] = 2
                    with self.assertRaisesRegex(ValueError, 'different class or loader'):
                        META.check_bindings(record, self.bindings, self.normal)

    def test_array_index_cannot_reuse_host_id(self):
        self.normal['per_record']['20']['type_ids']['I'] = self.plan['host']['class_id']
        with self.assertRaisesRegex(ValueError, 'distinct primitive'):
            META.check_bindings(self.record, self.bindings, self.normal)


class ToIntMetadata(unittest.TestCase):
    def fixture(self, accepts_object=False):
        from original_to_int_function import batch, ENUM

        records, normal, *_ = batch(argument=OBJECT if accepts_object else ENUM)
        record = records[0]
        normal['original_classes'] = [dict(name='java/lang/Object', type_id=2),
                                      dict(name='java/lang/Enum', type_id=8)]
        normal['per_record']['20']['type_ids']['I'] = 9
        bindings = {'example/Host$Fn': 20, 'example/Host': 4, 'java/lang/Object': 2,
                    'java/util/function/ToIntFunction': 3, 'java/lang/Enum': 8}
        return record, bindings, normal

    def test_non_capturing_int_tail_and_narrowed_class_constant(self):
        old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        new = dict(type_capacity=21, method_capacity=43, field_capacity=10, new_capture_fields=0,
                   new_reference_fields=0, new_scalar_fields=0, **{'old_' + k: v for k, v in old.items()})
        for wide in (False, True):
            record, bindings, normal = self.fixture(wide)
            self.assertEqual(META.check_tail([record], old, new), [20])
            self.assertEqual(META.check_bindings(record, bindings, normal), bindings)

    def test_unrelated_host_or_boxed_result_is_not_a_direct_int_call(self):
        record, _, _ = self.fixture()
        for field, value in (('class_id', 42), ('access', 1)):
            plan = deepcopy(record['contract'])
            plan['implementation_member'][field] = value
            self.assertFalse(META._supported(plan))
        plan = record['contract']
        plan['result_unbox'] = {}
        self.assertFalse(META._supported(plan))

    def test_int_result_needs_a_separate_primitive_id(self):
        record, bindings, normal = self.fixture()
        for bad in (None, 8, True, -1, 2):
            normal['per_record']['20']['type_ids']['I'] = bad
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'primitive type'):
                META.check_bindings(record, bindings, normal)

    def test_narrowed_argument_cannot_be_replaced_by_constant_pool_alone(self):
        record, bindings, normal = self.fixture(True)
        normal['original_classes'].pop()
        with self.assertRaisesRegex(ValueError, 'original ToIntFunction'):
            META.check_bindings(record, bindings, normal)

    def test_loader_constraints_must_match_the_target_signature(self):
        record, bindings, normal = self.fixture(True)
        row = dict(descriptor=OBJECT, host_type_id=2, declaring_loader_type_id=2)
        record['contract']['reference_loader_constraints'] = [row]
        self.assertEqual(META.check_bindings(record, bindings, normal), bindings)
        row['declaring_loader_type_id'] = 8
        with self.assertRaisesRegex(ValueError, 'different class or loader'):
            META.check_bindings(record, bindings, normal)


class Metadata(unittest.TestCase):
    def test_private_receiver_and_second_capture_use_the_same_interface(self):
        record, bindings, normal = repeated_interface()
        self.assertEqual(META.check_bindings(record, bindings, normal), bindings)

    def test_repeated_interface_requires_each_constraint_in_descriptor_order(self):
        for indices in ((0, 2), (0, 1), (0, 1, 1, 2), (0, 2, 1), (0, 1, 0)):
            with self.subTest(indices=indices):
                record, bindings, normal = repeated_interface()
                rows = record['contract']['reference_loader_constraints']
                record['contract']['reference_loader_constraints'] = [rows[i] for i in indices]
                self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_repeated_interface_checks_both_loaders_at_every_position(self):
        for i in range(3):
            for key in ('host_type_id', 'declaring_loader_type_id'):
                with self.subTest(position=i, key=key):
                    record, bindings, normal = repeated_interface()
                    record['contract']['reference_loader_constraints'][i][key] = 5
                    self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_exact_interface_and_static_bindings(self):
        for bound in (False, True):
            record, bindings, normal = fixture(bound)
            self.assertEqual(META.check_bindings(record, bindings, normal), bindings)

    def test_captured_type_must_be_original_even_without_a_class_constant(self):
        record, bindings, normal = fixture(False)
        self.assertNotIn('java/util/Set', bindings)
        normal['per_record']['10']['type_ids'][SET] = 99
        self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_different_receiver_or_loader_rejected(self):
        for key in ('host_type_id', 'declaring_loader_type_id'):
            record, bindings, normal = fixture()
            record['contract']['reference_loader_constraints'][0][key] = 12
            self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)
        for n in (0, 2):
            record, bindings, normal = fixture()
            record['contract']['reference_loader_constraints'] *= n
            self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_different_interface_descriptor_and_dispatch_rejected(self):
        for change in (dict(effective_arguments=[OBJECT, SET]), dict(declared_arguments=[]), dict(opcode=182)):
            record, bindings, normal = fixture()
            record['contract']['invocation'].update(change)
            self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_cannot_substitute_a_similar_interface_or_cast(self):
        for name in ('java/util/Set', 'p/Key', 'java/util/function/Consumer'):
            record, bindings, normal = fixture()
            bindings[name] = 11
            self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_static_target_must_match_original_handle(self):
        record, bindings, normal = fixture(False)
        record['contract']['implementation_member']['name'] = 'other'
        self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_field_order_and_method_identities(self):
        record, _, _ = fixture(False)
        old = dict(type_capacity=10, field_capacity=20, method_capacity=30)
        new = dict(old_type_capacity=10, old_field_capacity=20, old_method_capacity=30,
                   type_capacity=11, field_capacity=22, method_capacity=33,
                   new_capture_fields=2, new_reference_fields=2, new_scalar_fields=0)
        self.assertEqual(META.check_tail([record], old, new), [10])
        changed = deepcopy(record)
        changed['layout']['fields'].reverse()
        self.assertRaises(ValueError, META.check_tail, [changed], old, new)
        record['methods'][2]['id'] = 31
        self.assertRaises(ValueError, META.check_tail, [record], old, new)


class UnboundPrivateAction(unittest.TestCase):
    def setUp(self):
        origin = dict(loader='application', source_id='library', sha256='a' * 64)
        host = dict(class_id=3, name='p/Host', origin=origin)
        lookup = dict(id=3, name=host['name'], origin=origin, access=1)
        target = dict(owner=host['name'], name='run', descriptor='(Lp/Key;)V')
        member = dict(target, method=25, class_id=3, class_sha256=origin['sha256'],
                      loader=origin['loader'], source_id=origin['source_id'], access=2, code_sha256='c' * 64)
        arguments = ['Lp/Host;', 'Lp/Key;']
        self.plan = p = dict(
            rule=META.M.PRIVATE.F.RULE, host=host, interface=dict(class_id=4, name='p/Action'),
            factory_descriptor='()Lp/Action;', captures=[], generated_name='p/Hidden',
            implementation=dict(target, reference_kind=5, interface=False), implementation_member=member,
            implementation_result='V', implementation_arguments=arguments.copy(),
            sam_arguments=[OBJECT, OBJECT], sam_result='V', sam_descriptor='(' + OBJECT * 2 + ')V',
            instantiated_descriptor='(Lp/Host;Lp/Key;)V', instantiated_result='V',
            instantiated_arguments=arguments.copy(),
            invocation=dict(reference_kind=5, opcode=182, receiver_source='SAM0',
                            declared_arguments=arguments[1:], effective_arguments=arguments.copy(),
                            exact_original_normal_member_entry_required=True,
                            virtual_override_selection_required=False, declaring_owner_initialization_requested=False,
                            direct_declared_Java_body_required=False),
            private_access=dict(lookup_host=lookup, declaring_Class=origin, original_handle_preserved=True,
                                target_method=25, hidden_nestmate=True, STRONG=True, raw_NestHost_invented=False,
                                private_method_non_overridable=True, handle_normalization_required=False),
            ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False),
            reference_loader_constraints=[dict(descriptor=d, host_type_id=i, declaring_loader_type_id=i)
                                          for d, i in zip(arguments, (3, 6), strict=True)])
        self.record, _, self.proof = fixture(False)
        self.record.update(contract=p, layout=META.M.capture_layout(p))
        self.bindings = {'java/lang/Object': 1, 'p/Hidden': 10, 'p/Action': 4, 'p/Key': 6, 'p/Host': 3}

    def test_receiver_and_argument_cast_without_capture_fields(self):
        self.assertTrue(META._supported(self.plan))
        self.assertEqual(self.record['layout']['fields'], [])
        self.assertEqual(META.check_bindings(self.record, self.bindings, self.proof), self.bindings)

    def test_preserve_normal_entry_and_private_access(self):
        for key, change in [('implementation_member', dict(access=1)), ('implementation_member', dict(access=10)),
                            ('private_access', dict(original_handle_preserved=False)),
                            ('private_access', dict(private_method_non_overridable=False)),
                            ('invocation', dict(receiver_source='capture0')),
                            ('invocation', dict(virtual_override_selection_required=True)),
                            ('invocation', dict(direct_declared_Java_body_required=True)),
                            ('invocation', dict(effective_arguments=['Lp/Key;', 'Lp/Host;'])),
                            ('invocation', dict(declared_arguments=[OBJECT]))]:
            with self.subTest(change=change):
                plan = deepcopy(self.plan)
                plan[key].update(change)
                self.assertFalse(META._supported(plan))

    def test_reject_wrong_signature_or_receiver_adaptation(self):
        for change in [dict(factory_descriptor='(Lp/Host;)Lp/Action;'), dict(sam_result='I'),
                       dict(instantiated_descriptor='(Lp/Key;Lp/Host;)V'), dict(implementation_result='I'),
                       dict(sam_arguments=[OBJECT]), dict(sam_descriptor='(I)V'),
                       dict(instantiated_arguments=[OBJECT, 'Lp/Key;']),
                       dict(sam_arguments=[SET, OBJECT], sam_descriptor='(' + SET + OBJECT + ')V')]:
            with self.subTest(change=change):
                self.assertFalse(META._supported(dict(self.plan, **change)))

    def test_reject_wrong_loader_or_unresolved_cast(self):
        for index in (0, 1):
            record = deepcopy(self.record)
            record['contract']['reference_loader_constraints'][index]['declaring_loader_type_id'] = 41
            self.assertRaises(ValueError, META.check_bindings, record, self.bindings, self.proof)
        for name in ('p/Host', 'p/Key'):
            bindings = self.bindings.copy()
            del bindings[name]
            self.assertRaises(ValueError, META.check_bindings, self.record, bindings, self.proof)


class MixedConstructorBindings(unittest.TestCase):
    def make(self):
        plan = mixed_factory()
        ids = {OBJECT: 1, 'Ljava/lang/Integer;': 2, VALUE: 3, 'Ljava/lang/Boolean;': 5,
               REFERENCE: 6, 'I': 7, 'Z': 8}
        plan['reference_loader_constraints'] = [
            dict(descriptor=t, host_type_id=ids[t], declaring_loader_type_id=ids[t])
            for t in (REFERENCE, VALUE)]
        record = dict(type_id=10, class_id=10, contract=plan, layout=META.M.capture_layout(plan),
                      object_constructor=dict(class_id=1))
        classes = [dict(name=t[1:-1], type_id=i) for t, i in ids.items() if t.startswith('L')]
        normal = dict(per_record={'10': dict(host_type_id=3, interface_type_id=4, type_ids=ids)},
                      original_classes=classes, original_array_types=[])
        bindings = {c['name']: c['type_id'] for c in classes}
        bindings.update({plan['interface']['name']: 4, plan['generated_name']: 10})
        return record, bindings, normal

    def test_primitive_ids_are_separate_from_each_other_and_from_wrappers(self):
        record, bindings, normal = self.make()
        self.assertEqual(META.check_bindings(record, bindings, normal), bindings)
        for primitive, other in [('I', 'Z'), ('Z', 'I')]:
            for wrong in (None, True, 2, 5, 10, normal['per_record']['10']['type_ids'][other]):
                changed = deepcopy(normal)
                changed['per_record']['10']['type_ids'][primitive] = wrong
                self.assertRaises(ValueError, META.check_bindings, record, bindings, changed)

    def test_each_conversion_requires_its_original_wrapper_class(self):
        for name, wrong in [('java/lang/Boolean', 2), ('java/lang/Integer', 5)]:
            record, bindings, normal = self.make()
            self.assertRaises(ValueError, META.check_bindings, record, {**bindings, name: wrong}, normal)
            normal['original_classes'] = [c for c in normal['original_classes'] if c['name'] != name]
            self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_loader_constraints_only_apply_to_reference_and_allocated_class(self):
        record, bindings, normal = self.make()
        constraints = record['contract']['reference_loader_constraints']
        constraints.reverse()
        self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)
        constraints.reverse()
        constraints.insert(0, dict(descriptor='Z', host_type_id=8, declaring_loader_type_id=8))
        self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)


class ConstructorCallbacks(unittest.TestCase):
    def make(self, private, args=('Lp/Key;',)):
        record, _, normal = fixture(False)
        ctor = META.CAPTURED.CTOR.F
        origin = dict(sha256='c' * 64, source_id='source', loader='application')
        owner = 'Lp/Host;'
        sig = '(' + ''.join(args) + ')'
        erased = [OBJECT] * len(args)
        handle = dict(reference_kind=8, interface=False, owner='p/Host', name='<init>', descriptor=sig + 'V')
        member = dict(class_id=3, method=25, name=handle['name'], descriptor=handle['descriptor'],
                      owner=handle['owner'], access=2 if private else 1, code_sha256='a' * 64,
                      class_sha256=origin['sha256'], loader=origin['loader'], source_id=origin['source_id'])
        plan = dict(rule=ctor.PRIVATE_RULE if private else ctor.RULE,
                    access_proof=ctor.PRIVATE_ACCESS if private else ctor.PUBLIC_ACCESS,
                    host=dict(class_id=3, name='p/Host', origin=origin), generated_name='p/Hidden',
                    interface=dict(class_id=4, name='p/Action'), captures=[], factory_descriptor='()Lp/Action;',
                    sam_name='apply', sam_descriptor='(' + ''.join(erased) + ')' + OBJECT,
                    sam_arguments=erased, sam_result=OBJECT, instantiated_arguments=list(args),
                    instantiated_result=owner, instantiated_descriptor=sig + owner,
                    implementation=handle, implementation_member=member, implementation_result=owner,
                    implementation_arguments=list(args),
                    invocation=dict(reference_kind=8, opcode=183, allocation_opcode=187,
                                    declared_arguments=list(args), effective_arguments=[owner, *args],
                                    receiver_source='new_original_target_object',
                                    result_source='allocated_object_not_void_constructor_result',
                                    declaring_owner_initialization_requested=True, target_initialization_at_factory=False,
                                    exact_original_normal_member_entry_required=True,
                                    virtual_override_selection_required=False),
                    ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False, class_sha256='c' * 64))
        ids = normal['per_record']['10']['type_ids']
        plan['reference_loader_constraints'] = [
            dict(descriptor=t, host_type_id=ids[t], declaring_loader_type_id=ids[t]) for t in [*args, owner]]
        if private:
            plan['private_access'] = dict(lookup_host=dict(id=3, name='p/Host', origin=deepcopy(origin)),
                                          declaring_Class=deepcopy(origin), target_method=25, hidden_nestmate=True,
                                          STRONG=True, raw_NestHost_invented=False, original_handle_preserved=True)
        record.update(contract=plan, layout=META.M.capture_layout(plan))
        bindings = {'java/lang/Object': 1, 'p/Action': 4, 'p/Hidden': 10, 'p/Host': 3}
        if args:
            bindings['p/Key'] = 6
        return record, bindings, normal

    def int_function(self):
        record, bindings, normal = self.make(False, ())
        plan = record['contract']
        name = 'java/util/function/IntFunction'
        plan.update(rule=META.CAPTURED.CTOR.F.PUBLIC_INT_FUNCTION_RULE, factory_descriptor='()L' + name + ';',
                    sam_arguments=['I'], sam_descriptor='(I)' + OBJECT, instantiated_arguments=['I'],
                    instantiated_result=SET, instantiated_descriptor='(I)' + SET, implementation_arguments=['I'])
        plan['interface']['name'] = name
        plan['implementation']['descriptor'] = plan['implementation_member']['descriptor'] = '(I)V'
        plan['invocation'].update(declared_arguments=['I'], effective_arguments=['Lp/Host;', 'I'])
        bindings[name] = bindings.pop('p/Action')
        normal['per_record']['10']['type_ids']['I'] = 8
        return record, bindings, normal

    def test_int_constructor_widens_without_a_return_cast(self):
        record, bindings, normal = self.int_function()
        self.assertEqual(META.check_bindings(record, bindings, normal), bindings)
        self.assertNotIn(SET[1:-1], bindings)
        self.assertRaises(ValueError, META.check_bindings, record, {**bindings, SET[1:-1]: 5}, normal)

    def test_int_constructor_requires_distinct_primitive_identity(self):
        for wrong in (None, 1, 3, 5, 10, True):
            record, bindings, normal = self.int_function()
            normal['per_record']['10']['type_ids']['I'] = wrong
            self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_int_constructor_checks_the_exposed_result(self):
        record, bindings, normal = self.int_function()
        normal['per_record']['10']['type_ids'][SET] = 3
        self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_int_constructor_rejects_primitive_loader_constraint(self):
        record, bindings, normal = self.int_function()
        record['contract']['reference_loader_constraints'].insert(
            0, dict(descriptor='I', host_type_id=8, declaring_loader_type_id=8))
        self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_new_dup_cast_constructor_and_reference_return(self):
        for private in (False, True):
            for size in (0, 1, 15):
                with self.subTest(private=private, size=size):
                    record, bindings, normal = self.make(private, ('Lp/Key;',) * size)
                    self.assertEqual(META.check_bindings(record, bindings, normal), bindings)
                    plan = record['contract']
                    blob = META.M.generated_class(plan)
                    self.assertTrue(META.M.semantics(blob, plan)['verified'])
                    src = META.M.C.I.Source(blob)
                    ops = [row['opcode'] for row in META.M.C.I.stream(src.code(src.methods[2])['bytes'])]
                    self.assertEqual(ops, [187, 89] + [25, 192] * size + [183, 176])

    def test_no_access_fallback_across_constructor_rules(self):
        for private in (False, True):
            record, _, _ = self.make(private)
            for mode in (0, 1 if private else 2, 4, 8, 0x100, 0x400):
                p = deepcopy(record['contract'])
                p['implementation_member']['access'] = mode
                self.assertFalse(META._supported(p))
            for change in (dict(opcode=182), dict(allocation_opcode=0), dict(receiver_source='SAM0'),
                           dict(declaring_owner_initialization_requested=False), dict(target_initialization_at_factory=True),
                           dict(virtual_override_selection_required=True), dict(effective_arguments=['Lp/Key;']),
                           dict(result_source='return_register'), dict(exact_original_normal_member_entry_required=False)):
                p = deepcopy(record['contract'])
                p['invocation'].update(change)
                self.assertFalse(META._supported(p))

    def test_lookup_constructor_preserves_original_access(self):
        ctor = META.CAPTURED.CTOR.F
        for mode in (0, 4):
            with self.subTest(access=mode):
                record, bindings, normal = self.make(False)
                plan = record['contract']
                member, host = plan['implementation_member'], plan['host']
                member['access'] = mode
                plan.update(rule=ctor.LOOKUP_RULE, access_proof=ctor.LOOKUP_ACCESS,
                            lookup_access=dict(class_id=host['class_id'], name=host['name'],
                                               origin=deepcopy(host['origin']), method=member['method'], access=mode))
                self.assertEqual(META.check_bindings(record, bindings, normal), bindings)
                blob = META.M.generated_class(plan)
                self.assertTrue(META.M.semantics(blob, plan)['verified'])
                for key, change in [('implementation_member', dict(loader='other')),
                                    ('implementation_member', dict(source_id='other')),
                                    ('implementation_member', dict(access=1)),
                                    ('implementation_member', dict(access=2)),
                                    ('implementation_member', dict(class_id=5)),
                                    ('implementation_member', dict(class_sha256='d' * 64)),
                                    ('lookup_access', dict(method=24)),
                                    ('lookup_access', dict(access=4 - mode)),
                                    ('lookup_access', dict(origin={})),
                                    ('host', dict(name='p/Other'))]:
                    bad = deepcopy(plan)
                    bad[key].update(change)
                    self.assertFalse(META._supported(bad), (key, change))
                for change in (dict(private_access={}), dict(access_proof=ctor.PUBLIC_ACCESS),
                               dict(rule=ctor.PRIVATE_RULE), dict(lookup_access=None)):
                    self.assertFalse(META._supported(dict(plan, **change)))

    def test_private_constructor_requires_own_original_host(self):
        record, _, _ = self.make(True)
        for name, change in [('implementation_member', dict(loader='other')),
                             ('implementation_member', dict(class_id=5)),
                             ('implementation_member', dict(source_id='other')),
                             ('implementation_member', dict(class_sha256='d' * 64)),
                             ('private_access', dict(hidden_nestmate=False)),
                             ('private_access', dict(raw_NestHost_invented=True)),
                             ('private_access', dict(original_handle_preserved=False)),
                             ('private_access', dict(target_method=24)),
                             ('private_access', dict(STRONG=False))]:
            plan = deepcopy(record['contract'])
            plan[name].update(change)
            self.assertFalse(META._supported(plan))

    def test_constructor_denies_static_handle_and_invalid_return_or_capture(self):
        record, _, _ = self.make(False)
        for name, change in [('implementation', dict(interface=True)), ('implementation', dict(name='method')),
                             ('implementation', dict(descriptor='(Lp/Key;)Lp/Host;')),
                             ('implementation_member', dict(code_sha256=None)),
                             ('ordinary_target', dict(CallerSensitive=True))]:
            plan = deepcopy(record['contract'])
            plan[name].update(change)
            self.assertFalse(META._supported(plan))
        for change in (dict(captures=[OBJECT]), dict(implementation_result='V'), dict(sam_result='V'),
                       dict(instantiated_arguments=['I']), dict(factory_descriptor='(I)Lp/Action;')):
            self.assertFalse(META._supported(dict(record['contract'], **change)))
        plan = deepcopy(record['contract'])
        plan['implementation']['reference_kind'] = 6
        self.assertFalse(META.CAPTURED.reference_constructor(plan))

    def test_constructor_rechecks_allocated_class_and_loader_positions(self):
        record, bindings, normal = self.make(False)
        for i in (0, 1):
            bad = deepcopy(record)
            bad['contract']['reference_loader_constraints'][i]['declaring_loader_type_id'] = 19
            self.assertRaises(ValueError, META.check_bindings, bad, bindings, normal)
        del normal['per_record']['10']['type_ids']['Lp/Host;']
        self.assertRaises(ValueError, META.check_bindings, record, bindings, normal)

    def test_cannot_return_the_result_of_void_invokespecial(self):
        plan = self.make(True)[0]['contract']
        blob = META.M.generated_class(plan)
        signature = b'\xb0\x00\x00\x00\x00\x00\x00'
        self.assertTrue(blob.endswith(signature))
        self.assertRaises(ValueError, META.M.semantics, blob[:-7] + b'\xb1' + blob[-6:], plan)


if __name__ == '__main__':
    unittest.main()


class StaticReferenceActions(unittest.TestCase):
    def setUp(self):
        self.static = META.M.STATIC.F.OLD.F
        self.record, self.bindings, self.normal = fixture(False)
        p = self.record['contract']
        digest = 'd' * 64
        p['host']['origin'] = dict(source_id='library', loader='app', sha256=digest)
        p['implementation'].update(interface=True)
        p['implementation_member'].update(source_id='library', loader='app', class_sha256=digest)
        p.update(action_interface_owner=True, access_proof='same_original_lookup_host',
                 ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False, class_sha256=digest))
        types = self.normal['per_record']['10']['type_ids']
        p['reference_loader_constraints'] = [
            dict(descriptor=t, host_type_id=types[t], declaring_loader_type_id=types[t])
            for t in p['implementation_arguments']]
        self.plan = p

    def test_static_interface_action_preserves_class_reference_kind(self):
        verify = load('verify-normal-lambda-shared-cp-source')
        for flag in (True, False):
            p = deepcopy(self.plan)
            p['implementation']['interface'] = p['action_interface_owner'] = flag
            self.assertTrue(self.static.reference_action(p))
            self.assertTrue(META._supported(p))
            blob = self.static.generated_class(p)
            self.assertEqual(verify.semantics(blob, p)['invocation_opcode'], 184)
            p['implementation']['interface'] = not flag
            self.assertFalse(META._supported(p))
            with self.assertRaises((ValueError, AssertionError)):
                verify.semantics(blob, p)

    def test_static_reference_action_checks_capture_and_argument_loaders(self):
        self.assertEqual(META.check_bindings(self.record, self.bindings, self.normal), self.bindings)
        for i in range(len(self.plan['implementation_arguments'])):
            for key in ('host_type_id', 'declaring_loader_type_id'):
                record = deepcopy(self.record)
                record['contract']['reference_loader_constraints'][i][key] += 1
                with self.subTest(i=i, key=key), self.assertRaises(ValueError):
                    META.check_bindings(record, self.bindings, self.normal)
        row = self.plan['reference_loader_constraints'][-1]
        row.update(host_type_id=5, declaring_loader_type_id=5)
        with self.assertRaises(ValueError):
            META.check_bindings(self.record, self.bindings, self.normal)

    def test_static_reference_action_rejects_wrong_owner_or_access(self):
        for field, value in [('access', 2), ('access', 0x108), ('access', 0x408), ('code_sha256', None),
                             ('class_id', 9), ('loader', 'other'), ('source_id', 'other'),
                             ('owner', 'p/Other'), ('class_sha256', 'f' * 64)]:
            p = deepcopy(self.plan)
            p['implementation_member'][field] = value
            with self.subTest(field=field, value=value):
                self.assertFalse(META._supported(p))
        for key in ('CallerSensitive', 'signature_polymorphic'):
            p = deepcopy(self.plan)
            p['ordinary_target'][key] = True
            self.assertFalse(self.static.domain(p))

    def test_static_reference_action_rejects_wrong_signature(self):
        for field, value in [('sam_result', 'I'), ('instantiated_result', OBJECT),
                             ('implementation_result', 'Z'), ('sam_descriptor', '()V'),
                             ('factory_descriptor', '()Ljava/lang/Runnable;'),
                             ('instantiated_arguments', [OBJECT]), ('implementation_arguments', []),
                             ('reference_loader_constraints', []), ('captures', ['I'])]:
            with self.subTest(field=field):
                self.assertFalse(META._supported(dict(self.plan, **{field: value})))
        p = deepcopy(self.plan)
        p['implementation']['reference_kind'] = 5
        self.assertFalse(META._supported(p))

    def test_action_marshal_limits(self):
        for count in (14, 15):
            captures = [SET] * count
            p = deepcopy(self.plan)
            fields = consumer(captures)
            for name in ('captures', 'factory_descriptor', 'implementation_arguments'):
                p[name] = fields[name]
            for name in ('implementation', 'implementation_member'):
                p[name]['descriptor'] = fields[name]['descriptor']
            constraints = p['reference_loader_constraints']
            p['reference_loader_constraints'] = [constraints[0]] * count + constraints[2:]
            self.assertEqual(self.static.reference_action(p), count == 14)

    def test_module_reference_uses_its_own_access_check(self):
        assembly = load('normal-lambda-static-module-cohort-assembly')
        plan = deepcopy(self.plan)
        plan.pop('action_interface_owner')
        plan.update(rule=assembly.F.M.RULE, sam_result=OBJECT, instantiated_result=OBJECT,
                    implementation_result=OBJECT)
        plan['sam_descriptor'] = plan['sam_descriptor'][:-1] + OBJECT
        plan['instantiated_descriptor'] = plan['instantiated_descriptor'][:-1] + OBJECT
        for k in ('implementation', 'implementation_member'):
            plan[k]['descriptor'] = plan[k]['descriptor'][:-1] + OBJECT
        sources = SimpleNamespace(classes={3: {}, 4: {}})

        def boundary(*args):
            self.assertIs(args[0], sources)
            self.assertEqual(args[-1], OBJECT)
            raise LookupError('reached module boundary')

        with patch.object(assembly.F, 'verify_contract'), patch.dict(
                assembly._body.__globals__, module_boundary=boundary):
            with self.assertRaisesRegex(LookupError, 'reached module boundary'):
                assembly._body(dict(contract=plan), sources)
