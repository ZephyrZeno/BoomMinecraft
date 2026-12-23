"""Generated callback identities are checked independently of the assembly writer."""
from copy import deepcopy
import unittest

from management_library import load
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


if __name__ == '__main__':
    unittest.main()
