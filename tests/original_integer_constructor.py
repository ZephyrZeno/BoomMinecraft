"""Check exact unboxing and lookup ownership on private constructor references."""
from hashlib import sha256
from types import SimpleNamespace
import unittest

from management_library import load


ENTRY = load('original-entry-constructor-factory')
CAP = ENTRY.CAPTURED
ASM = CAP.CTOR
F, R = ASM.F, ASM.R
INTEGER, OBJECT = F.INTEGER, F.OBJECT
VALUE = 'Lsample/Range;'


def fixture(arity=2):
    origin = dict(source_id='example.jar', loader='app', sha256='a' * 64)
    host = dict(class_id=3, name='sample/Range', origin=origin)
    args = ['I'] * arity
    handle = dict(name='<init>', owner=host['name'], descriptor='(' + 'I' * arity + ')V',
                  reference_kind=8, interface=False)
    member = dict(name='<init>', owner=host['name'], descriptor=handle['descriptor'], access=2,
                  class_id=3, method=23, loader='app', source_id=origin['source_id'],
                  class_sha256=origin['sha256'], code_sha256='d' * 64)
    unbox = dict(name='intValue', owner='java/lang/Integer', descriptor='()I', access=1,
                 class_id=2, method=11, loader='bootstrap', source_id='jdk:java.base',
                 class_sha256='b' * 64, code_sha256='c' * 64)

    def ordinary(method):
        return dict(class_sha256=method['class_sha256'], CallerSensitive=False, signature_polymorphic=False)

    invocation = dict(reference_kind=8, opcode=183, allocation_opcode=187, receiver_source='new_original_target_object',
                      declaring_owner_initialization_requested=True, target_initialization_at_factory=False,
                      exact_original_normal_member_entry_required=True, virtual_override_selection_required=False,
                      result_source='allocated_object_not_void_constructor_result',
                      declared_arguments=args, effective_arguments=[VALUE, *args])
    interface = 'java/util/function/BiFunction' if arity == 2 else 'sample/Factory'
    return dict(rule=F.PRIVATE_INT_RULE, host=host, generated_name='sample/Range$$Lambda', captures=[],
                interface=dict(name=interface, class_id=4), factory_descriptor='()L' + interface + ';',
                sam_arguments=[OBJECT] * arity, sam_name='apply', sam_result=OBJECT,
                sam_descriptor='(' + OBJECT * arity + ')' + OBJECT,
                instantiated_arguments=[INTEGER] * arity, instantiated_result=VALUE,
                instantiated_descriptor='(' + INTEGER * arity + ')' + VALUE,
                implementation=handle, implementation_member=member, implementation_result=VALUE,
                implementation_arguments=args, ordinary_target=ordinary(member), invocation=invocation,
                private_access=dict(lookup_host=dict(id=3, name=host['name'], origin=origin),
                                    declaring_Class=origin, target_method=23, hidden_nestmate=True, STRONG=True,
                                    original_handle_preserved=True, raw_NestHost_invented=False),
                access_proof=F.PRIVATE_ACCESS,
                constructor_unbox=dict(member=unbox, ordinary_target=ordinary(unbox),
                                       final_wrapper=True, primitive_widening=False))


class IntegerConstructor(unittest.TestCase):
    def test_generated_class_preserves_order_and_retains_one_wrapper_method(self):
        p = fixture()
        self.assertTrue(CAP.reference_constructor(p))
        self.assertEqual(ENTRY.retained_methods(p), [23, 11])
        blob = F.generated_class(p)
        self.assertTrue(R.semantics(blob, p)['verified'])
        raw = F.C.I.Source(blob)
        ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([op['opcode'] for op in ops], [187, 89, 25, 192, 182, 25, 192, 182, 183, 176])
        self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] == 25], [1, 2])
        self.assertEqual([raw.member(op['operand']['Constant'])['name'] for op in ops
                          if op['opcode'] in (182, 183)], ['intValue', 'intValue', '<init>'])

    def test_operand_cells_are_bounded(self):
        for arity in (1, 2, 15):
            p = fixture(arity)
            self.assertTrue(CAP.reference_constructor(p))
            self.assertTrue(R.semantics(F.generated_class(p), p)['verified'])
        for arity in (0, 16):
            self.assertFalse(CAP.reference_constructor(fixture(arity)))

    def test_other_wrappers_and_foreign_loaders_are_rejected(self):
        for key, value in [('owner', 'java/lang/Number'), ('name', 'longValue'), ('descriptor', '()J'),
                           ('access', 9), ('class_id', 3), ('method', 23), ('loader', 'app'),
                           ('source_id', 'example.jar'), ('code_sha256', None)]:
            p = fixture()
            p['constructor_unbox']['member'][key] = value
            self.assertFalse(CAP.reference_constructor(p), key)
            self.assertRaises(F.C.Deferred, F.generated_class, p)

    def test_private_nestmate_and_exact_wrapper_are_required(self):
        for section, key, value in [('private_access', 'target_method', 55), ('private_access', 'STRONG', False),
                                    ('private_access', 'hidden_nestmate', False), ('implementation_member', 'access', 1),
                                    ('constructor_unbox', 'primitive_widening', True),
                                    ('constructor_unbox', 'final_wrapper', False)]:
            p = fixture()
            p[section][key] = value
            self.assertFalse(CAP.reference_constructor(p), key)
        p = fixture()
        p['rule'] = F.PRIVATE_RULE
        self.assertFalse(CAP.reference_constructor(p))
        p = fixture()
        p['instantiated_arguments'][0] = 'Ljava/lang/Long;'
        self.assertFalse(CAP.reference_constructor(p))

    def test_changed_class_operand_or_record_digest_is_detected(self):
        p = fixture()
        blob = F.generated_class(p)
        mutated = blob.replace(b'intValue', b'bitValue')
        self.assertNotEqual(blob, mutated)
        self.assertRaises(F.C.Deferred, R.semantics, mutated, p)
        raw = F.C.I.Source(blob)
        methods = [dict(code_length=len(raw.code(m)['bytes']), code_sha256=sha256(raw.code(m)['bytes']).hexdigest())
                   for m in raw.methods]
        methods[2]['code_sha256'] = '0' * 64
        self.assertRaises(F.C.Deferred, R.semantics, blob, p, dict(methods=methods))

    def test_ordered_unbox_and_signed_slot_survive_the_next_call(self):
        p = fixture()
        raw = F.C.I.Source(F.generated_class(p))
        wrapper = p['constructor_unbox']['member']
        classes = {a['owner']: dict(id=a['class_id'], name=a['owner'], access=17) for a in (wrapper, p['implementation_member'])}
        sources = SimpleNamespace(lookup=lambda loader, name: classes[name], ty=lambda loader, desc: classes[desc[1:-1]])
        g = dict(contract=p, methods=[{}, {}, dict(id=42)])
        from unittest.mock import patch
        with patch.object(F.C, 'source_member', side_effect=[wrapper, wrapper, p['implementation_member']]):
            code, proof = ASM.lower(g, sources, raw, raw.code(raw.methods[2])['bytes'])
        self.assertEqual(proof['maximum_operand_stack_cells'], 4)
        self.assertEqual([r['PC'] for r in proof['original_calls']], [9, 17, 20])
        self.assertEqual(code.count(' call boom_m11\n'), 2)
        self.assertLess(code.index(' movsxd rax,eax\n mov QWORD PTR [rsp+368],rax'), code.rindex(' call boom_m11\n'))
        self.assertIn(' movsxd rax,eax\n mov QWORD PTR [rsp+376],rax', code)
        self.assertIn(' mov rax,QWORD PTR [rsp+352]\n mov QWORD PTR [rsp+320],rax', code)


def reference_integer_factory(reference='Lsample/Options;'):
    plan = fixture()
    del plan['private_access']
    args = [reference, 'I']
    descriptor = '(' + reference + 'I)V'
    plan.update(rule=F.PUBLIC_REF_INT_RULE, access_proof=F.PUBLIC_ACCESS,
                instantiated_arguments=[reference, INTEGER], implementation_arguments=args,
                instantiated_descriptor='(' + reference + INTEGER + ')' + VALUE)
    plan['implementation']['descriptor'] = descriptor
    plan['implementation_member'].update(access=1, descriptor=descriptor)
    plan['invocation'].update(declared_arguments=args, effective_arguments=[VALUE, *args])
    return plan


class ReferenceIntegerConstructor(unittest.TestCase):
    def test_unbox_only_the_second_operand(self):
        plan = reference_integer_factory()
        self.assertTrue(CAP.reference_constructor(plan))
        self.assertEqual(F.unbox_arguments(plan), (2,))
        self.assertEqual(ENTRY.retained_methods(plan), [23, 11])
        blob = F.generated_class(plan)
        self.assertTrue(R.semantics(blob, plan)['verified'])
        raw = F.C.I.Source(blob)
        ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([op['opcode'] for op in ops], [187, 89, 25, 192, 25, 192, 182, 183, 176])
        self.assertEqual([raw.class_name(op['operand']['Constant']) for op in ops if op['opcode'] == 192],
                         ['sample/Options', 'java/lang/Integer'])
        self.assertEqual([raw.member(op['operand']['Constant'])['name'] for op in ops
                          if op['opcode'] in (182, 183)], ['intValue', '<init>'])

    def test_first_operand_can_already_be_object(self):
        plan = reference_integer_factory(OBJECT)
        self.assertTrue(CAP.reference_constructor(plan))
        self.assertTrue(R.semantics(F.generated_class(plan), plan)['verified'])

    def test_reject_wrong_argument_type_or_order(self):
        for args in [[INTEGER, 'Lsample/Options;'], [OBJECT, INTEGER], ['Lsample/Options;', F.BOOLEAN]]:
            plan = reference_integer_factory()
            plan['instantiated_arguments'] = args
            self.assertFalse(CAP.reference_constructor(plan))
            self.assertRaises(F.C.Deferred, F.generated_class, plan)

    def test_reject_wrong_access_or_interface(self):
        for key, value in [('implementation_member', {'access': 2}), ('interface', {'name': 'sample/Factory'})]:
            plan = reference_integer_factory()
            plan[key].update(value)
            self.assertFalse(CAP.reference_constructor(plan))
            self.assertRaises(F.C.Deferred, F.generated_class, plan)

    def test_reject_substituted_wrapper_target(self):
        plan = reference_integer_factory()
        blob = F.generated_class(plan)
        self.assertRaises(F.C.Deferred, R.semantics, blob.replace(b'intValue', b'badValue'), plan)
        plan['constructor_unbox']['member']['loader'] = 'app'
        self.assertFalse(CAP.reference_constructor(plan))

    def test_assembly_preserves_reference_and_sign_extends_integer(self):
        from unittest.mock import patch
        plan = reference_integer_factory()
        raw = F.C.I.Source(F.generated_class(plan))
        wrapper = plan['constructor_unbox']['member']
        target = plan['implementation_member']
        classes = {m['owner']: dict(id=m['class_id'], name=m['owner'], access=17) for m in [wrapper, target]}
        classes['sample/Options'] = dict(id=8, name='sample/Options', access=1)
        sources = SimpleNamespace(lookup=lambda loader, name: classes[name], ty=lambda loader, desc: classes[desc[1:-1]])
        record = dict(contract=plan, methods=[{}, {}, dict(id=42)])
        with patch.object(F.C, 'source_member', side_effect=[wrapper, target]):
            code, proof = ASM.lower(record, sources, raw, raw.code(raw.methods[2])['bytes'])
        self.assertEqual([r['PC'] for r in proof['original_calls']], [14, 17])
        self.assertEqual(code.count(' call boom_m11\n'), 1)
        self.assertIn(' movsxd rax,eax\n mov QWORD PTR [rsp+376],rax', code)
        self.assertIn(' mov rax,QWORD PTR [rsp+368]\n mov QWORD PTR [rsp+72],rax', code)
        self.assertIn(' cmp QWORD PTR [rsp+376],0\n je lambda_m42_null', code)
        self.assertNotIn(' cmp QWORD PTR [rsp+368],0', code)


def lookup_integer_factory(access=4, *, first_int=False):
    plan = fixture(3)
    del plan['private_access']
    first, last = 'Lsample/Options;', 'Lsample/Properties;'
    args = ['I', first, last] if first_int else [first, 'I', last]
    actual = [INTEGER, first, last] if first_int else [first, INTEGER, last]
    descriptor = '(' + ''.join(args) + ')V'
    host = plan['host']
    plan.update(rule=F.LOOKUP_INT_REF_REF_RULE if first_int else F.LOOKUP_REF_INT_REF_RULE,
                access_proof=F.LOOKUP_ACCESS,
                lookup_access=dict(host, method=23, access=access),
                instantiated_arguments=actual, implementation_arguments=args,
                instantiated_descriptor='(' + ''.join(actual) + ')' + VALUE,
                factory_descriptor='()L' + F.FUNCTION3 + ';')
    plan['interface']['name'] = F.FUNCTION3
    plan['implementation']['descriptor'] = descriptor
    plan['implementation_member'].update(access=access, descriptor=descriptor)
    plan['invocation'].update(declared_arguments=args, effective_arguments=[VALUE, *args])
    return plan


class LookupIntegerConstructor(unittest.TestCase):
    def test_own_nonpublic_constructor_retains_both_methods(self):
        for access in (0, 4):
            with self.subTest(access=access):
                plan = lookup_integer_factory(access)
                self.assertTrue(CAP.reference_constructor(plan))
                self.assertEqual(F.unbox_arguments(plan), (2,))
                self.assertEqual(ENTRY.retained_methods(plan), [23, 11])

    def test_generated_reference_casts_straddle_single_unbox(self):
        plan = lookup_integer_factory()
        blob = F.generated_class(plan)
        self.assertTrue(R.semantics(blob, plan)['verified'])
        raw = F.C.I.Source(blob)
        ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([op['opcode'] for op in ops], [187, 89, 25, 192, 25, 192, 182, 25, 192, 183, 176])
        self.assertEqual([raw.class_name(op['operand']['Constant']) for op in ops if op['opcode'] == 192],
                         ['sample/Options', 'java/lang/Integer', 'sample/Properties'])
        self.assertEqual([raw.member(op['operand']['Constant'])['name'] for op in ops
                          if op['opcode'] in (182, 183)], ['intValue', '<init>'])

    def test_reject_different_lookup_or_access(self):
        for access in (1, 2):
            self.assertFalse(CAP.reference_constructor(lookup_integer_factory(access)))
        for field, value in (('method', 12), ('class_id', 8), ('access', 0)):
            plan = lookup_integer_factory()
            plan['lookup_access'][field] = value
            self.assertFalse(CAP.reference_constructor(plan))
        plan = lookup_integer_factory()
        plan['host']['class_id'] = 8
        self.assertFalse(CAP.reference_constructor(plan))

    def test_reject_different_wrapper_position_and_reference_order(self):
        for args in ([INTEGER, 'Lsample/Options;', 'Lsample/Properties;'],
                     ['Lsample/Properties;', INTEGER, 'Lsample/Options;'],
                     ['Lsample/Options;', 'Ljava/lang/Long;', 'Lsample/Properties;']):
            plan = lookup_integer_factory()
            plan.update(instantiated_arguments=args, instantiated_descriptor='(' + ''.join(args) + ')' + VALUE)
            self.assertFalse(CAP.reference_constructor(plan))

    def test_reject_other_factory_or_wrapper_identity(self):
        plan = lookup_integer_factory()
        plan['interface']['name'] = 'sample/Factory'
        plan['factory_descriptor'] = '()Lsample/Factory;'
        self.assertFalse(CAP.reference_constructor(plan))
        for key, value in (('loader', 'app'), ('method', 23), ('name', 'longValue')):
            plan = lookup_integer_factory()
            plan['constructor_unbox']['member'][key] = value
            self.assertFalse(CAP.reference_constructor(plan))

    def test_first_integer_exact_lookup_and_argument_order(self):
        for access in (0, 4):
            plan = lookup_integer_factory(access, first_int=True)
            self.assertTrue(CAP.reference_constructor(plan))
            self.assertEqual(F.unbox_arguments(plan), (1,))
            self.assertEqual(ENTRY.retained_methods(plan), [23, 11])
            blob = F.generated_class(plan)
            self.assertTrue(R.semantics(blob, plan)['verified'])
            raw = F.C.I.Source(blob)
            ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
            self.assertEqual([op['opcode'] for op in ops], [187, 89, 25, 192, 182, 25, 192, 25, 192, 183, 176])
            self.assertEqual([raw.class_name(op['operand']['Constant']) for op in ops if op['opcode'] == 192],
                             ['java/lang/Integer', 'sample/Options', 'sample/Properties'])

    def test_first_integer_rejects_changed_lookup_or_primitive(self):
        for access in (1, 2):
            self.assertFalse(CAP.reference_constructor(lookup_integer_factory(access, first_int=True)))
        for args in ([INTEGER, 'Lsample/Properties;', 'Lsample/Options;'],
                     ['Lsample/Options;', INTEGER, 'Lsample/Properties;'],
                     ['Ljava/lang/Long;', 'Lsample/Options;', 'Lsample/Properties;']):
            plan = lookup_integer_factory(first_int=True)
            plan.update(instantiated_arguments=args, instantiated_descriptor='(' + ''.join(args) + ')' + VALUE)
            self.assertFalse(CAP.reference_constructor(plan))
        plan = lookup_integer_factory(first_int=True)
        plan['rule'] = F.LOOKUP_REF_INT_REF_RULE
        self.assertFalse(CAP.reference_constructor(plan))

    def lower_lookup(self, plan):
        from unittest.mock import patch
        raw = F.C.I.Source(F.generated_class(plan))
        wrapper = plan['constructor_unbox']['member']
        target = plan['implementation_member']
        classes = {m['owner']: dict(id=m['class_id'], name=m['owner'], access=17) for m in [wrapper, target]}
        for cid, name in enumerate(('sample/Options', 'sample/Properties'), 8):
            classes[name] = dict(id=cid, name=name, access=1)
        sources = SimpleNamespace(lookup=lambda loader, name: classes[name], ty=lambda loader, desc: classes[desc[1:-1]])
        record = dict(contract=plan, methods=[{}, {}, dict(id=42)])
        with patch.object(F.C, 'source_member', side_effect=[wrapper, target]):
            code, proof = ASM.lower(record, sources, raw, raw.code(raw.methods[2])['bytes'])
        return code, proof

    def test_first_integer_assembly_converts_before_both_references(self):
        code, proof = self.lower_lookup(lookup_integer_factory(first_int=True))
        self.assertEqual([row['PC'] for row in proof['original_calls']], [9, 22])
        self.assertEqual(code.count(' call boom_m11\n'), 1)
        self.assertIn(' cmp QWORD PTR [rsp+368],0\n je lambda_m42_null', code)
        self.assertIn(' movsxd rax,eax\n mov QWORD PTR [rsp+368],rax', code)
        for src, dest in ((368, 72), (376, 80), (384, 88)):
            self.assertIn(f' mov rax,QWORD PTR [rsp+{src}]\n mov QWORD PTR [rsp+{dest}],rax', code)

    def test_assembly_preserves_both_references_and_sign_extends_middle_argument(self):
        code, proof = self.lower_lookup(lookup_integer_factory())
        self.assertEqual([row['PC'] for row in proof['original_calls']], [14, 22])
        self.assertEqual(code.count(' call boom_m11\n'), 1)
        self.assertIn(' cmp QWORD PTR [rsp+376],0\n je lambda_m42_null', code)
        self.assertIn(' movsxd rax,eax\n mov QWORD PTR [rsp+376],rax', code)
        for src, dest in ((368, 72), (376, 80), (384, 88)):
            self.assertIn(f' mov rax,QWORD PTR [rsp+{src}]\n mov QWORD PTR [rsp+{dest}],rax', code)


def int_function_factory():
    plan = fixture(1)
    del plan['constructor_unbox'], plan['private_access']
    interface = 'java/util/function/IntFunction'
    plan.update(rule=F.PUBLIC_INT_FUNCTION_RULE, access_proof=F.PUBLIC_ACCESS,
                interface=dict(name=interface, class_id=4), factory_descriptor='()L' + interface + ';',
                sam_arguments=['I'], sam_descriptor='(I)' + OBJECT, instantiated_arguments=['I'],
                instantiated_descriptor='(I)' + VALUE)
    plan['implementation_member']['access'] = 1
    return plan


class PrimitiveConstructor(unittest.TestCase):
    def test_direct_int_parameter_and_reference_result(self):
        plan = int_function_factory()
        self.assertTrue(CAP.reference_constructor(plan))
        self.assertEqual(ENTRY.retained_methods(plan), [23])
        self.assertEqual(F.unbox_arguments(plan), ())
        blob = F.generated_class(plan)
        self.assertTrue(R.semantics(blob, plan)['verified'])
        raw = F.C.I.Source(blob)
        ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([op['opcode'] for op in ops], [187, 89, 21, 183, 176])
        self.assertEqual(ops[2]['operand']['Local'], 1)

    def test_reject_boxing_captures_or_another_interface(self):
        for change in [dict(sam_arguments=[OBJECT]), dict(instantiated_arguments=[INTEGER]),
                       dict(captures=[OBJECT]), dict(interface=dict(name='sample/Factory')),
                       dict(constructor_unbox=fixture(1)['constructor_unbox'])]:
            plan = dict(int_function_factory(), **change)
            self.assertFalse(CAP.reference_constructor(plan))
            self.assertRaises(F.C.Deferred, F.generated_class, plan)

    def test_reject_nonpublic_or_wrong_primitive_constructor(self):
        plan = int_function_factory()
        plan['implementation_member']['access'] = 2
        self.assertFalse(CAP.reference_constructor(plan))
        plan = int_function_factory()
        plan['implementation']['descriptor'] = '(J)V'
        self.assertFalse(CAP.reference_constructor(plan))
        self.assertRaises(F.C.Deferred, F.generated_class, plan)

    def test_detect_replaced_local_or_aload(self):
        plan = int_function_factory()
        blob = F.generated_class(plan)
        seq = bytes([89, 21, 1, 183])
        self.assertEqual(blob.count(seq), 1)
        for load in ([25, 1], [21, 0]):
            self.assertRaises(F.C.Deferred, R.semantics, blob.replace(seq, bytes([89, *load, 183])), plan)

    def test_sign_extend_without_cast_or_wrapper(self):
        from unittest.mock import patch
        plan = int_function_factory()
        raw = F.C.I.Source(F.generated_class(plan))
        target = plan['implementation_member']
        sources = SimpleNamespace(lookup=lambda loader, name: dict(id=target['class_id'], name=name))
        record = dict(contract=plan, methods=[{}, {}, dict(id=42)])
        with patch.object(F.C, 'source_member', return_value=target):
            code, proof = ASM.lower(record, sources, raw, raw.code(raw.methods[2])['bytes'])
        self.assertIn(' movsxd rax,DWORD PTR [r12+8]\n mov QWORD PTR [rsp+368],rax', code)
        self.assertIn(' mov rax,QWORD PTR [rsp+368]\n mov QWORD PTR [rsp+72],rax', code)
        self.assertEqual([r['original_member'] for r in proof['original_calls']], [target])
        self.assertNotIn('boom_runtime_cast', code)

    def setUp(self):
        self.sources = SimpleNamespace(classes=[dict(method_ids=[31]), dict(method_ids=[45]), dict(method_ids=[])])
        self.site = dict(class_id=1, UID=31, PC=0, kind=0xb001, depth=3)
        self.context = dict(depth=0)

    def test_different_initializing_class_preserves_helper_identity(self):
        outer = dict(self.site, class_id=2, UID=45, depth=2)
        self.assertEqual(ENTRY._factory_location(self.sources, [outer, self.site], 0, self.context),
                         (self.site, []))

    def test_reject_unknown_helper_and_invalid_class(self):
        for rows in ([], [dict(self.site, UID=45)], [dict(self.site, class_id=3)]):
            self.assertRaises(ValueError, ENTRY._factory_location, self.sources, rows, 0, self.context)

    def test_reject_ambiguous_helper_reports(self):
        for other in (dict(self.site, class_id=2), dict(self.site, depth=2)):
            self.assertRaises(ValueError, ENTRY._factory_location, self.sources, [self.site, other], 0, self.context)
