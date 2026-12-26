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
