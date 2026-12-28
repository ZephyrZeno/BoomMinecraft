"""Check public constructor references with mixed primitive and reference parameters."""
from itertools import permutations
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_integer_constructor import ASM, CAP, ENTRY, F, R, VALUE, fixture


REFERENCE = 'Lsample/Options;'


def boolean_factory():
    plan = fixture()
    del plan['private_access']
    args = ['Z', REFERENCE]
    descriptor = '(Z' + REFERENCE + ')V'
    plan.update(rule=F.PUBLIC_BOOLEAN_RULE, access_proof=F.PUBLIC_ACCESS,
                instantiated_arguments=[F.BOOLEAN, REFERENCE], implementation_arguments=args,
                instantiated_descriptor='(' + F.BOOLEAN + REFERENCE + ')' + VALUE)
    plan['implementation']['descriptor'] = descriptor
    plan['implementation_member'].update(access=1, descriptor=descriptor)
    plan['invocation'].update(declared_arguments=args, effective_arguments=[VALUE, *args])
    plan['constructor_unbox']['member'].update(owner='java/lang/Boolean', name='booleanValue', descriptor='()Z')
    return plan


def mixed_factory(args=('Z', 'I', REFERENCE)):
    plan = fixture(3)
    del plan['private_access']
    boolean = boolean_factory()['constructor_unbox']
    boolean['member'].update(method=12, class_id=5, class_sha256='e' * 64)
    boolean['ordinary_target']['class_sha256'] = 'e' * 64
    adapters = {'Z': boolean, 'I': plan.pop('constructor_unbox')}
    instantiated = [{'Z': F.BOOLEAN, 'I': F.INTEGER}.get(t, t) for t in args]
    descriptor = '(' + ''.join(args) + ')V'
    plan.update(rule=F.PUBLIC_BOOLEAN_INT_RULE, access_proof=F.PUBLIC_ACCESS,
                constructor_unboxes=[adapters[t] for t in args if t in adapters],
                factory_descriptor='()L' + F.FUNCTION3 + ';',
                instantiated_arguments=instantiated, implementation_arguments=list(args),
                instantiated_descriptor='(' + ''.join(instantiated) + ')' + VALUE)
    plan['interface']['name'] = F.FUNCTION3
    plan['implementation']['descriptor'] = descriptor
    plan['implementation_member'].update(access=1, descriptor=descriptor)
    plan['invocation'].update(declared_arguments=list(args), effective_arguments=[VALUE, *args])
    return plan


def float_pair_factory():
    plan = fixture(3)
    del plan['private_access']
    args = ['F', 'F', REFERENCE]
    descriptor = '(' + ''.join(args) + ')V'
    plan.update(rule=F.PUBLIC_FLOAT_PAIR_RULE, access_proof=F.PUBLIC_ACCESS,
                factory_descriptor='()L' + F.FUNCTION3 + ';',
                instantiated_arguments=[F.FLOAT, F.FLOAT, REFERENCE], implementation_arguments=args,
                instantiated_descriptor='(' + F.FLOAT * 2 + REFERENCE + ')' + VALUE)
    plan['interface']['name'] = F.FUNCTION3
    plan['implementation']['descriptor'] = descriptor
    plan['implementation_member'].update(access=1, descriptor=descriptor)
    plan['invocation'].update(declared_arguments=args, effective_arguments=[VALUE, *args])
    plan['constructor_unbox']['member'].update(owner='java/lang/Float', name='floatValue', descriptor='()F')
    return plan


class FloatPairConstructor(unittest.TestCase):
    def test_one_wrapper_dependency_two_calls(self):
        plan = float_pair_factory()
        self.assertTrue(CAP.reference_constructor(plan))
        self.assertEqual(ENTRY.retained_methods(plan), [23, 11])
        self.assertEqual(list(F.unbox_calls(plan)), [1, 2])
        blob = F.generated_class(plan)
        self.assertTrue(R.semantics(blob, plan)['verified'])
        raw = F.C.I.Source(blob)
        code = raw.code(raw.methods[2])['bytes']
        calls = [raw.member(op['operand']['Constant']) for op in F.C.I.stream(code) if op['opcode'] == 182]
        self.assertEqual([(m['owner'], m['name'], m['descriptor']) for m in calls],
                         [('java/lang/Float', 'floatValue', '()F')] * 2)

    def test_reject_other_shapes_and_loaders(self):
        for key, value in [('captures', [VALUE]), ('interface', dict(name='other/Function3')),
                           ('instantiated_arguments', [F.INTEGER, F.FLOAT, REFERENCE]),
                           ('implementation_arguments', ['F', REFERENCE, 'F']),
                           ('implementation_arguments', ['Z', 'I', 'F']),
                           ('sam_arguments', [F.OBJECT, F.FLOAT, F.OBJECT])]:
            plan = float_pair_factory()
            plan[key] = value
            self.assertFalse(CAP.reference_constructor(plan), key)
        for change in (dict(loader='app'), dict(name='intValue'), dict(descriptor='()D')):
            plan = float_pair_factory()
            plan['constructor_unbox']['member'].update(change)
            self.assertRaises(F.C.Deferred, F.generated_class, plan)
        self.assertFalse(F._boolean_integer_reference(['Z', 'I', 'F']))

    def test_preserve_raw_float_bits_and_distinct_slots(self):
        plan = float_pair_factory()
        raw = F.C.I.Source(F.generated_class(plan))
        wrapper = plan['constructor_unbox']['member']
        calls = [wrapper, wrapper, plan['implementation_member']]
        classes = {m['owner']: dict(id=m['class_id'], name=m['owner'], access=17) for m in calls}
        classes['sample/Options'] = dict(id=8, name='sample/Options', access=1)
        sources = SimpleNamespace(lookup=lambda loader, name: classes[name],
                                  ty=lambda loader, desc: classes[desc[1:-1]])
        with patch.object(F.C, 'source_member', side_effect=calls):
            code, proof = ASM.lower(dict(contract=plan, methods=[{}, {}, dict(id=42)]),
                                    sources, raw, raw.code(raw.methods[2])['bytes'])
        self.assertEqual([r['original_member'] for r in proof['original_calls']], calls)
        self.assertEqual(code.count(' call boom_m11\n'), 2)
        self.assertEqual(code.count(' mov eax,eax\n'), 2)
        for i in range(2):
            slot = f'QWORD PTR [rsp+{368 + 8 * i}]'
            self.assertIn(f' cmp {slot},0\n je lambda_m42_null', code)
            self.assertIn(f' mov eax,eax\n mov {slot},rax', code)
            self.assertIn(f' mov rax,{slot}\n mov QWORD PTR [rsp+{72 + 8 * i}],rax', code)


class MixedConstructor(unittest.TestCase):
    def test_permutations_keep_the_original_wrapper_call_order(self):
        for args in permutations(['Z', 'I', REFERENCE]):
            with self.subTest(args=args):
                plan = mixed_factory(args)
                self.assertTrue(CAP.reference_constructor(plan))
                ids = [12 if t == 'Z' else 11 for t in args if t != REFERENCE]
                self.assertEqual(ENTRY.retained_methods(plan), [23, *ids])
                blob = F.generated_class(plan)
                self.assertTrue(R.semantics(blob, plan)['verified'])
                raw = F.C.I.Source(blob)
                ops = F.C.I.stream(raw.code(raw.methods[2])['bytes'])
                self.assertEqual([raw.member(op['operand']['Constant'])['descriptor']
                                  for op in ops if op['opcode'] == 182],
                                 ['()' + t for t in args if t != REFERENCE])

    def test_two_distinct_original_conversions_are_required(self):
        for change in ('reverse', 'duplicate', 'remove', 'extra', 'loader', 'widen', 'id', 'legacy'):
            plan = mixed_factory()
            wrappers = plan['constructor_unboxes']
            if change == 'reverse':
                wrappers.reverse()
            elif change == 'duplicate':
                wrappers[1] = wrappers[0]
            elif change == 'remove':
                wrappers.pop()
            elif change == 'extra':
                wrappers.append(wrappers[0])
            elif change == 'loader':
                wrappers[1]['member']['loader'] = 'app'
            elif change == 'widen':
                wrappers[0]['primitive_widening'] = True
            elif change == 'id':
                wrappers[1]['member']['method'] = wrappers[0]['member']['method']
            else:
                plan['constructor_unbox'] = wrappers[0]
            self.assertFalse(CAP.reference_constructor(plan), change)
            self.assertRaises(F.C.Deferred, F.generated_class, plan)

    def test_reject_inexact_or_captured_sam(self):
        for key, value in [('captures', [VALUE]), ('interface', dict(name='sample/Factory')),
                           ('sam_arguments', [F.BOOLEAN, F.OBJECT, F.OBJECT]),
                           ('instantiated_arguments', [F.INTEGER, F.BOOLEAN, REFERENCE]),
                           ('instantiated_arguments', [F.BOOLEAN, F.INTEGER, VALUE]),
                           ('implementation_arguments', ['Z', 'J', REFERENCE])]:
            plan = mixed_factory()
            plan[key] = value
            self.assertFalse(CAP.reference_constructor(plan), key)

    def test_wrapper_results_and_reference_survive_outgoing_calls(self):
        for args in permutations(['Z', 'I', REFERENCE]):
            plan = mixed_factory(args)
            raw = F.C.I.Source(F.generated_class(plan))
            calls = [r['member'] for r in plan['constructor_unboxes']] + [plan['implementation_member']]
            classes = {m['owner']: dict(id=m['class_id'], name=m['owner'], access=17) for m in calls}
            classes['sample/Options'] = dict(id=8, name='sample/Options', access=1)
            sources = SimpleNamespace(lookup=lambda loader, name: classes[name],
                                      ty=lambda loader, desc: classes[desc[1:-1]])
            with patch.object(F.C, 'source_member', side_effect=calls):
                code, proof = ASM.lower(dict(contract=plan, methods=[{}, {}, dict(id=42)]),
                                        sources, raw, raw.code(raw.methods[2])['bytes'])
            self.assertEqual(len(proof['original_calls']), 3)
            offsets = [code.index(f" call boom_m{m['method']}\n") for m in calls]
            self.assertEqual(offsets, sorted(offsets))
            for i, t in enumerate(args):
                slot = f'QWORD PTR [rsp+{368 + 8 * i}]'
                self.assertIn(f' mov rax,{slot}\n mov QWORD PTR [rsp+{72 + 8 * i}],rax', code)
                self.assertEqual(code.count(f' cmp {slot},0\n je lambda_m42_null'), int(t != REFERENCE))
                if t != REFERENCE:
                    conversion = 'and eax,1' if t == 'Z' else 'movsxd rax,eax'
                    self.assertIn(f' {conversion}\n mov {slot},rax', code)


class BooleanConstructor(unittest.TestCase):
    def test_generated_program_unboxes_only_the_first_argument(self):
        plan = boolean_factory()
        self.assertTrue(CAP.reference_constructor(plan))
        self.assertEqual(ENTRY.retained_methods(plan), [23, 11])
        blob = F.generated_class(plan)
        self.assertTrue(R.semantics(blob, plan)['verified'])
        raw = F.C.I.Source(blob)
        ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([op['opcode'] for op in ops], [187, 89, 25, 192, 182, 25, 192, 183, 176])
        self.assertEqual([raw.class_name(op['operand']['Constant']) for op in ops if op['opcode'] == 192],
                         ['java/lang/Boolean', 'sample/Options'])
        self.assertEqual([raw.member(op['operand']['Constant'])['name'] for op in ops
                          if op['opcode'] in (182, 183)], ['booleanValue', '<init>'])

    def test_wrapper_requires_the_original_bootstrap_method(self):
        for key, value in [('loader', 'app'), ('source_id', 'sample.jar'), ('owner', 'java/lang/Integer'),
                           ('name', 'intValue'), ('access', 9), ('descriptor', '()I'), ('method', 23)]:
            plan = boolean_factory()
            plan['constructor_unbox']['member'][key] = value
            self.assertFalse(CAP.reference_constructor(plan), key)
            self.assertRaises(F.C.Deferred, F.generated_class, plan)

    def test_unrelated_reference_or_reversed_order_is_rejected(self):
        for args in [[F.BOOLEAN, VALUE], [REFERENCE, F.BOOLEAN], [F.INTEGER, REFERENCE], [F.BOOLEAN]]:
            plan = boolean_factory()
            plan['instantiated_arguments'] = args
            self.assertFalse(CAP.reference_constructor(plan), args)
            self.assertRaises(F.C.Deferred, F.generated_class, plan)

    def test_only_the_declared_primitive_is_allowed(self):
        for args in [['I', REFERENCE], ['Z', 'Z'], ['Z'], [REFERENCE, 'Z']]:
            plan = boolean_factory()
            plan['implementation_arguments'] = args
            self.assertRaises(F.C.Deferred, F.generated_class, plan)

    def test_access_and_capture_constraints(self):
        for key, value in [('rule', F.RULE), ('access_proof', F.PRIVATE_ACCESS), ('captures', [REFERENCE]),
                           ('sam_name', 'get'), ('interface', dict(name='sample/Other'))]:
            plan = boolean_factory()
            plan[key] = value
            self.assertFalse(CAP.reference_constructor(plan), key)
        plan = boolean_factory()
        plan['implementation_member']['access'] = 2
        self.assertFalse(CAP.reference_constructor(plan))

    def test_changed_class_operands_are_detected(self):
        plan = boolean_factory()
        blob = F.generated_class(plan)
        for before, after in [(b'booleanValue', b'booleanOther'), (b'sample/Options', b'sample/Changed')]:
            mutated = blob.replace(before, after)
            self.assertNotEqual(blob, mutated)
            self.assertRaises(F.C.Deferred, R.semantics, mutated, plan)

    def test_closure_rejects_unverified_conversions(self):
        for key, value in [('primitive_widening', True), ('final_wrapper', False)]:
            plan = boolean_factory()
            plan['constructor_unbox'][key] = value
            self.assertFalse(CAP.reference_constructor(plan), key)

    def test_boolean_and_pointer_have_distinct_operand_cells(self):
        plan = boolean_factory()
        raw = F.C.I.Source(F.generated_class(plan))
        wrapper = plan['constructor_unbox']['member']
        target = plan['implementation_member']
        classes = {m['owner']: dict(id=m['class_id'], name=m['owner'], access=17) for m in [wrapper, target]}
        classes['sample/Options'] = dict(id=8, name='sample/Options', access=1)
        sources = SimpleNamespace(lookup=lambda loader, name: classes[name], ty=lambda loader, desc: classes[desc[1:-1]])
        record = dict(contract=plan, methods=[{}, {}, dict(id=42)])
        with patch.object(F.C, 'source_member', side_effect=[wrapper, target]):
            code, proof = ASM.lower(record, sources, raw, raw.code(raw.methods[2])['bytes'])
        self.assertEqual([r['PC'] for r in proof['original_calls']], [9, 17])
        self.assertEqual(code.count(' call boom_m11\n'), 1)
        self.assertIn(' and eax,1\n mov QWORD PTR [rsp+368],rax', code)
        self.assertIn(' mov rax,QWORD PTR [rsp+376]\n mov QWORD PTR [rsp+80],rax', code)
        self.assertIn(' cmp QWORD PTR [rsp+368],0\n je lambda_m42_null', code)
        self.assertNotIn(' cmp QWORD PTR [rsp+376],0', code)
