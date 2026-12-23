"""Checked Boolean object return, unboxing and original factory identity."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location('test_predicate_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('normal-lambda-reference-context-assembly')
F = A.F
ENTRY = load('original-entry-lambda-batch')


def predicate():
    obj = 'Ljava/lang/Object;'
    arg = 'Lsample/Value;'
    desc = '(' + arg + ')' + F.BOXED_BOOLEAN
    first = dict(method=20, pc=8, code_sha256='e' * 64)
    return dict(rule=F.BOOLEAN_RULE, constant=15, captures=[], host=dict(name='sample/Host', class_id=9),
                generated_name='sample/Generated', interface=dict(name='sample/Predicate'),
                factory_descriptor='()Lsample/Predicate;', sam_name='test', sam_result='Z',
                sam_arguments=[obj], sam_descriptor='(' + obj + ')Z',
                instantiated_arguments=[arg], instantiated_descriptor='(' + arg + ')Z',
                instantiated_result='Z', implementation_arguments=[arg],
                implementation_result=F.BOXED_BOOLEAN,
                implementation=dict(owner='sample/Host', name='predicate', descriptor=desc,
                                    interface=False, reference_kind=6),
                implementation_member=dict(owner='sample/Host', name='predicate', descriptor=desc,
                                           method=27, access=10, class_id=9, code_sha256='b' * 64),
                result_unbox=dict(owner='java/lang/Boolean', name='booleanValue', descriptor='()Z',
                                  loader='bootstrap', source_id='jdk:java.base', access=1,
                                  method=73, code_sha256='d' * 64),
                source_instruction=first, source_instructions=[first, dict(first, pc=45)])


class BooleanResult(unittest.TestCase):
    def test_shared_factory_one_entry_and_two_pcs(self):
        p = predicate()
        self.assertTrue(F.domain(p))
        self.assertEqual([8, 45], [r['pc'] for r in F.instruction_origin(p)['host_instructions']])
        p['source_instructions'][1]['pc'] = 8
        with self.assertRaises(ValueError):
            F.generated_class(p)

    def test_wrong_result_target_or_capture_rejected(self):
        for mutation in (dict(captures=['I']), dict(implementation_result='Z'),
                         dict(instantiated_result='I'), dict(sam_arguments=['I']),
                         dict(result_unbox=None), dict(implementation_arguments=[])):
            self.assertFalse(F.domain(dict(predicate(), **mutation)))
        for field, key, wrong in (('implementation_member', 'class_id', 0),
                                  ('implementation_member', 'access', 0x108),
                                  ('implementation', 'reference_kind', 5),
                                  ('implementation', 'interface', True),
                                  ('result_unbox', 'descriptor', '()I'),
                                  ('result_unbox', 'owner', 'sample/Boolean'),
                                  ('result_unbox', 'name', 'valueOf'),
                                  ('result_unbox', 'loader', 'application'),
                                  ('result_unbox', 'source_id', 'other'),
                                  ('result_unbox', 'access', 9),
                                  ('result_unbox', 'method', True)):
            p = predicate()
            p[field][key] = wrong
            self.assertFalse(F.domain(p), (field, key))

    def test_original_shape_predicate_does_not_join_unbox_batch(self):
        p = predicate()
        symbol = dict(arguments=[1, 2, 3])
        target = p['implementation']
        with patch.object(ENTRY.STATIC.C, 'handle', return_value=target):
            self.assertFalse(ENTRY._separate_result_adapter(p, None, symbol))
        with patch.object(ENTRY.STATIC.C, 'handle', return_value=dict(target, descriptor='(Lsample/Value;)Z')):
            self.assertTrue(ENTRY._separate_result_adapter(p, None, symbol))
            self.assertFalse(ENTRY._separate_result_adapter(dict(rule=F.C.RULE), None, symbol))

    def test_actual_class_matches_reference_cast_then_unbox(self):
        p = predicate()
        blob = F.generated_class(p)
        self.assertTrue(A.VERIFY.semantics(blob, p)['verified'])
        raw = A.B.SOURCE.I.Source(blob)
        steps = A.VERIFY.steps(raw, raw.methods[-1])
        self.assertEqual([192, 184, 182, 172], [s[0] for s in steps[1:]])
        self.assertEqual(('java/lang/Boolean', 'booleanValue', '()Z', False), steps[-2][1:5])
        self.assertEqual('sample/Value', steps[1][1])
        self.assertEqual(blob, F.generated_class(deepcopy(p)))

    def test_reject_changed_bytecode_and_unboxing_member(self):
        p = predicate()
        blob = F.generated_class(p)
        raw = A.B.SOURCE.I.Source(blob)
        code = raw.code(raw.methods[-1])['bytes']
        changed = code[:-4] + b'\xb8' + code[-3:]
        with self.assertRaises(ValueError):
            A.VERIFY.semantics(blob.replace(code, changed), p)
        with self.assertRaises(ValueError):
            A.VERIFY.semantics(blob.replace(b'booleanValue', b'booleanOther'), p)
        with self.assertRaises(ValueError):
            A.VERIFY.semantics(blob, dict(p, result_unbox=None))

    def test_actual_invocation_pcs_and_code_digest(self):
        p = predicate()
        blob = F.generated_class(p)
        raw = A.B.SOURCE.I.Source(blob)
        code = raw.code(raw.methods[-1])['bytes']
        method = dict(name='test', descriptor=p['sam_descriptor'], id=37,
                      code_length=len(code), code_sha256=sha256(code).hexdigest())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'Generated.class'
            path.write_bytes(blob)
            g = dict(contract=p, methods=[method], class_file=A.B.SOURCE.S.artifact(path))
            _, _, ops, invoke = A._boolean_sam(g)
            self.assertEqual((5, 8, 11), (invoke, ops[-2]['pc'], ops[-1]['pc']))
            method['code_sha256'] = '0' * 64
            with self.assertRaises(ValueError):
                A._boolean_sam(g)

    def test_guarded_calls_null_and_result_order(self):
        guard = (' cmp DWORD PTR [rbx],0\n jne lambda_m37_throw\n'
                 ' cmp QWORD PTR [rbx+16],0\n jne lambda_m37_throw\n')
        before = (' call boom_m27\n' + guard + ' cmp DWORD PTR [rbx],0\n jne lambda_m37_throw\n'
                  ' and eax,1\n mov QWORD PTR [rsp+320],rax\nlambda_m37_null:\n mov DWORD PTR [rbx],4\n')
        rendered, proof = A._unbox(before, predicate(), 37, 8)
        self.assertEqual(before, rendered.replace(proof['added'], ''))
        self.assertIn(' call boom_m27\n' + guard, rendered)
        self.assertIn(A.B.BASE.pc_source(37, 8) + ' test rax,rax\n jz lambda_m37_null\n'
                      ' mov QWORD PTR [rsp+64],rax\n mov rcx,rbx\n lea rdx,[rsp+64]\n'
                      ' call boom_m73\n' + guard + ' and eax,1\n mov QWORD PTR [rsp+320],rax\n', rendered)
        self.assertEqual(1, rendered.count(' and eax,1\n'))
        for broken in (before.replace(guard, ''), before * 2, before.replace('],4\n', '],1\n')):
            with self.assertRaises(ValueError):
                A._unbox(broken, predicate(), 37, 8)
