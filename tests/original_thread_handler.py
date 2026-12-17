"""Shared constant pool calls, generated Class and x64 callback checks."""
from hashlib import sha256
from unittest.mock import patch
import unittest

import original_entry_auto_batch as auto
import original_static_lambda as fixture
from linked_long_unary_bridge import UnaryFrame, bridge


L = fixture.L
F = fixture.load('normal-lambda-static-cohort-source')
ARGS = ['Ljava/lang/Thread;', 'Ljava/lang/Throwable;']
DESC = '(' + ''.join(ARGS) + ')V'
NAME = 'uncaughtException'


def batch():
    data = fixture.batch()
    record = data[0][0]
    p = record['contract']
    p.update(rule=F.SHARED_RULE, sam_name=NAME, factory_descriptor='()L' + L.HANDLER + ';',
             sam_descriptor=DESC, instantiated_descriptor=DESC,
             source_instructions=[p['source_instruction'], dict(method=14, pc=7, code_sha256='second')])
    for group in ('sam', 'instantiated', 'implementation'):
        p[group + '_arguments'] = ARGS.copy()
        p[group + '_result'] = 'V'
    p['interface'].update(name=L.HANDLER, source_sha256='iface')
    p['implementation'].update(name='report', descriptor=DESC, interface=False)
    p['implementation_member'].update(name='report', descriptor=DESC, code_sha256='code', class_sha256='host')
    record['methods'][1]['descriptor'] = p['factory_descriptor']
    record['methods'][2].update(name=NAME, descriptor=DESC, code_length=8)
    facts = data[1]['per_record']['20']
    facts.update(type_ids={fixture.OBJ: 2, ARGS[0]: 8, ARGS[1]: 9}, SAM_original_declarations=[
        dict(UID=16, holder=3, name=NAME, descriptor=DESC, access=0x401, original_Class_SHA256='iface')])
    data[4]['selected_methods'].update({
        '13': dict(class_id=4, name='report', descriptor=DESC, code_sha256='code', source_sha256='host'),
        '14': dict(class_id=4, code_sha256='second')})
    return data


class HandlerFrame(UnaryFrame):
    def __init__(self):
        super().__init__(handler=True)
        self.record = batch()[0][0]
        self.bindings[L.HANDLER] = 3

    def verify(self):
        return bridge.verify_thread_handler(self, self.symbols, self.record, self.bindings, self.factory)


class Handler(unittest.TestCase):
    def test_generated_class(self):
        p = batch()[0][0]['contract']
        self.assertTrue(F.thread_handler(p))
        raw = F.C.I.Source(F.generated_class(p))
        body = raw.code(raw.methods[2])
        self.assertEqual(body['max_locals'], 3)
        ops = list(F.C.I.stream(body['bytes']))
        self.assertEqual([(op['pc'], op['opcode']) for op in ops], [(0, 25), (2, 25), (4, 184), (7, 177)])
        self.assertEqual([op['operand']['Local'] for op in ops[:2]], [1, 2])
        self.assertEqual(raw.member(ops[2]['operand']['Constant'])['descriptor'], DESC)

    def test_both_callers_one_receiver(self):
        plan = L.project(*batch())
        self.assertEqual([(r['caller'], r['PC'], r['factory']) for r in plan['sites']], [(12, 5, 41), (14, 7, 41)])
        self.assertEqual(plan['tables'][0]['appended'], [dict(receiver=20, target=42)])
        self.assertEqual(plan['edges'][-1], (42, 13))

    def test_secondary_origin_cannot_disappear_or_change(self):
        for key, value in [('class_id', 7), ('code_sha256', 'incorrect')]:
            data = batch()
            data[4]['selected_methods']['14'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                L.project(*data)
        data = batch()
        data[0][0]['contract']['source_instructions'].pop()
        with self.assertRaises(ValueError):
            L.project(*data)

    def test_exact_signature_required(self):
        for key, value in [('implementation_arguments', ARGS[::-1]), ('sam_name', 'accept'),
                           ('sam_descriptor', '(JJ)V'), ('instantiated_result', 'I'),
                           ('factory_descriptor', '()Ljava/lang/Runnable;'), ('captures', [ARGS[0]])]:
            data = batch()
            data[0][0]['contract'][key] = value
            with self.subTest(key=key):
                self.assertFalse(F.thread_handler(data[0][0]['contract']))
                with self.assertRaises(ValueError):
                    L.project(*data)

    def test_native_arguments_and_cleanup(self):
        proof = HandlerFrame().verify()
        self.assertEqual(proof['argv_offsets'], [8, 16])
        self.assertEqual(proof['failure_branches'], 6)
        self.assertLess(proof['ensure_RVA'], proof['call_RVA'])
        self.assertLess(proof['call_RVA'], proof['leave_RVA'])
        self.assertFalse(proof['execution_inferred'])

    def test_x64_slot_width_and_error_branches(self):
        for name, byte in [('input', 4), ('throwable', 4), ('argv2', 0), ('argv', 4),
                           ('pc4', 7), ('pc7', 7), ('context_restore', 4)]:
            frame = HandlerFrame()
            frame.code[frame.offsets[name] + byte] ^= 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                frame.verify()
        for index in range(6):
            frame = HandlerFrame()
            frame.code[frame.branches[index]] ^= 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                frame.verify()

    def test_retained_target_needs_no_compiler_request(self):
        router = auto.Routing()
        router.setUp()
        self.addCleanup(router.doCleanups)
        fx = router.fx
        fx.selection['selected_methods']['11'] = dict(class_id=0, name='identity',
            descriptor=fx.methods[1]['descriptor'], code_sha256=sha256(fx.impl).hexdigest(), source_sha256='a' * 64)
        value = router.prepare()
        self.assertEqual(value['kind'], 'static-lambda-factory')
        self.assertEqual(value['request']['retained_implementation_ids'], [11])
        self.assertEqual(value['request']['compiler_requests'], [])
        self.assertFalse(value['request']['factories_installed'] or value['request']['execution_inferred'])
        fx.impl = b'\xb1'
        with self.assertRaises(ValueError):
            router.prepare()

    def test_shared_diagnostic_cannot_replace_observed_caller(self):
        fx = auto.lambdas.LambdaEntry()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        fx.text = fx.text.replace('55,3,0,10,9', '55,3,0,15,9')
        extra = dict(method=15, name='other', descriptor='()V', pc=1, code_sha256='other')
        inventory = auto.lambdas.M.STATIC
        with patch.object(inventory, 'instructions',
                          lambda p: [p['source_instruction']] + ([extra] if p['constant'] == 9 else [])):
            stop = fx.resolve()
            self.assertEqual(stop['diagnostic']['DWORDs'][3], 15)
            self.assertEqual(stop['caller']['original']['UID'], 10)
            self.assertEqual(stop['caller']['operation']['pc'], 6)
            self.assertEqual(auto.lambdas.M.prepare(fx, fx.selection, stop)['implementation_ids'], [11])
            fx.text = fx.text.replace('55,3,0,15,9', '55,3,0,16,9')
            with self.assertRaises(ValueError):
                fx.resolve()


if __name__ == '__main__':
    unittest.main()
