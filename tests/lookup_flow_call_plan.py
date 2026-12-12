"""Unit checks for the original bytecode to call-packet plan."""
from pathlib import Path
import hashlib
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/lookup-flow-call-plan.py'
spec = importlib.util.spec_from_file_location('call_plan_tests', path)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)

IDS = dict(Object=4591, I=109940, J=109941, V=109944)


class Raw:
    name = 'java/lang/invoke/LambdaForm$MH'

    def __init__(self, code, init='b1'):
        self.methods = [dict(name='invoke', bytes=bytes.fromhex(code)),
                        dict(name='<clinit>', bytes=bytes.fromhex(init))]
        self.members = {
            cp: dict(name='invokeBasic', interface=False, owner='java/lang/invoke/MethodHandle', descriptor=desc)
            for cp, desc in [(12, '(Ljava/lang/Object;)J'), (13, '(I)V'), (14, '(Ljava/lang/Object;)J'), (15, '()I')]}
        self.proof = dict(verified=True, flow_family='typed', raw_class_name=self.name,
                          entry_Code_SHA256=hashlib.sha256(self.methods[0]['bytes']).hexdigest(),
                          initializer_Code_SHA256=hashlib.sha256(self.methods[1]['bytes']).hexdigest())

    def code(self, method):
        return method

    def member(self, cp):
        return self.members[cp]

    def plan(self):
        return F.declarations(self, self.proof, IDS)


class CallPlanTests(unittest.TestCase):
    def test_one_packet_per_caller_and_constant(self):
        raw = Raw('b6 000c b6 000d b6 000c b1')
        planned = F.requests_for_slots(raw.plan(), [dict(type_id=100), dict(type_id=101)])
        self.assertEqual([(r['caller'], r['CP']) for r in planned], [(100, 12), (100, 13), (101, 12), (101, 13)])
        self.assertEqual([p['PC'] for p in planned[0]['original_call_PCs']], [0, 6])
        self.assertEqual(planned[0]['result'], IDS['J'])
        self.assertEqual(planned[1]['full_user_argument_ids'], [IDS['I']])
        self.assertEqual(F.counts(planned), dict(callers=2, packets=4, occurrences=6, argument_entries=4))

    def test_same_descriptor_different_constants(self):
        self.assertEqual([v['CP'] for v in Raw('b6 000e b6 000c b1').plan()], [14, 12])

    def test_zero_arguments_and_unrelated_helper(self):
        raw = Raw('b8 000d b6 000f ac')
        raw.members[13].update(name='checkSpreadArgument', owner='java/lang/invoke/MethodHandleImpl')
        site, = raw.plan()
        self.assertEqual((site['CP'], site['full_user_argument_ids'], site['original_call_PCs'][0]['PC']), (15, [], 3))

    def test_invocation_must_be_virtual_on_the_expected_owner(self):
        for opcode in ('b8 000c', 'b7 000c', 'b9 000c 02 00'):
            with self.assertRaises(ValueError):
                Raw(opcode+' b1').plan()
        raw = Raw('b6 000c b1')
        raw.members[12].update(owner='Other')
        with self.assertRaises(ValueError):
            raw.plan()

    def test_reject_wrong_class_and_changed_code(self):
        for key in ('raw_class_name', 'entry_Code_SHA256', 'initializer_Code_SHA256'):
            raw = Raw('b6 000c b1')
            raw.proof[key] = 'wrong'
            with self.assertRaises(ValueError):
                raw.plan()

    def test_initializer_and_empty_entry_do_not_supply_calls(self):
        for raw in (Raw('b1'), Raw('b6 000c b1', 'b6 000d b1')):
            with self.assertRaises(ValueError):
                raw.plan()

    def test_unknown_types_are_not_object(self):
        for descriptor in ('(V)I', '(Ljava/lang/String;)J', '([Ljava/lang/Object;)J'):
            raw = Raw('b6 000c b1')
            raw.members[12].update(descriptor=descriptor)
            with self.assertRaises(ValueError):
                raw.plan()
        with self.assertRaises(ValueError):
            F.type_id('Long', dict(J=True))

    def test_reject_aliases_and_duplicate_occurrences(self):
        calls = Raw('b6 000c b1').plan()
        with self.assertRaises(ValueError):
            F.requests_for_slots(calls, [dict(type_id=12)]*2)
        rows = F.requests_for_slots(calls, [dict(type_id=12)])
        for other in (rows[0], dict(rows[0], CP=15)):
            with self.assertRaises(ValueError):
                F.counts(rows+[other])


if __name__ == '__main__':
    unittest.main()
