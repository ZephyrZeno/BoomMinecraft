"""Reference stack plans and Win64 argument, field and return transfers."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'slots', Path(__file__).resolve().parents[1] / 'scripts/original-reference-stack-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def source(hex_code, pcs, descriptor='()LResult;', locals_=1, stack=3):
    code = bytes.fromhex(hex_code)
    return dict(UID=12, Class=20, Code_hex=code.hex(), Code_SHA256=hashlib.sha256(code).hexdigest(),
                emitted_PCs=pcs, descriptor=descriptor, access=1, max_stack=stack, max_locals=locals_,
                original_handlers=[], deferred_types=[])


def call(pc, op, name, desc, index):
    interface = op == 185
    return dict(caller=12, PC=pc, end_PC=pc+(5 if interface else 3), constant=index, opcode=op,
                kind='interface-dispatch' if interface else 'original-code', target=33,
                label=f'boom_batch_call_20_{index}_185' if interface else 'boom_m33',
                member=dict(name=name, descriptor=desc, interface=interface))


def field(pc, op):
    return dict(caller=12, PC=pc, end_PC=pc+3, constant=7, opcode=op, reference=True,
                storage_bytes=8, map_id=9, label='boom_field_map9', field=dict(descriptor='LOwner;'))


class StackPlan(unittest.TestCase):
    def setUp(self):
        self.method = source('bb0002 59 2a b40007 b900080100 b70009 b0', [0, 3, 4, 5, 8, 13, 16])
        self.objects = [dict(caller=12, PC=0, end_PC=3, constant=2, label='boom_object_new')]
        self.calls = [call(8, 185, 'items', '()LItems;', 8), call(13, 183, '<init>', '(LItems;)V', 9)]
        self.fields = [field(5, 180)]

    def plan(self):
        return M.plan(self.method, self.calls, self.fields, self.objects)

    def test_dup_survives_constructor(self):
        plan = self.plan()
        self.assertEqual([(r['source'], r['slot']) for r in plan],
                         [(None, 1), (1, 2), (0, 3), (None, 3), (None, 3), (None, 2), (None, 1)])
        self.assertEqual([r['pop'] for r in plan], [0, 0, 0, 1, 1, 2, 1])

    def test_two_argument_static_call(self):
        m = source('2a 2b b80006 b0', [0, 1, 2, 5], '(LA;LB;)LResult;', 2, 2)
        m['access'] = 8
        rows = M.plan(m, [call(2, 184, 'wrap', m['descriptor'], 6)], [], [])
        self.assertEqual([r['slot'] for r in rows], [2, 3, 2, 2])

    def test_capture_a_field(self):
        m = source('2a 2b b50007 b1', [0, 1, 2, 5], '(LOwner;)V', 2, 2)
        rows = M.plan(m, [], [field(2, 181)], [])
        self.assertEqual((rows[2]['pop'], rows[2]['push']), (2, 0))

    def test_unsupported_primitive(self):
        self.calls[0]['member']['descriptor'] = '()I'
        self.assertRaises(ValueError, self.plan)

    def test_null_instruction_not_accepted_as_load(self):
        self.method = source('01 b0', [0, 1], stack=1)
        self.assertRaises(ValueError, M.plan, self.method, [], [], [])

    def test_interface_argument_mismatch(self):
        self.calls[0]['member']['descriptor'] = '(LOther;)LItems;'
        self.assertRaises(ValueError, self.plan)

    def test_constructor_must_be_void(self):
        self.calls[1]['member']['descriptor'] = '(LItems;)LResult;'
        self.assertRaises(ValueError, self.plan)

    def test_unconsumed_duplicate(self):
        self.calls[1]['member']['descriptor'] = '()V'
        self.assertRaises(ValueError, self.plan)

    def test_stack_underflow(self):
        self.calls[1]['member']['descriptor'] = '(LA;LB;LC;)V'
        self.assertRaises(ValueError, self.plan)

    def test_wrong_frame(self):
        self.method['max_stack'] += 1
        self.assertRaises(ValueError, self.plan)

    def test_bad_constant(self):
        self.objects[0]['constant'] += 1
        self.assertRaises(ValueError, self.plan)

    def test_duplicate_site(self):
        self.calls.append(self.calls[0])
        self.assertRaises(ValueError, self.plan)

    def test_unrecognized_field(self):
        self.fields[0]['reference'] = False
        self.assertRaises(ValueError, self.plan)

    def test_foreign_caller(self):
        self.fields[0]['caller'] += 1
        self.assertRaises(ValueError, self.plan)

    def test_wrong_local(self):
        m = source('2b b0', [0, 1], stack=1)
        self.assertRaises(ValueError, M.plan, m, [], [], [])


class MachineTransfers(unittest.TestCase):
    def setUp(self):
        self.body = bytearray.fromhex(
            '488b8424 c8000000 4889442440 488b8424 d0000000 4889442448 '
            '488b4c2430 488d542440 e800000000 4c8b542430 41833a00 7520 48898424 c8000000')
        self.row = dict(PC=12, opcode=184, slot=1, pop=2, push=1)
        self.at = self.body.index(232)
        self.throw = len(self.body) - 8 + 32

    def invoke(self):
        M._invoke(self.body, 0, self.at, len(self.body), self.row, 12, self.throw)

    def test_forward_pair(self):
        self.invoke()

    def test_argument_order(self):
        self.body[4], self.body[17] = self.body[17], self.body[4]
        self.assertRaises(ValueError, self.invoke)

    def test_return_slot(self):
        self.body[-4] ^= 8
        self.assertRaises(ValueError, self.invoke)

    def test_exception_destination(self):
        self.throw += 1
        self.assertRaises(ValueError, self.invoke)

    def test_field_write(self):
        body = bytearray.fromhex(
            '488b8c24 d8000000 488b542430 e800000000 4c8b542430 41833a00 7415 '
            '41c74204 02000000 41c74208 0c000000 e9 20000000 4c8bd8 488b8424 e0000000 498903')
        args = (body, 0, 13, len(body), dict(PC=2, slot=3, push=0), 12, len(body)-14+32)
        M._field(*args)
        body[-7] ^= 8
        self.assertRaises(ValueError, M._field, *args)

    def test_complete_reference_return(self):
        m = source('2a b80003 b0', [0, 1, 4], stack=1)
        edge = call(1, 184, 'wrap', '(LView;)LResult;', 3)
        trace = bytes.fromhex('c78424 e8000000')
        body = bytearray(trace + struct.pack('<I', 0) + bytes.fromhex('488b8424 c0000000 48898424 c8000000'))
        body += trace + struct.pack('<I', 1)
        at = len(body) + 23
        body += bytes.fromhex('488b8424 c8000000 4889442440 488b4c2430 488d542440 e800000000 '
                              '4c8b542430 41833a00 751d 48898424 c8000000')
        body += trace + struct.pack('<I', 4) + bytes.fromhex('488b8424 c8000000 eb0c')
        throw = len(body)
        body += bytes.fromhex('488b4c2430 e8 00000000 33c0 48898424 00010000')
        assembly = ''.join(f'boom_m12_body_L{pc}:\n    mov DWORD PTR [rsp+232], {pc}\n' for pc in (0, 1, 4))

        class Image:
            def at(self, start, length):
                return body[:length]

        symbols = dict(boom_m12_body=1024, boom_exception_materialize=1024+throw+10)
        step = dict(caller=12, PC=1, label='boom_m33', call_RVA=1024+at)
        args = (Image(), symbols, dict(runtime_functions=[(1024, 1024+len(body), 0)]),
                m, assembly, [edge], [], [], [step])
        result = M.verify(*args)
        self.assertEqual(result['instructions'], 3)
        self.assertFalse(result['execution_inferred'])
        body[throw-6] ^= 8
        self.assertRaises(ValueError, M.verify, *args)
