"""Synthetic bytecode and machine intervals for a returned reference used as a receiver."""
import struct
import unittest
from unittest.mock import patch

from management_library import load


CHAIN = load('original-chained-cast-linked')


class ChainedReference(unittest.TestCase):
    def setUp(self):
        self.method = dict(Class=4, UID=21, original_handlers=[], max_stack=3, max_locals=3,
                           Code_hex='b60001c00002b200031cb80004b60001c00002b0',
                           emitted_PCs=[0, 3, 6, 9, 10, 13, 16, 19])
        self.calls = [
            dict(caller=21, PC=i, opcode=op, constant=c, end_PC=i+3,
                 kind='selected', target=uid, label=f'boom_m{uid}')
            for i, op, c, uid in [(0, 182, 1, 6), (10, 184, 4, 8), (13, 182, 1, 6)]
        ]
        self.field = dict(caller=21, PC=6, owner=4, foreign=False, descriptor='Lkey;',
                          symbol='boom_s4_0', opcode=178)

    def plan(self):
        return CHAIN._plan(self.method, self.calls, [self.field])

    def test_same_target_with_distinct_cast_and_box(self):
        plan = self.plan()
        self.assertEqual(plan['boundaries'], [0, 3, 6, 9, 10, 13])
        self.assertEqual(plan['local'], 2)

    def test_wrong_cast_or_local(self):
        for old, new in [('02b2', '03b2'), ('031c', '031d'), ('04b6', '04b7')]:
            with self.subTest(old=old), patch.dict(self.method,
                                                   Code_hex=self.method['Code_hex'].replace(old, new)):
                self.assertRaisesRegex(ValueError, 'repeated', self.plan)

    def test_call_target_and_constant(self):
        with patch.dict(self.calls[-1], target=9, label='boom_m9'):
            self.assertRaisesRegex(ValueError, 'second invocation', self.plan)
        with patch.dict(self.calls[1], constant=1):
            self.assertRaisesRegex(ValueError, 'binding', self.plan)

    def test_duplicate_call(self):
        self.calls.append(self.calls[0])
        self.assertRaisesRegex(ValueError, 'duplicate', self.plan)

    def test_foreign_field_or_wrong_holder(self):
        for change in [dict(owner=8), dict(foreign=True), dict(descriptor='I'), dict(opcode=179)]:
            with self.subTest(change=change), patch.dict(self.field, change):
                self.assertRaisesRegex(ValueError, 'local static', self.plan)

    def make_body(self):
        self.body = bytearray()
        self.positions = {}
        self.symbols = {'boom_m6': 3000, 'boom_m8': 4000, 'boom_runtime_type_map': 5000,
                        'boom_t7': 6000, 'boom_runtime_cast': 7000, 'boom_s4_0': 8000}
        start = self.start = 1000
        self.result = dict(type_id=7, throw_RVA=start + 600)

        def op(data):
            self.body.extend(bytes.fromhex(data))

        def word(n):
            self.body.extend(struct.pack('<i', n))

        def relative(name):
            word(self.symbols[name] - start - len(self.body) - 4)

        def emit_call(row):
            row['call_RVA'] = start + len(self.body)
            op('e8')
            relative(row['label'])
            op('4c8b542430 41833a00 0f85')
            word(600 - len(self.body) - 4)

        def mark(pc):
            op('c78424')
            word(264)
            word(pc)

        def failure(pc):
            op('41c74204')
            word(pc)
            op('41c74208')
            word(21)
            op('e9')
            word(600 - len(self.body) - 4)

        mark(0)
        emit_call(self.calls[0])
        op('48898424 d8000000')
        mark(3)
        op('488b8c24 d8000000 488d15')
        relative('boom_runtime_type_map')
        op('4c8d05')
        relative('boom_t7')
        op('4c8b4c2430 e8')
        relative('boom_runtime_cast')
        op('4c8b542430 41833a00 7415')
        failure(3)
        op('48898424')
        self.positions['spill'] = len(self.body)
        word(216)
        mark(6)
        self.field['access_RVA'] = start + len(self.body)
        op('488b05')
        relative(self.field['symbol'])
        op('48898424 e0000000')
        mark(9)
        op('488b8424 d0000000 48898424 e8000000')
        mark(10)
        op('488b8424 e8000000 4889442440 488b4c2430 488d542440')
        emit_call(self.calls[1])
        op('48898424 e8000000')
        mark(13)
        op('4883bc24 d8000000 00 7521 4c8b542430 41c702 04000000')
        failure(13)
        for i in range(3):
            op('488b8424')
            self.positions[i] = len(self.body)
            word(216 + 8*i)
            op('48894424')
            self.body.append(64 + 8*i)
        op('488b4c2430 488d542440')
        self.calls[2]['call_RVA'] = self.result['producer_RVA'] = start + len(self.body)
        op('e8')
        relative('boom_m6')
        mark(16)
        mark(19)

    def bridge(self):
        asm = ''.join(f'boom_m21_body_L{i}:\n mov DWORD PTR [rsp+264], {i}\n'
                      for i in self.method['emitted_PCs'])
        return CHAIN._bridge(bytes(self.body), self.start, self.symbols, self.method,
                             asm, self.plan(), self.result)

    def test_chained_result_uses_three_distinct_slots(self):
        self.make_body()
        report = self.bridge()
        self.assertEqual(report['receiver_slot'], 216)
        self.assertFalse(report['execution_inferred'])

    def test_arguments_cannot_exchange_stack_slots(self):
        self.make_body()
        for key, at in self.positions.items():
            with self.subTest(key=key):
                self.body[at] ^= 8
                self.assertRaisesRegex(ValueError, 'receiver flow', self.bridge)
                self.body[at] ^= 8

    def test_call_and_cast_share_exception_path(self):
        self.make_body()
        self.result['throw_RVA'] += 1
        self.assertRaisesRegex(ValueError, 'exception', self.bridge)

    def test_final_producer_must_be_the_consumer(self):
        self.make_body()
        self.result['producer_RVA'] += 1
        self.assertRaisesRegex(ValueError, 'consumer', self.bridge)
