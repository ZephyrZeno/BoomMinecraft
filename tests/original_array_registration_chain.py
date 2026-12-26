"""Builder chains must preserve the returned receiver and each individual array."""
from hashlib import sha256
import struct
import unittest

from management_library import load
import original_array_registration_linked as fixtures


CHAIN = load('original-array-registration-chain')


class BuilderChain(unittest.TestCase):
    def setUp(self):
        self.base = fixtures.StaticProperties()
        self.base.setUp()
        self.method, _, call = self.base.fixture()
        self.body = bytes.fromhex('2b 04bd0001 5903b2000253 b60003 04bd0001 5903b2000253 b60003 57b1')
        self.method['emitted_PCs'] = [0, 1, 2, 5, 6, 7, 10, 11, 14, 15, 18, 19, 20, 23, 24, 27, 28]
        self.calls = [dict(call, PC=p, end_PC=p + 3, label='boom_batch_call_1_3_182') for p in (11, 24)]

    def plan(self):
        self.method.update(Code_hex=self.body.hex(), Code_SHA256=sha256(self.body).hexdigest())
        self.base.raw[1].code = lambda value: dict(bytes=self.body, handlers=[], max_stack=5, max_locals=2)
        return CHAIN.plan(self.base.sources, self.method, self.base.storage, self.calls)

    def test_two_calls_share_constant_and_load_separate_arrays(self):
        request = self.plan()
        self.assertEqual(request['pop_PC'], 27)
        self.assertEqual(request['constants'], {1: 'Key'})
        self.assertEqual([g['length_PC'] for g in request['groups']], [1, 14])
        fields = [g['fields'][0] for g in request['groups']]
        self.assertEqual([f['PC'] for f in fields], [7, 20])
        self.assertEqual([f['declaration'] for f in fields], [4, 4])
        self.assertTrue(all(f['ensure'] for f in fields))

    def test_wide_literals_shift_every_following_invocation(self):
        self.body = self.body[:1] + b'\x10\x01' + self.body[2:6] + b'\x11\x00\x00' + self.body[7:]
        self.method['emitted_PCs'] = [pc + (pc > 1) + 2 * (pc > 6) for pc in self.method['emitted_PCs']]
        for call in self.calls:
            call['PC'] += 3
            call['end_PC'] += 3
        request = self.plan()
        self.assertEqual([g['length_PC'] for g in request['groups']], [1, 17])
        self.assertEqual([g['fields'][0]['PC'] for g in request['groups']], [10, 23])
        self.assertEqual(request['pop_PC'], 30)

    def test_repeated_position_is_not_a_second_call(self):
        self.calls[1] = dict(self.calls[0])
        self.assertRaisesRegex(ValueError, 'call position', self.plan)

    def test_missing_tail_invoke(self):
        self.body = self.body[:-2] + self.body[14:]
        self.assertRaisesRegex(ValueError, 'Incomplete', self.plan)

    def test_missing_trace_position(self):
        self.method['emitted_PCs'].remove(15)
        self.assertRaisesRegex(ValueError, 'Incomplete', self.plan)

    def test_receiver_reload_between_calls(self):
        self.body = self.body[:14] + b'\x2b' + self.body[14:]
        self.assertRaisesRegex(ValueError, 'fresh reference array', self.plan)

    def test_changed_second_index(self):
        self.body = self.body[:19] + b'\x04' + self.body[20:]
        self.assertRaisesRegex(ValueError, 'array store', self.plan)

    def test_changed_builder_label(self):
        self.calls[-1]['label'] = 'boom_batch_call_1_4_182'
        self.assertRaisesRegex(ValueError, 'call position', self.plan)


class NativeChain(unittest.TestCase):
    def test_short_and_near_failure_targets(self):
        for d in [-129, -128, 127, 128]:
            branch = CHAIN.REG._branch(512, 514 + d, 0x75, '0f85')
            self.assertEqual(len(branch), 2 if -128 <= d <= 127 else 6)
            target = 512 + len(branch) + int.from_bytes(branch[1 if len(branch) == 2 else 2:], 'little', signed=True)
            self.assertEqual(target, 514 + d)

    def test_first_invocation_preserves_receiver_and_exception_branch(self):
        fault = '41c74204 0b000000 41c74208 07000000 '
        code = bytes.fromhex('4c8b542430 ' + fault + '4883bc24 d0000000 00 7521 '
                             + '4c8b542430 41c702 04000000 ' + fault + 'e9')
        code += struct.pack('<i', 1024 - len(code) - 4)
        code += bytes.fromhex('488b8424 d0000000 4889442440 488b8424 d8000000 4889442448 '
                              '488b4c2430 488d542440')
        call = dict(caller=7, PC=11, label='add', call_RVA=len(code), adapter_RVA=2048)
        code += b'\xe8' + struct.pack('<i', 2048 - len(code) - 5)
        code += bytes.fromhex('4c8b542430 41833a00 0f85')
        code += struct.pack('<i', 1024 - len(code) - 4)
        code += bytes.fromhex('49837a1000 0f85')
        code += struct.pack('<i', 1024 - len(code) - 4) + bytes.fromhex('48898424 d0000000')
        group = dict(PC=11, label='add')
        CHAIN.REG._builder(code, 0, 7, group, call, 1024)
        for pos in (30, 62, 69, 82, 102, len(code) - 21, len(code) - 16, len(code) - 10, len(code) - 4):
            with self.subTest(offset=pos):
                changed = bytearray(code)
                changed[pos] ^= 1
                self.assertRaises(ValueError, CHAIN.REG._builder, changed, 0, 7, group, call, 1024)
