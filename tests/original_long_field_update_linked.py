"""Synthetic bytecode and Win64 slot checks for long field updates."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import struct
import unittest


spec = spec_from_file_location('update', Path(__file__).resolve().parents[1] /
                               'scripts/original-long-field-update-linked.py')
U = module_from_spec(spec)
spec.loader.exec_module(U)


class LongUpdate(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('2a b40008 1f 140005 83 140003 7f b60009 b1')
        self.values = [-0x102030405060708, 0x123456789abcdef]
        self.constants = {5: {'Long': self.values[0]}, 3: {'Long': self.values[1]}}
        setter = dict(owner='Counter', name='replace', descriptor='(J)V', interface=False)
        self.code = dict(bytes=code, max_locals=3, max_stack=5, handlers=[])
        self.raw = SimpleNamespace(methods=[dict(access=1)], code=lambda _: self.code,
                                   member={9: setter}.__getitem__, symbol=self.constants.__getitem__)
        self.method = dict(UID=12, declared_slot=0, descriptor='(J)V', original_handlers=[],
                           max_locals=3, max_stack=5)
        self.edge = dict(caller=12, PC=13, opcode=182, constant=9, kind='selected',
                         target=25, member=setter.copy())
        self.field = dict(reference=True, storage_bytes=8, PC=1, field=dict(descriptor='LCounter;'))

    def source(self):
        return U._source(self.method, self.raw, self.field, self.edge)

    def test_original_operands_and_signed_values(self):
        self.assertEqual(self.source(), self.values)

    def test_wrong_constant_kind_or_operation(self):
        self.constants[5] = {'DoubleBits': 3}
        with self.assertRaisesRegex(ValueError, 'Java long'):
            self.source()
        self.code['bytes'] = self.code['bytes'].replace(b'\x83', b'\x82')
        with self.assertRaisesRegex(ValueError, 'lxor'):
            self.source()

    def test_wrong_receiver_or_invocation(self):
        for key, bad in (('PC', 12), ('constant', 7), ('kind', 'pending'), ('caller', 5)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'setter'):
                U._source(self.method, self.raw, self.field, dict(self.edge, **{key: bad}))
        self.field['field']['descriptor'] = 'LOther;'
        with self.assertRaisesRegex(ValueError, 'receiver'):
            self.source()

    def make_body(self):
        code = bytearray.fromhex('488b942438010000 488b02 48898424c0000000 488b4208 48898424c8000000')
        positions = {}
        for pc, block in [
            (0, '488b8424c0000000 48898424d8000000'),
            (1, '488b8c24d8000000 488b542430 e800000000 4c8b542430 41833a00 7415 '
                '41c7420401000000 41c742080c000000 e923010000 488b00 48898424d8000000'),
            (4, '488b8424c8000000 48898424e0000000'),
            (5, '48b8' + struct.pack('<q', self.values[0]).hex() + ' 48898424e8000000'),
            (8, '488b8424e0000000 488b8c24e8000000 4833c1 48898424e0000000'),
            (9, '48b8' + struct.pack('<q', self.values[1]).hex() + ' 48898424e8000000'),
            (12, '488b8424e0000000 488b8c24e8000000 4823c1 48898424e0000000'),
            (13, '4883bc24d800000000 751e 4c8b542430 41c70204000000 41c742040d000000 '
                 '41c742080c000000 eb43 488b8424d8000000 4889442440 488b8424e0000000 '
                 '4889442448 488b4c2430 488d542440 e800000000 4c8b542430 41833a00 750f'),
            (16, '33c0 eb0c 488b4c2430 e800000000 33c0')]:
            code.extend(bytes.fromhex('c7842418010000') + struct.pack('<I', pc))
            lo = len(code)
            code.extend(bytes.fromhex(block))
            positions[pc] = (None, lo, len(code))
        self.body, self.trace = code, positions

    def check(self):
        return U._path(self.body, self.trace, 12, self.trace[1][1] + 13, self.trace[13][2] - 16, self.values)

    def test_full_width_argument_and_return(self):
        self.make_body()
        self.assertEqual(self.check(), self.trace[16][1] + 4)

    def test_changed_slot_high_bit_or_arithmetic(self):
        for pc, offset in [(0, 4), (4, 4), (5, 9), (8, 16), (9, 7), (12, 17), (13, 51)]:
            self.make_body()
            self.body[self.trace[pc][1] + offset] ^= 1
            with self.subTest(pc=pc), self.assertRaises(ValueError):
                self.check()

    def test_error_branches_and_method_identity(self):
        for pc, offset in [(1, 28), (1, 43), (13, 10), (13, 35), (13, 40), (13, -1), (16, 3)]:
            self.make_body()
            at = self.trace[pc][1] if offset > 0 else self.trace[pc][2]
            self.body[at + offset] ^= 1
            with self.subTest(pc=pc, offset=offset), self.assertRaises(ValueError):
                self.check()


if __name__ == '__main__':
    unittest.main()
