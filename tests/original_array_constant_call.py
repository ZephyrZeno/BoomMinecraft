"""Source and Win64 checks for forwarding an array and a signed Java constant."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'array_argument', Path(__file__).resolve().parents[1] / 'scripts/original-array-constant-call.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ArrayFactory(unittest.TestCase):
    def setUp(self):
        self.method = dict(UID=11, descriptor='()LView;', access=1, max_locals=1, max_stack=2,
                           emitted_PCs=[0, 1, 4, 7, 10], original_handlers=[])
        self.field = dict(caller=11, PC=1, end_PC=4, opcode=180, constant=2, reference=True,
                          storage_bytes=8, field=dict(descriptor='[LItem;'), label='boom_field_map9', map_id=9)
        member = dict(name='view', descriptor='([LItem;I)LView;', interface=False)
        self.call = dict(caller=11, PC=7, end_PC=10, opcode=184, constant=3, kind='selected',
                         target=12, defining_class=4, label='boom_m12', member=member)
        self.target = dict(class_id=4, name='view', descriptor=member['descriptor'])
        self.source(-2)

    def source(self, value):
        data = bytes.fromhex('2ab4000211') + struct.pack('>h', value) + bytes.fromhex('b80003b0')
        self.method.update(Code_hex=data.hex(), Code_SHA256=sha256(data).hexdigest())

    def plan(self):
        return M.plan(self.method, self.field, self.call, self.target)

    def test_signed_short_limits(self):
        for value in (-32768, -2, 0, 1297, 32767):
            self.source(value)
            batch = self.plan()
            self.assertEqual(batch['argument'], value)
            self.assertEqual([x['PC'] for x in batch['steps']], [1, 7])
            self.assertEqual(batch['helper'], dict(owner=4, target=12, label='boom_m12'))

    def test_bad_source_or_frame(self):
        for key, value in [('Code_SHA256', 'f' * 64), ('original_handlers', [1]), ('access', 8),
                           ('max_stack', 1), ('max_locals', 2), ('emitted_PCs', [0, 1, 7, 10])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.plan(dict(self.method, **{key: value}), self.field, self.call, self.target)

    def test_different_packed_field_or_constant(self):
        for key, value in [('reference', False), ('storage_bytes', 4), ('map_id', 8), ('constant', 3),
                           ('caller', 12), ('field', dict(descriptor='LItem;'))]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.plan(self.method, dict(self.field, **{key: value}), self.call, self.target)

    def test_incompatible_target(self):
        for key, value in [('class_id', 5), ('name', 'other'), ('descriptor', '([LItem;J)LView;')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.plan(self.method, self.field, self.call, dict(self.target, **{key: value}))

    def test_different_direct_call(self):
        for key, value in [('PC', 6), ('end_PC', 9), ('opcode', 182), ('constant', 4),
                           ('kind', 'virtual-dispatch'), ('target', 4), ('label', 'boom_m11')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.plan(self.method, self.field, dict(self.call, **{key: value}), self.target)


class NativeArguments(unittest.TestCase):
    def setUp(self):
        # Synthetic frame for UID 11 and the constant -2. Calls are independently bound by the trace verifier.
        before = bytes.fromhex('c78424 f0000000 00000000 488b8424 c0000000 48898424 c8000000'
                               'c78424 f0000000 01000000 488b8c24 c8000000 488b542430')
        middle = bytes.fromhex(
            '4c8b542430 41833a00 7415 41c74204 01000000 41c74208 0b000000 e981000000 488b00 48898424 c8000000'
            'c78424 f0000000 04000000 48c7c0 feffffff 48898424 d0000000'
            'c78424 f0000000 07000000 488b8424 c8000000 4889442440 488b8424 d0000000 4889442448 488b4c2430 488d542440')
        result = bytes.fromhex('4c8b542430 41833a00 751d 48898424 c8000000 c78424 f0000000 0a000000'
                               '488b8424 c8000000 eb0c 488b4c2430 e8')
        call = bytes.fromhex('e800000000')
        prefix = before + call + middle + call + result
        self.calls = [dict(call_RVA=4096 + offset) for offset in (len(before), len(before + call + middle))]
        self.body = prefix + struct.pack('<i', -len(prefix) - 20) + bytes.fromhex('33c0 48898424 08010000')

    def check(self, data, value=-2):
        return M._arguments(data, 4096, self.calls, value, 11, 4080)

    def test_order(self):
        result = self.check(self.body)
        self.assertLess(self.calls[0]['call_RVA'], result['constant_RVA'])
        self.assertLess(result['constant_RVA'], result['arguments_RVA'])
        self.assertLess(result['arguments_RVA'], self.calls[1]['call_RVA'])
        self.assertLess(self.calls[1]['call_RVA'], result['throw_call_RVA'])

    def test_zero_extension(self):
        with self.assertRaises(ValueError):
            self.check(self.body, 65534)

    def test_damaged_load_branch_or_argument(self):
        for pattern in ('488b8c24c8', '7415', 'e981', '488b00', '4889442440', '4889442448',
                        '488d542440', '751d', 'eb0c', '488984240801'):
            changed = bytearray(self.body)
            pattern_bytes = bytes.fromhex(pattern)
            changed[changed.index(pattern_bytes) + len(pattern_bytes) - 1] ^= 1
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                self.check(changed)

    def test_truncated_return(self):
        with self.assertRaises(ValueError):
            self.check(self.body[:-1])


if __name__ == '__main__':
    unittest.main()
