"""Check identity comparison, post-decrement and return paths in linked lookup methods."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('lookup', Path(__file__).resolve().parents[1] / 'scripts/original-identity-lookup-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class ReferenceLookup(unittest.TestCase):
    def setUp(self):
        self.code = bytearray.fromhex('2a b40001 4d 2a b40002 3e 1d 8403ff 990011 2c 1d 32 2b a6fff5'
                                      ' 2a b40003 1d 32 b0 2a b40004 b0')
        self.method = dict(UID=31, descriptor='(Ljava/lang/Object;)Ljava/lang/Object;', access=1, max_stack=2,
                           max_locals=4, original_handlers=[], emitted_PCs=list(M.PCS))
        self.fields = []
        for i, pc in enumerate((1, 6, 25, 32), 1):
            desc = 'I' if pc == 6 else ('Ljava/lang/Object;' if pc == 32 else '[Ljava/lang/Object;')
            self.fields.append(dict(PC=pc, end_PC=pc+3, constant=i, opcode=180, field=dict(descriptor=desc),
                                    map_id=i, label='boom_field_map' + str(i), storage_bytes=4 if pc == 6 else 8,
                                    caller=31, reference=pc != 6))

    def plan(self):
        self.method.update(Code_hex=self.code.hex(), Code_SHA256=sha256(self.code).hexdigest())
        return M.plan(self.method, self.fields)

    def test_reference_lookup(self):
        self.assertEqual([r['PC'] for r in self.plan()], [1, 6, 25, 32])

    def test_different_pool_indices(self):
        for row in self.fields:
            row['constant'] += 512
            struct.pack_into('>H', self.code, row['PC'] + 1, row['constant'])
        self.assertEqual(len(self.plan()), 4)

    def test_wrong_loop_or_return(self):
        for pos in (13, 14, 16, 19, 21, 23, 29, 30, 35):
            with self.subTest(pc=pos):
                self.code[pos] ^= 1
                self.assertRaises(ValueError, self.plan)
                self.code[pos] ^= 1

    def test_different_declaration(self):
        self.fields[2]['field']['descriptor'] = 'Ljava/lang/Object;'
        self.assertRaises(ValueError, self.plan)

    def test_wrong_bound_width(self):
        self.fields[1]['storage_bytes'] = 8
        self.assertRaises(ValueError, self.plan)

    def test_field_alias(self):
        self.fields[2].update(map_id=1, label='boom_field_map1')
        self.assertRaises(ValueError, self.plan)

    def test_wrong_caller(self):
        self.fields[0]['caller'] = 32
        self.assertRaises(ValueError, self.plan)

    def test_wrong_constant(self):
        self.fields[0]['constant'] = 4
        self.assertRaises(ValueError, self.plan)

    def test_wrong_method_shape(self):
        for key, invalid in [('access', 9), ('max_stack', 3), ('max_locals', 5), ('emitted_PCs', [0, 1]),
                             ('descriptor', '()V'), ('original_handlers', [1])]:
            with self.subTest(key=key):
                before = self.method[key]
                self.method[key] = invalid
                self.assertRaises(ValueError, self.plan)
                self.method[key] = before

    def machine_loop(self, corrupt=None):
        moves = {0: (192, 224), 4: (224, 208), 5: (192, 224), 9: (224, 216), 10: (216, 224),
                 17: (208, 224), 18: (216, 232), 20: (200, 232), 24: (192, 224), 28: (216, 232),
                 31: (192, 224)}
        pieces = {pc: bytes.fromhex('488b8424') + struct.pack('<I', src) + bytes.fromhex('48898424')
                  + struct.pack('<I', dst) for pc, (src, dst) in moves.items()}
        for pc, insn in {11: '838424 d8000000 ff', 14: '83bc24 e0000000 00 0f84 00000000',
                         21: '488b8424 e0000000 483b8424 e8000000 0f85 00000000',
                         30: '488b8424 e0000000 e9 00000000', 35: '488b8424 e0000000 eb0c'}.items():
            pieces[pc] = bytes.fromhex(insn)
        data, markers, spans = bytearray(), {}, {}
        for pc in M.PCS:
            markers[pc] = len(data)
            data.extend(bytes.fromhex('c78424 08010000') + struct.pack('<I', pc))
            data.extend(pieces.get(pc, b'\x90'))
        failure = len(data)
        data.extend(bytes.fromhex('488b4c2430 e800000000 33c0 48898424 20010000'))
        for pc, end in zip(M.PCS, M.PCS[1:]):
            spans[pc] = (end, markers[pc] + 11, markers[end])
        for pc, target in ((14, markers[31]), (21, markers[10]), (30, failure + 12)):
            end = spans[pc][2]
            struct.pack_into('<i', data, end - 4, target - end)
        if corrupt is not None:
            pc, offset = corrupt
            data[markers[pc] + 11 + offset] ^= 1
        return M._check_loop(data, spans, failure), failure

    def test_linked_result(self):
        result, failure = self.machine_loop()
        self.assertEqual(result, failure + 12)

    def test_changed_slots_and_identity(self):
        for patch in ((9, 12), (10, 4), (11, 7), (18, 4), (20, 12), (21, 8), (21, 12), (28, 4)):
            with self.subTest(patch=patch):
                self.assertRaises(ValueError, self.machine_loop, patch)

    def test_changed_branch_destinations(self):
        for patch in ((14, 9), (14, 10), (21, 17), (21, 18), (30, 9), (35, 9), (35, 23)):
            with self.subTest(patch=patch):
                self.assertRaises(ValueError, self.machine_loop, patch)

    def test_short_and_long_jump(self):
        M._jump(b'\xeb\xfa', 16, 10)
        M._jump(b'\xe9' + struct.pack('<i', 500), 16, 516)
        self.assertRaises(ValueError, M._jump, b'\xeb\xfa\x90', 16, 10)

    def check_field(self, pos=None):
        data = bytearray.fromhex('488b8c24 e0000000 488b542430 e800000000 4c8b542430 41833a00 7412'
                                 ' 41c74204 20000000 41c74208 1f000000 eb20 488b00 48898424 e0000000')
        if pos is not None:
            data[pos] ^= 1
        M._check_field(data, 100, {32: (35, 0, len(data))}, len(data) - 11 + 32,
                       dict(caller=31, PC=32, call_RVA=113))

    def test_default_field(self):
        self.check_field()

    def test_wrong_field_instructions(self):
        for pos in (4, 22, 28, 32, 40, -12, -10, -4):
            with self.subTest(offset=pos):
                self.assertRaises(ValueError, self.check_field, pos)
