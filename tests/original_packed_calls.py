"""Check packed invoke sites with repeated constant-pool references and distinct callers."""
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


_spec = importlib.util.spec_from_file_location('packed_calls',
                                               Path(__file__).resolve().parents[1] / 'scripts/original-packed-calls.py')
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)


class PackedCalls(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_4_9_185'
        self.symbols = {'boom_m7_body': 100, 'boom_m8_body': 200, self.label: 80}
        self.frames = [(100, 124, 0), (200, 224, 0)]
        self.code = {addr: struct.pack('<Bi', 0xe8, 80 - addr - 5) for addr in (102, 119, 202)}
        self.image = SimpleNamespace(frames=self.frames, at=lambda start, size: self.code[start][:size],
                                     virtual_section=lambda *_: dict(flags=0x60000020))
        self.moves = {1: [(20, 4, 4, (self.label,)), (3, 4, 4, (self.label,))],
                      2: [(3, 4, 4, (self.label,))]}
        self.public = {n: (n, 0, i) for i, n in enumerate(['boom_m7_body', 'boom_m8_body'], 1)}
        self.coff = SimpleNamespace(public=self.public, sections={1: 1, 2: 2},
                                    relocations=lambda i: self.moves[i])
        self.positions, self.methods = [], []
        for uid, count in ((7, 2), (8, 1)):
            bindings = []
            for pc in range(0, 5 * count, 5):
                bindings.append(dict(label=self.label, caller_class=4, caller_method=uid, opcode=185,
                                     constant=9, kind='virtual_dispatch'))
                self.positions.append(dict(caller=uid, PC=pc, end_PC=pc + 5, label=self.label, opcode=185))
            self.methods.append(dict(UID=uid, Class=4, Code_hex='b900090100' * count,
                                     emitted_PCs=list(range(0, 5 * count, 5)), bindings=bindings))

    def bind(self):
        return C.bind(self.image, self.symbols, self.coff, self.methods, self.positions)

    def test_same_constant_at_two_offsets_and_two_sections(self):
        self.positions.reverse()
        self.methods.reverse()
        rows = self.bind()
        self.assertEqual([(r['caller'], r['PC'], r['call_RVA']) for r in rows],
                         [(7, 0, 102), (7, 5, 119), (8, 0, 202)])
        self.assertTrue(all(r['adapter_RVA'] == 80 for r in rows))

    def test_shared_section_uses_body_offset(self):
        self.public['boom_m8_body'] = ('boom_m8_body', 32, 1)
        self.moves[2].clear()
        self.moves[1].append((35, 4, 4, (self.label,)))
        self.assertEqual(self.bind()[-1]['call_RVA'], 202)

    def test_position_cannot_be_reused(self):
        self.positions[1] = self.positions[0]
        self.assertRaisesRegex(ValueError, 'invoke position', self.bind)

    def test_original_binding_and_interface_padding(self):
        self.methods[0]['bindings'][0]['constant'] = 5
        self.assertRaisesRegex(ValueError, 'binding differs', self.bind)
        self.methods[0]['bindings'][0]['constant'] = 9
        self.methods[0]['Code_hex'] = 'b900090101b900090100'
        self.assertRaisesRegex(ValueError, 'invoke operand', self.bind)

    def test_relocation_must_be_inside_its_own_frame(self):
        self.frames[0] = (100, 123, 0)
        self.assertRaisesRegex(ValueError, 'number of calls', self.bind)

    def test_duplicate_and_unclaimed_relocations(self):
        self.moves[1][0] = self.moves[1][1]
        self.assertRaisesRegex(ValueError, 'Repeated or reordered', self.bind)
        self.moves[1][0] = (20, 4, 4, (self.label,))
        self.moves[1].append((31, 4, 4, (self.label,)))
        self.assertRaisesRegex(ValueError, 'Unclaimed', self.bind)

    def test_wrong_opcode_or_destination(self):
        for opcode, dest in ((0xe9, 80), (0xe8, 81)):
            with self.subTest(opcode=opcode):
                self.code[119] = struct.pack('<Bi', opcode, dest - 124)
                self.assertRaisesRegex(ValueError, 'does not reach', self.bind)

    def test_wrong_relocation_type(self):
        self.moves[2][0] = (3, 5, 4, (self.label,))
        self.assertRaisesRegex(ValueError, 'REL32', self.bind)


if __name__ == '__main__':
    unittest.main()
