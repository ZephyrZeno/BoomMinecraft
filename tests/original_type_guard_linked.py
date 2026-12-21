"""Exercise the emitted type guard and its linked branch, including wrong destinations."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('type_guard', Path(__file__).resolve().parents[1] / 'scripts/original-type-guard-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Guard(unittest.TestCase):
    def setUp(self):
        self.code = '2bc100059a000503ac2bc00005b0'
        self.pcs = [0, 1, 4, 7, 8, 9, 10, 13]
        self.method = dict(UID=9, Code_hex=self.code, emitted_PCs=self.pcs)
        self.cast = dict(caller=9, PC=10, end_PC=13, label='boom_runtime_cast', target_type=19, constant=5)
        self.symbols = dict(boom_m9_body=100, boom_runtime_instanceof=900, boom_runtime_type_map=800, boom_t19=700)
        self.body = bytearray()
        self.source = ''
        self.offsets = {}
        for pc in self.pcs:
            self.offsets[pc] = len(self.body)
            self.source += f'boom_m9_body_L{pc}:\n    mov DWORD PTR [rsp+256], {pc}\n'
            self.body.extend(bytes.fromhex('c7842400010000') + struct.pack('<I', pc))
            if pc == 1:
                self.body.extend(bytes.fromhex('488b8c24d8000000'))
                self.relative('488d15', 800)
                self.relative('4c8d05', 700)
                self.body.extend(bytes.fromhex('4c8b4c2430'))
                self.relative('e8', 900)
                self.body.extend(bytes.fromhex('48898424d8000000'))
            elif pc == 4:
                self.body.extend(bytes.fromhex('83bc24d8000000007518'))
            else:
                self.body.append(0x90)
        self.mat = dict(runtime_functions=[(100, len(self.body) + 100, 0)])

    def relative(self, op, destination):
        self.body.extend(bytes.fromhex(op))
        self.body.extend(struct.pack('<i', destination - 104 - len(self.body)))

    def virtual_section(self, rva, size):
        return dict(flags=0x20000000)

    def at(self, rva, size):
        return bytes(self.body[rva - 100:rva - 100 + size])

    def verify(self):
        return M.verify(self, self.symbols, self.mat, self.method, self.source, self.cast)

    def test_guard(self):
        row = self.verify()
        self.assertEqual((row['success_RVA'], row['fallback_RVA']), (100 + self.offsets[9], 100 + self.offsets[7]))
        self.assertEqual(row['type_RVA'], 700)
        self.assertFalse(row['execution_inferred'])

    def test_near_branch(self):
        M._branch(bytes.fromhex('0f8501000000'), 90, 91)

    def test_wrong_branch_rva(self):
        self.body[self.offsets[7] - 1] -= 1
        self.assertRaises(ValueError, self.verify)

    def test_inverted_branch(self):
        self.body[self.offsets[7] - 2] = 0x74
        self.assertRaises(ValueError, self.verify)

    def test_wrong_result_slot(self):
        self.body[self.offsets[4] + 14] += 8
        self.assertRaises(ValueError, self.verify)

    def test_wrong_type(self):
        self.symbols['boom_t19'] += 8
        self.assertRaises(ValueError, self.verify)

    def test_wrong_context(self):
        self.body[self.offsets[1] + 11 + 26] = 0x38
        self.assertRaises(ValueError, self.verify)

    def test_wrong_local(self):
        self.method['Code_hex'] = '2a' + self.code[2:]
        self.assertRaises(ValueError, self.verify)

    def test_different_cast(self):
        self.cast['constant'] += 1
        self.assertRaises(ValueError, self.verify)

    def test_changed_bytecode_guard(self):
        self.method['Code_hex'] = self.code.replace('9a', '99')
        self.assertRaises(ValueError, self.verify)
