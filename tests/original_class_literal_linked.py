"""Check the argument registers and both jump encodings of generated Class loads."""
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-class-literal-linked.py'
spec = importlib.util.spec_from_file_location('literal_linked', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class LiteralEntry(unittest.TestCase):
    def setUp(self):
        self.name = 'boom_batch_literal_load_3_8'
        self.symbols = {self.name: 64, 'boom_java_class_pool': 512, 'boom_java_class_load': 32}
        site = dict(label=self.name, constant=8, type_id=23, caller_class=3,
                    caller_methods=[4], diagnostic=None)
        self.sites = {self.name: site}
        row = dict(site=site, selected_callers=[4], represented_type=dict(id=23),
                   original_Class_row=dict(type_id=23))
        self.proof = dict(verified=True, Source_only=True, requires_actual_retained_Class_owner_PE=True,
                          selected_original_sites=1, sites=[row], new_functions=0, new_Class_rows=0,
                          new_namespace_IDs=0)
        self.code = bytearray.fromhex('488d15') + struct.pack('<i', 512 - 71)
        self.code += bytes.fromhex('41b8') + struct.pack('<I', 23)
        self.code += bytes([0xe9]) + struct.pack('<i', 32 - 82)

    def virtual_section(self, rva, size):
        return dict(flags=0x60000000 if 0 < rva < 128 else 0x40000000)

    def at(self, rva, size):
        self.assertEqual(rva, 64)
        return self.code[:size]

    def verify(self):
        return M.verify(self, self.symbols, self.proof, self.sites)

    def test_short_and_near_jump(self):
        expected = [dict(label=self.name, site=64, callers=[4], type_id=23, pool=512, loader=32)]
        self.assertEqual(self.verify(), expected)
        self.code[13:] = bytes([0xeb]) + struct.pack('<b', 32 - 79)
        self.assertEqual(self.verify(), expected)

    def test_wrong_type_register(self):
        self.code[8] = 0xb9
        with self.assertRaisesRegex(ValueError, 'register'):
            self.verify()

    def test_each_changed_byte_rejected(self):
        for i in range(len(self.code)):
            self.code[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ValueError):
                self.verify()
            self.code[i] ^= 1

    def test_changed_provenance(self):
        self.proof['sites'][0]['original_Class_row']['type_id'] = 7
        with self.assertRaises(ValueError):
            self.verify()

    def test_non_executable_loader(self):
        self.symbols['boom_java_class_load'] = 512
        with self.assertRaises(ValueError):
            self.verify()
