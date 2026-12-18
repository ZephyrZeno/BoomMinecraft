"""Check that generated method references use the batch Class query service."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'instance-class-query-bridge-linked.py'
spec = spec_from_file_location('class_query_linked_test', path)
M = module_from_spec(spec)
spec.loader.exec_module(M)


class ClassQueryBridge(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.symbols = dict(boom_handle_Class_isInstance=256, boom_java_class_pool=1024,
                            boom_runtime_type_map=1280, boom_java_class_query=512,
                            boom_m42_body=768)
        self.data = bytearray(1400)
        self.frames = [(768, 800, 0)]
        self.frame_starts = [768]
        struct.pack_into('<4I', self.data, 1024, 0x4a434c53, 1, 0, 90000)
        struct.pack_into('<Q', self.data, 1064, self.base + 1280)
        struct.pack_into('<4I', self.data, 1280, 0x52545950, 2, 88000, 90000)
        code = bytes.fromhex('4885c9 741e 833900 7519 4883791000 7512 4c8d05')
        code += struct.pack('<i', 1024 - 280) + bytes.fromhex('41b907000000 e9')
        code += struct.pack('<i', 512 - 291) + bytes.fromhex('33c0c3')
        self.data[256:294] = code
        edge = bytes.fromhex('c74308 2a000000 488bcb 488d542440 e8')
        struct.pack_into('<16si', self.data, 768, edge, 256 - 788)

    def at(self, address, length):
        return self.data[address:address + length]

    def virtual_section(self, address, length):
        return {'flags': 0x20000000 if address < 1024 else 0}

    def check_image(self):
        return M.verify(self, self.symbols, [42], 90000)

    def test_bound_call(self):
        proof = self.check_image()
        self.assertEqual(proof['operation'], 7)
        self.assertEqual(proof['calls'], [dict(UID=42, call_RVA=783)])
        self.assertFalse(proof['execution_inferred'])

    def test_wrong_context_guards_pool_operation_or_query(self):
        for pos in (3, 9, 14, 20, 26, 31, 35):
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                self.data[256 + pos] ^= 1
                try:
                    self.check_image()
                finally:
                    self.data[256 + pos] ^= 1

    def test_wrong_class_pool_or_map(self):
        for pos in (1024, 1028, 1036, 1064, 1280, 1284, 1292):
            with self.subTest(address=pos), self.assertRaises(ValueError):
                self.data[pos] ^= 1
                try:
                    self.check_image()
                finally:
                    self.data[pos] ^= 1

    def test_map_must_be_data(self):
        self.symbols['boom_runtime_type_map'] = 512
        with self.assertRaises(ValueError):
            self.check_image()

    def test_wrong_caller_or_target(self):
        for pos in (771, 776, 781, 783, 784):
            with self.subTest(address=pos), self.assertRaises(ValueError):
                self.data[pos] ^= 1
                try:
                    self.check_image()
                finally:
                    self.data[pos] ^= 1

    def test_wrong_unwind_entry(self):
        self.frames[0] = (767, 800, 0)
        with self.assertRaises(ValueError):
            self.check_image()

    def test_repeated_or_empty_methods(self):
        for methods in ([], [42, 42], [True]):
            with self.assertRaises(ValueError):
                M.verify(self, self.symbols, methods, 90000)
