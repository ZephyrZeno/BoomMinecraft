"""Check retained and appended method rows against a small linked data fixture."""
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-dispatch-target-links.py'
spec = importlib.util.spec_from_file_location('dispatch_links', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class TargetLinks(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.transition = dict(verified=True, diagnostic_only=True, provided_methods_added=0,
            old_row_count=2, new_row_count=3, added=['boom_m44'],
            requests=[dict(method_id=i, class_id=i+1, class_sha256='a'*64, code_sha256='b'*64)
                      for i in (35, 44)],
            retained=[dict(row=2, category=4, symbol='boom_m35', class_id=36, method_id=35,
                           original_Class_SHA256='a'*64, original_Code_SHA256='b'*64,
                           exact_original_fail_stop=True)],
            rows=[dict(id=3, category=1, symbol='boom_m44', class_id=45, kind='unselected_method',
                       source_sha256='a'*64, method=dict(id=44, code_sha256='b'*64))])
        self.model = M.plan(self.transition)
        self.symbols = {M.POOL: 16, M.ROWS: 128}
        self.mem = bytearray(1024)
        struct.pack_into('<4IQ2I', self.mem, 16, 0x44535450, 1, 0, 3, self.base + 128, 48, 32)
        for n, category, method, pos in ((2, 4, 35, 360), (3, 1, 44, 600)):
            p = self.base + pos
            struct.pack_into('<6I3Q', self.mem, 128 + 48*(n-1), n, category, method+1, method, 0, 0,
                             p, p+16, p+96)
            self.mem[pos:pos+8] = f'boom_m{method}'.encode()
            self.mem[pos+16:pos+80] = b'a'*64
            self.mem[pos+96:pos+160] = b'b'*64

    def at(self, offset, length):
        return self.mem[offset:offset+length]

    def test_actual_rows_and_headers(self):
        self.assertEqual(M.verify_linked(self, self.symbols, self.model), 2)
        for start, end in ((16, 48), (176, 272), (360, 369), (376, 441), (456, 521),
                           (600, 609), (616, 681), (696, 761)):
            for pos in range(start, end):
                self.mem[pos] ^= 1
                with self.subTest(pos=pos), self.assertRaises(ValueError):
                    M.verify_linked(self, self.symbols, self.model)
                self.mem[pos] ^= 1

    def test_original_key_mismatch(self):
        self.transition['requests'][1]['code_sha256'] = 'c'*64
        with self.assertRaises(ValueError):
            M.plan(self.transition)

    def test_reset_row_number(self):
        self.transition['rows'][0]['id'] = 2
        with self.assertRaises(ValueError):
            M.plan(self.transition)

    def test_duplicate_method(self):
        self.transition['requests'][0]['method_id'] = 44
        with self.assertRaises(ValueError):
            M.plan(self.transition)

    def test_wrong_role(self):
        self.transition['retained'][0]['category'] = 2
        with self.assertRaises(ValueError):
            M.plan(self.transition)


if __name__ == '__main__':
    unittest.main()
