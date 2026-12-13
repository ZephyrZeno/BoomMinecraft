"""Read back selected handlers from a relocated x64 image."""
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-handler-linked.py'
spec = importlib.util.spec_from_file_location('original_handler_linked', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000
    flags = 0x40000040

    def __init__(self):
        self.buf = bytearray(512)
        struct.pack_into('<4I3Q', self.buf, 128, 0x45584348, 1, 2, 0,
                         self.base + 168, self.base + 32, self.base + 48)
        struct.pack_into('<4IQ', self.buf, 168, 0, 6, 9, 0, self.base + 64)
        struct.pack_into('<4IQ', self.buf, 192, 0, 6, 15, 0, 0)

    def virtual_section(self, start, size):
        if not 0 <= start <= len(self.buf) - size:
            raise ValueError('Outside image')
        return dict(flags=self.flags)

    def at(self, start, size):
        return self.buf[start:start + size]


class HandlerTables(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.symbols = dict(boom_handlers8=128, boom_runtime_type_map=32, boom_t5=48, boom_t9=64)
        typed = dict(start=0, end=6, target=9, catch_type='pkg/Error', catch_type_id=9,
                     catch_origin=dict(sha256='error', binary_name='pkg.Error'))
        fallback = dict(start=0, end=6, target=15, catch_type=None, catch_type_id=None, catch_origin=None)
        self.method = dict(UID=8, Code_SHA256='code', original_Class=dict(sha256='class'),
                           handlers=[typed, fallback])
        self.selected = {'8': dict(source_sha256='class', code_sha256='code')}

    def verify(self, *methods, ids=(8,)):
        return M.verify(self.image, self.symbols, methods or [self.method], self.selected,
                        expected_uids=ids, throwable_id=5)

    def test_typed_catch_followed_by_catch_all(self):
        self.assertEqual(self.verify(), 2)

    def test_each_linked_byte_matters(self):
        for offset in range(128, 216):
            self.image.buf[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.verify()
            self.image.buf[offset] ^= 1

    def test_throwable_and_specific_exception_are_distinct(self):
        self.symbols['boom_t5'], self.symbols['boom_t9'] = 64, 48
        with self.assertRaises(ValueError):
            self.verify()

    def test_search_order_is_significant_for_overlapping_ranges(self):
        self.method['handlers'].reverse()
        with self.assertRaises(ValueError):
            self.verify()

    def test_no_incomplete_or_duplicate_group(self):
        with self.assertRaises(ValueError):
            self.verify(ids=(8, 9))
        with self.assertRaises(ValueError):
            self.verify(self.method, self.method, ids=(8, 8))

    def test_method_cannot_reuse_another_table(self):
        self.symbols['boom_handlers9'] = self.symbols['boom_handlers8']
        self.selected['9'] = self.selected['8']
        with self.assertRaises(ValueError):
            self.verify(self.method, dict(self.method, UID=9), ids=(8, 9))

    def test_stale_source_or_code(self):
        for key in ('source_sha256', 'code_sha256'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.selected['8'] = dict(source_sha256='class', code_sha256='code')
                self.selected['8'][key] = 'wrong'
                self.verify()

    def test_unresolved_or_inconsistent_catch(self):
        first, last = self.method['handlers']
        for handler in (dict(first, catch_type='other/Error'), dict(first, catch_origin=None)):
            with self.assertRaises(ValueError):
                self.verify(dict(self.method, handlers=[handler, last]))
        last['catch_type'] = 'pkg/Error'
        with self.assertRaises(ValueError):
            self.verify()

    def test_no_writable_or_executable_tables(self):
        for flags in (0xC0000040, 0x60000040):
            self.image.flags = flags
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                self.verify()


if __name__ == '__main__':
    unittest.main()
