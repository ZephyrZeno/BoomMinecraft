"""Regression tests for the development field resolver observation."""
from pathlib import Path
import importlib.util
import struct
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('field_limit_test', Path(__file__).with_name('lookup_field_limit_entry.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class FieldLimit(unittest.TestCase):
    def setUp(self):
        self.fragment = (ROOT/'native/providers/method_handle_field_resolve.asm.inc').read_text(encoding='utf8')
        self.original = 'option casemap:none\n' + self.fragment + '\nEND\n'

    def test_original_error_retained(self):
        text = F.instrument(self.original, self.fragment)
        self.assertEqual(F.restore(text), self.original)
        self.assertEqual(text.count(F.REJECTION), 1)
        self.assertEqual(text.count(F.DIAGNOSTIC), 1)
        self.assertEqual(text.count(' call boom_dev_field_limit\n'), 1)
        self.assertLess(F.DIAGNOSTIC.index('[rbx],20'), F.DIAGNOSTIC.index('call boom_dev_field_limit'))

    def test_refuse_unrecognized_source(self):
        for broken in (self.original.replace('rsp+144', 'rsp+148'), self.original.replace('mhf_unsupported', 'other'),
                       self.original + self.fragment, F.instrument(self.original, self.fragment)):
            with self.assertRaises(ValueError):
                F.instrument(broken, self.fragment)

    def decode(self, raw):
        return F.decode(raw, class_count=100, type_capacity=200)

    def test_first_excluded_type(self):
        raw = struct.pack('<8I', *F.HEADER, 20, 100, 100, 0, 0x01040000)
        self.assertEqual(self.decode(raw), dict(kind=20, declaring_type_id=100, original_class_count=100,
                                               service=0, reference_kind=1, flags=0x01040000))

    def test_reject_wrong_fields(self):
        original = [*F.HEADER, 20, 101, 100, 0, 0x02040000]
        for i, value in [(0, 0), (1, 0), (2, 31), (3, 7), (4, 99), (4, 200), (5, 99),
                         (6, 5), (7, 0x01010000), (7, 0x05040000)]:
            with self.subTest(index=i, value=value), self.assertRaises(ValueError):
                words = original.copy()
                words[i] = value
                self.decode(struct.pack('<8I', *words))

    def test_exact_record_length(self):
        raw = struct.pack('<8I', *F.HEADER, 20, 101, 100, 0, 0x02040000)
        for changed in (raw[:-1], raw+b'\0'):
            with self.assertRaises(ValueError):
                self.decode(changed)


if __name__ == '__main__':
    unittest.main()
