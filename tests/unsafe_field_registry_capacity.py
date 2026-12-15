"""Check the assembly and emitted constants of a UFMP registry expansion."""
from pathlib import Path
import importlib.util
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'unsafe-field-registry-capacity.py'
spec = importlib.util.spec_from_file_location('registry_capacity', path)
U = importlib.util.module_from_spec(spec)
spec.loader.exec_module(U)


class RegistryCapacity(unittest.TestCase):
    def setUp(self):
        self.old = dict(types=1024, fields=1600, name_units=4000, pages=140)
        self.new = dict(types=1032, fields=1608, name_units=4032, pages=140)
        self.before = self.code(self.old)
        self.after = self.code(self.new)

    @staticmethod
    def code(dims):
        return b''.join(bytes.fromhex(prefix) + struct.pack('<I', dims[key]) + b'\x90'
                        for prefix, key in U.COMPARISONS)

    def test_checks_every_comparison_including_unchanged_pages(self):
        offsets = U.check_code(self.before, self.after, self.old, self.new)
        self.assertEqual(len(offsets), 6)
        self.assertEqual([struct.unpack_from('<I', self.after, at)[0] for at in offsets],
                         [1608, 4032, 1032, 1608, 4032, 140])

    def test_stale_or_duplicated_bounds(self):
        for damaged in (self.before[:6] + self.after[6:], self.after + self.after[:6]):
            with self.assertRaises(ValueError):
                U.check_code(self.before, damaged, self.old, self.new)

    def test_foreign_code_byte(self):
        with self.assertRaises(ValueError):
            U.check_code(self.before, self.after[:-1] + b'\x00', self.old, self.new)

    def test_registry_source_is_reversible(self):
        for role, prefix in U.PREFIX.items():
            def source(dimensions):
                return ''.join(f'{prefix}_UFMP_{k.upper()} EQU {v}\n' for k, v in dimensions.items())
            U.check_source(role, source(self.old), source(self.new), self.old, self.new)
            with self.assertRaises(ValueError):
                U.check_source(role, source(self.old), source(self.new) + 'nop\n', self.old, self.new)

    def test_refuse_smaller_bounds_or_changed_encoding(self):
        role = next(iter(U.PREFIX))
        for types in (1000, 100, True):
            with self.assertRaisesRegex(ValueError, 'imm32'):
                U.check_source(role, '', '', self.old, dict(self.new, types=types))


if __name__ == '__main__':
    unittest.main()
