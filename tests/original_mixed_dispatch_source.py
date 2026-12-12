"""Exercise mixed source selection and exact Windows x64 dispatch table bytes."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-mixed-dispatch-source.py'
spec = importlib.util.spec_from_file_location('mixed_dispatch_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.memory = bytearray(1024)
        self.flags = 0x40000000

    def virtual_section(self, rva, size):
        return {'flags': self.flags}

    def at(self, rva, size):
        return self.memory[rva:rva + size]


class MixedDispatch(unittest.TestCase):
    def setUp(self):
        self.sites = {label: dict(label=label, table=ident, dispatch=dict(
            symbolic_owner=11, receiver_constraint=22)) for label, ident in [('a', 1), ('b', 2), ('c', 1)]}
        self.tables = {
            '1': dict(id=1, rows=[dict(receiver=24, error=0, target=31),
                                  dict(receiver=25, error=14, target=None)], array_target=None, array_error=13),
            '2': dict(id=2, rows=[dict(receiver=27, error=0, target=32)], array_target=33, array_error=0)}
        data = {M.TABLE + '2': 'new'}
        data.update((M.CONSTRAINT + label, label) for label in self.sites)
        self.changes = dict(selected_dispatch_data_sha256=data, selected_dispatch_sites=self.sites,
                            selected_dispatch_tables={'2': self.tables['2']})
        self.delta = dict(verified_unchanged_prefix_and_explicit_additions=True, source_map_additions=self.changes)
        self.owners = {'1': 'existing'}
        self.image = Image()
        base = self.image.base
        self.symbols = {M.TABLE + '1': 64, M.TABLE + '2': 160, 'boom_m31': 600,
                        'boom_m32': 640, 'boom_m33': 680, 'boom_t11': 752, 'boom_t22': 768}
        buf = self.image.memory
        struct.pack_into('<4I2Q2I', buf, 64, 0x56445350, 1, 2, 0, base + 104, 0, 13, 0)
        struct.pack_into('<2IQ2IQ', buf, 104, 24, 0, base + 600, 25, 14, 0)
        struct.pack_into('<4I2Q2I', buf, 160, 0x56445350, 1, 1, 0, base + 200, base + 680, 0, 0)
        struct.pack_into('<2IQ', buf, 200, 27, 0, base + 640)
        for i, label in enumerate('abc'):
            rva = 256 + i * 16
            self.symbols[M.CONSTRAINT + label] = rva
            struct.pack_into('<2Q', buf, rva, base + 752, base + 768)

    def test_shared_retained_table(self):
        snapshot = copy.deepcopy(self.delta)
        kept = M.partition(self.delta, self.owners)['source_map_additions']
        self.assertEqual(set(kept['selected_dispatch_sites']), {'a', 'c'})
        self.assertEqual(kept['selected_dispatch_tables'], {})
        self.assertEqual(set(kept['selected_dispatch_data_sha256']), {M.CONSTRAINT + k for k in 'ac'})
        self.assertEqual(self.delta, snapshot)

    def test_missing_ambiguous_and_foreign_owners(self):
        for owners in ({}, {'2': 'new'}, dict(self.owners, **{'2': 'new'}), {'1': True, '3': True}):
            with self.subTest(owners=owners), self.assertRaises(ValueError):
                M.partition(self.delta, owners)

    def test_all_fragments_exactly_once(self):
        data = self.changes['selected_dispatch_data_sha256']
        for name in list(data):
            removed = data.pop(name)
            with self.assertRaises(ValueError):
                M.partition(self.delta, self.owners)
            data[name] = removed
        data[M.TABLE + '1'] = 'duplicate'
        with self.assertRaises(ValueError):
            M.partition(self.delta, self.owners)

    def test_no_orphan_table(self):
        self.changes['selected_dispatch_tables']['3'] = dict(id=3)
        self.changes['selected_dispatch_data_sha256'][M.TABLE + '3'] = 'unused'
        with self.assertRaises(ValueError):
            M.partition(self.delta, self.owners)

    def test_site_identity(self):
        for field, value in [('label', 'c'), ('table', True), ('table', -1), ('table', '1')]:
            bad = copy.deepcopy(self.delta)
            bad['source_map_additions']['selected_dispatch_sites']['a'][field] = value
            with self.assertRaises(ValueError):
                M.partition(bad, self.owners)

    def verify(self):
        return M.verify_linked(self.image, self.symbols, self.tables, self.sites)

    def test_exact_tables(self):
        self.assertEqual(self.verify(), dict(tables=2, sites=3, rows=3))

    def test_changed_bytes_in_headers_rows_and_constraints(self):
        for start, length in [(64, 72), (160, 56), (256, 48)]:
            for offset in range(start, start + length):
                self.image.memory[offset] ^= 1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    self.verify()
                self.image.memory[offset] ^= 1

    def test_no_mutable_or_executable_data(self):
        for flags in (0xc0000000, 0x60000000):
            self.image.flags = flags
            with self.assertRaises(ValueError):
                self.verify()

    def test_no_wrong_target_or_alias(self):
        self.symbols['boom_m31'] = 640
        with self.assertRaises(ValueError):
            self.verify()
        self.symbols['boom_m31'] = 600
        self.symbols[M.CONSTRAINT + 'c'] = 256
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
