"""Match original, previously generated and newly appended DSPV receivers."""
from struct import pack
import unittest

from management_library import load

R = load('dispatch-receiver-coff')


class Object:
    def __init__(self):
        self.public = {'boom_batch_vtable2': ('boom_batch_vtable2', 0, 3, 0, 2)}
        self.data = bytearray(pack('<4I2Q2I', 0x56445350, 1, 4, 0, 0, 0, 13, 0))
        for cid, error in ((1, 0), (2, 13), (10, 0), (11, 0)):
            self.data.extend(pack('<IIQ', cid, error, 0))
        self.refs = [(16, 1, 8, ('boom_batch_vrows2', 40, 3, 0, 3)),
                     (48, 1, 8, ('boom_m5', 0, 0, 0, 2)),
                     (80, 1, 8, ('boom_m6', 0, 0, 0, 2)),
                     (96, 1, 8, ('boom_m7', 0, 0, 0, 2))]
        self.sections = {3: dict(id=3, name='.rdata', flags=0x40000040, size=len(self.data))}

    def bytes(self, section, pos, size):
        return self.data[pos:pos + size]

    def relocations(self, section):
        return iter(self.refs)


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(pack('<4I2Q2I', 0x56445350, 1, 3, 0, self.base + 140, 0, 13, 0))
        self.data.extend(pack('<IIQ', 1, 0, self.base + 200))
        self.data.extend(pack('<IIQ', 2, 13, 0))
        self.data.extend(pack('<IIQ', 10, 0, self.base + 300))

    def at(self, rva, size):
        return self.data[rva - 100:rva - 100 + size]


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.obj = Object()
        self.image = Image()
        self.symbols = dict(boom_batch_vtable2=100, boom_m5=200, boom_m6=300)
        self.tables = {'2': dict(id=2, rows=[dict(receiver=1, error=0, target=5),
                                             dict(receiver=2, error=13, target=None)],
                                 array_error=13, array_target=None)}
        self.additions = {'2': [dict(receiver=11, target=7)]}

    def check(self, retained=True):
        return R.verify(self.obj, self.tables, {'2'} if retained else set(), self.additions,
                        self.image, self.symbols, type_capacity=12, method_capacity=8)

    def test_retained_prefix_and_new_target(self):
        self.assertEqual(self.check(), dict(tables=1, original=2, generated=1, appended=1, errors=1))

    def test_new_owner_includes_every_original_row(self):
        self.assertRaises(ValueError, self.check, False)
        self.tables['2']['rows'].append(dict(receiver=10, error=0, target=6))
        self.assertEqual(self.check(False)['original'], 3)

    def test_exact_previous_addresses_and_receivers(self):
        for pos in (0, 8, 16, 24, 32, 40, 48, 56, 60, 72, 80):
            self.image.data[pos] ^= 1
            self.assertRaises(ValueError, self.check)
            self.image.data[pos] ^= 1

    def test_nonzero_addend_or_wrong_row(self):
        for pos in range(len(self.obj.data)):
            self.obj.data[pos] ^= 1
            self.assertRaises(ValueError, self.check)
            self.obj.data[pos] ^= 1

    def test_duplicate_or_unordered_generated_receiver(self):
        self.obj.data[88] = 10
        self.additions['2'][0]['receiver'] = 10
        self.assertRaises(ValueError, self.check)

    def test_error_target_must_be_null(self):
        self.obj.refs.append((64, 1, 8, ('boom_m6', 0, 0, 0, 2)))
        self.assertRaises(ValueError, self.check)

    def test_wrong_symbol_in_any_generation(self):
        for i, original in enumerate(self.obj.refs):
            self.obj.refs[i] = (*original[:3], ('boom_m1', 0, 0, 0, 2))
            self.assertRaises(ValueError, self.check)
            self.obj.refs[i] = original

    def test_extra_and_duplicate_relocations(self):
        for offset in (0, 16, 24, 40, 96):
            self.obj.refs.append((offset, 1, 8, ('boom_m6', 0, 0, 0, 2)))
            self.assertRaises(ValueError, self.check)
            self.obj.refs.pop()

    def test_empty_interface_table_with_no_row_pointer(self):
        self.obj.data = self.obj.data[:40]
        self.obj.data[8] = 0
        self.obj.sections[3]['size'] = 40
        self.obj.refs.clear()
        self.tables['2']['rows'].clear()
        self.additions.clear()
        self.assertEqual(self.check(False)['original'], 0)
