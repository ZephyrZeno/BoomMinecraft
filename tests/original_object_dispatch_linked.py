"""Paired COFF and linked-image checks for retained Object dispatch."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('object_table', Path(__file__).resolve().parents[1] / 'scripts/original-object-dispatch-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class ObjectFile:
    def __init__(self):
        self.sections = {1: 'data'}
        self.public = {'boom_batch_vtable2': ('boom_batch_vtable2', 8, 1),
                       'boom_batch_vrows2': ('boom_batch_vrows2', 48, 1)}
        self.data = bytearray(8) + struct.pack('<4I2Q2I', 0x56445350, 1, 3, 0, 0, 0, 0, 0)
        for receiver, error in ((1, 0), (5, 14), (40, 0)):
            self.data.extend(struct.pack('<IIQ', receiver, error, 0))
        self.relocs = [(24, 1, 8, ('boom_batch_vrows2',)), (32, 1, 8, ('boom_m3',)),
                       (56, 1, 8, ('boom_m3',)), (88, 1, 8, ('boom_m4',))]

    def bytes(self, section, start, size):
        return self.data[start:start+size]

    def relocations(self, section):
        return self.relocs


class Image:
    base = 0x140000000

    def __init__(self, obj, symbols):
        self.data = bytearray(obj.data[8:])
        for at, _, _, symbol in obj.relocs:
            struct.pack_into('<Q', self.data, at-8, self.base + symbols[symbol[0]])

    def virtual_section(self, rva, size):
        return dict(flags=0x40000000)

    def at(self, rva, size):
        if rva == 0x280:
            return struct.pack('<QQ', self.base + 0x700, self.base + 0x700)
        if rva == 0x180:
            return self.data[:size]
        raise AssertionError('Unknown test address')


class RetainedTable(unittest.TestCase):
    def setUp(self):
        self.objects = [ObjectFile(), ObjectFile()]
        self.table = dict(id=2, interface=False, array_error=0, array_target=3, rows=[
            dict(receiver=1, error=0, target=3), dict(receiver=5, error=14, target=None),
            dict(receiver=40, error=0, target=4)])
        self.sites = {'call': dict(label='call', table=2, dispatch=dict(symbolic_owner=9, receiver_constraint=9))}
        self.symbols = dict(boom_batch_vtable2=0x180, boom_batch_vrows2=0x1a8, boom_m3=0x500,
                            boom_m4=0x600, boom_t9=0x700)
        self.symbols[M.LINK.CONSTRAINT + 'call'] = 0x280
        self.image = Image(self.objects[0], self.symbols)

    def check(self):
        return M.verify(self.image, self.symbols, self.table, self.sites, self.objects)

    def test_error_and_generated_override(self):
        self.objects[1].relocs.reverse()
        self.assertEqual(self.check(), dict(verified=True, table=2, objects=2, sites=1,
                                           execution_inferred=False, rows=3, errors=1, relocations=4))

    def test_same_object_twice(self):
        self.objects[1] = self.objects[0]
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_or_duplicate_relocation(self):
        for action in ('duplicate', 'missing'):
            with self.subTest(action=action), self.assertRaises(ValueError):
                self.objects[1] = deepcopy(self.objects[0])
                relocs = self.objects[1].relocs
                if action == 'duplicate':
                    relocs.append(relocs[0])
                else:
                    relocs.pop()
                self.check()

    def test_wrong_relocation_type_or_width(self):
        for kind, width in ((4, 8), (1, 4)):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.objects[0].relocs[1] = (32, kind, width, ('boom_m3',))
                self.check()

    def test_array_fallback(self):
        self.objects[1].relocs[1] = (32, 1, 8, ('boom_m4',))
        with self.assertRaises(ValueError):
            self.check()

    def test_overlapping_relocation(self):
        self.objects[1].relocs.append((4, 1, 8, ('boom_m3',)))
        with self.assertRaises(ValueError):
            self.check()

    def test_nonzero_addend(self):
        self.objects[0].data[88] = 1
        with self.assertRaises(ValueError):
            self.check()

    def test_error_with_target(self):
        self.table['rows'][1]['target'] = 4
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_generated_target_in_image(self):
        struct.pack_into('<Q', self.image.data, 80, self.image.base + self.symbols['boom_m3'])
        with self.assertRaises(ValueError):
            self.check()

    def test_relocated_row_address(self):
        self.symbols['boom_batch_vrows2'] += 8
        with self.assertRaises(ValueError):
            self.check()

    def test_no_row_pruning(self):
        self.table['rows'].pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_bad_receiver_order_even_if_both_objects_agree(self):
        self.table['rows'][2]['receiver'] = 5
        for obj in self.objects:
            struct.pack_into('<I', obj.data, 80, 5)
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
