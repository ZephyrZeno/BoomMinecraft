"""Exercise AMD64 thunk bytes, pool and Class relocations and unwind ranges."""
from struct import pack
import unittest

from management_library import load

M = load('method-handle-dispatch-coff')


def external(name):
    return name, 0, 0, 0, 2


class Thunk:
    def __init__(self, interface):
        self.kind = 'interface' if interface else 'virtual'
        label = 'midi_rows' if interface else 'midv_directory_rows'
        magic = 0x4449484d if interface else 0x4456484d
        constraint = 'midi_constraints_8' if interface else 'midv_constraints_8'
        name = 'boom_mhn_' + self.kind + '_dispatch_'
        symbol = (name + '8', 0, 1, 32, 2)
        self.public = {symbol[0]: symbol, name + 'directory': (name + 'directory', 0, 3, 0, 2)}
        self.values = {
            1: bytes.fromhex('4c8d05000000004c8d0d00000000e900000000'),
            3: pack('<4I5Q2I', magic, 1, 64, 1, 0, 0, 0, 712, 32, 10, 11) + pack('<I', 8) + bytes(28),
            4: pack('<III', 0, 19, 0),
            5: pack('<I', 1),
        }
        self.refs = {
            1: [(3, 4, 4, external('boom_batch_vtable12')), (10, 4, 4, (constraint, 80, 3, 0, 3)),
                (15, 4, 4, external('boom_batch_virtual_invoke'))],
            3: [(16, 1, 8, external('boom_mhn_method_pool')), (24, 1, 8, external('boom_mhn_virtual_pool')),
                (32, 1, 8, (label, 64, 3, 0, 3)), (72, 1, 8, symbol),
                (80, 1, 8, external('boom_t6')), (88, 1, 8, external('boom_t6'))],
            4: [(0, 3, 4, symbol), (4, 3, 4, symbol), (8, 3, 4, ('$xdatasym', 0, 5, 0, 3))],
            5: [],
        }
        self.sections = {i: dict(id=i, name=n, flags=0x60000020 if i == 1 else 0x40000040,
                                 size=len(self.values[i]), nrel=len(self.refs[i]))
                         for i, n in ((1, '.text$mn'), (3, '.rdata'), (4, '.pdata'), (5, '.xdata'))}

    def bytes(self, section, offset, size):
        return self.values[section['id']][offset:offset + size]

    def relocations(self, section):
        return iter(self.refs[section['id']])


class ThunkTests(unittest.TestCase):
    def setUp(self):
        self.model = dict(source_epoch=712, namespace_token=32, type_capacity=10, method_capacity=11,
                          rows=[dict(method_uid=8, table_id=12, holder=6)])

    def test_both_directories(self):
        for interface in (True, False):
            obj = Thunk(interface)
            self.assertEqual(M.verify(obj, obj.kind, self.model),
                             dict(rows=1, code_bytes=19, relocations=12, unwind_records=1))
            self.assertRaises(ValueError, M.verify, obj, Thunk(not interface).kind, self.model)

    def test_every_byte_in_code_and_metadata(self):
        obj = Thunk(False)
        for sid, original in obj.values.items():
            for index in range(len(original)):
                copy = bytearray(original)
                copy[index] ^= 1
                obj.values[sid] = copy
                self.assertRaises(ValueError, M.verify, obj, obj.kind, self.model)
            obj.values[sid] = original

    def test_every_relocation_binds_the_expected_target(self):
        obj = Thunk(True)
        for rows in obj.refs.values():
            for index, ref in enumerate(rows):
                rows[index] = (*ref[:3], external('wrong'))
                self.assertRaises(ValueError, M.verify, obj, obj.kind, self.model)
                rows[index] = ref

    def test_table_or_holder_mismatch(self):
        obj = Thunk(True)
        for name in ('holder', 'table_id', 'method_uid'):
            row = self.model['rows'][0]
            row[name] += 1
            self.assertRaises(ValueError, M.verify, obj, obj.kind, self.model)
            row[name] -= 1

    def test_reject_writable_code_and_extra_export(self):
        obj = Thunk(False)
        obj.sections[1]['flags'] |= 0x80000000
        self.assertRaises(ValueError, M.verify, obj, obj.kind, self.model)
        obj = Thunk(False)
        obj.public['unexpected'] = ('unexpected', 0, 3, 0, 2)
        self.assertRaises(ValueError, M.verify, obj, obj.kind, self.model)
