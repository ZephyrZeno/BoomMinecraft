"""Check receiver addresses and imported method identities in assembled dispatch data."""
from hashlib import sha256
import struct
import unittest

from management_library import load


D = load('original-callback-coff')


def symbol(uid):
    return (f'boom_m{uid}', 0, 0, 0, 2)


class DispatchObject(unittest.TestCase):
    def setUp(self):
        self.data = bytearray(struct.pack('<IIIIQQII', 0x56445350, 1, 4, 0, 0, 0, 13, 0))
        for receiver, error in [(1, 0), (2, 13), (8, 0), (9, 0)]:
            self.data.extend(struct.pack('<IIQ', receiver, error, 0))
        self.sections = {1: dict(id=1, name='.rdata', flags=0x40500040, size=len(self.data))}
        r = ('boom_batch_vrows3', 40, 1, 0, 2)
        self.public = {'boom_batch_vtable3': ('boom_batch_vtable3', 0, 1, 0, 2), r[0]: r}
        self.refs = [(16, 1, 8, r), (48, 1, 8, symbol(12)),
                     (80, 1, 8, symbol(14)), (96, 1, 8, symbol(15))]
        prefix = (' QWORD OFFSET boom_batch_vrows3,0\n DWORD 13,0\nboom_batch_vrows3 LABEL BYTE\n'
                  ' DWORD 1,0\n QWORD OFFSET boom_m12\n DWORD 2,13\n QWORD 0\n')
        self.table = dict(id=3, old_rows=2, new_rows=4, prefix_sha256=sha256(prefix.encode()).hexdigest(),
                          appended=[dict(receiver=8, target=14), dict(receiver=9, target=15)])
        self.plan = dict(tables=[self.table], receivers=[8, 9])

    def relocations(self, section):
        return iter(self.refs)

    def bytes(self, section, start, size):
        return self.data[start:start + size]

    def check(self):
        return D.verify(self, self.plan)

    def test_complete_prefix_and_new_targets(self):
        self.refs.reverse()
        self.assertEqual(self.check(), dict(tables=1, retained_rows=2, added_rows=2,
                                           receivers=[8, 9], targets=['boom_m14', 'boom_m15']))

    def test_swapped_targets_keep_same_set_of_names(self):
        self.refs[2] = (80, 1, 8, symbol(15))
        self.refs[3] = (96, 1, 8, symbol(14))
        self.assertRaises(ValueError, self.check)

    def test_reject_changed_old_target_and_error(self):
        self.refs[1] = (48, 1, 8, symbol(55))
        self.assertRaises(ValueError, self.check)
        self.refs[1] = (48, 1, 8, symbol(12))
        self.data[60] = 0
        self.assertRaises(ValueError, self.check)

    def test_invalid_header_row_or_addend(self):
        for index in (0, 4, 8, 12, 16, 24, 32, 36, 40, 48, 72, 76, 80, 96):
            self.data[index] ^= 1
            with self.subTest(offset=index):
                self.assertRaises(ValueError, self.check)
            self.data[index] ^= 1

    def test_missing_non_external_and_wrong_kind(self):
        for ref in [(80, 4, 4, symbol(14)), (80, 1, 8, ('boom_m14', 0, 1, 0, 2)),
                    (80, 1, 8, ('boom_m14_body', 0, 0, 0, 2))]:
            self.refs[2] = ref
            self.assertRaises(ValueError, self.check)
        self.refs.pop(2)
        self.assertRaises(ValueError, self.check)

    def test_duplicate_and_off_slot_relocations(self):
        for offset in (0, 17, 48, 76, 80, 100):
            self.refs.append((offset, 1, 8, symbol(14)))
            self.assertRaises(ValueError, self.check)
            self.refs.pop()

    def test_require_readonly_initialized_section(self):
        for flags in (0xc0500040, 0x60500040, 0x40500000):
            self.sections[1]['flags'] = flags
            self.assertRaises(ValueError, self.check)

    def test_misdirected_table_or_short_section(self):
        self.sections[1]['size'] -= 1
        self.assertRaises(ValueError, self.check)
        self.sections[1]['size'] += 1
        self.refs[0] = (16, 1, 8, ('boom_batch_vrows4', 40, 1, 0, 2))
        self.assertRaises(ValueError, self.check)

    def test_receiver_coverage_and_aliases(self):
        self.plan['receivers'].append(10)
        self.assertRaises(ValueError, self.check)
        self.plan['receivers'].pop()
        self.table['appended'][0]['receiver'] = 2
        self.data[72] = 2
        self.assertRaises(ValueError, self.check)

    def test_overlapping_tables(self):
        self.plan['tables'].append(dict(self.table, id=4))
        for name, symbol_at in list(self.public.items()):
            self.public[name[:-1] + '4'] = (name[:-1] + '4', *symbol_at[1:])
        self.assertRaises(ValueError, self.check)
