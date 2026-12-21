"""Verify complete loader owner transitions and Class pointer rebasing."""
from struct import pack, pack_into
import unittest

from management_library import load

C = load('class-loading-epoch-coff')
OLD, NEW = 0x1234666645321, 0xeeddccbb1234560a
PREFIX = bytes(range(32))
EXTENDED = PREFIX + pack('<4I', 0xffffffff, 1, 4, 0)
LOCAL = 'boom_class_archive_manifest_fixture_pool'


class Object:
    def __init__(self, role, epoch, types):
        guards = list(C.HEADERS[role])
        if role == 'archive-data':
            guards.append((LOCAL, 0x464d4143, 16, None))
        self.data = bytearray(len(guards) * 128)
        self.public = {}
        self.refs = []
        for i, (name, magic, generation, size) in enumerate(guards):
            begin = i * 128
            self.public[name] = (name, begin, 3, 0, 2)
            pack_into('<II', self.data, begin, magic, 1)
            pack_into('<Q', self.data, begin + generation, epoch)
            if size is not None:
                pack_into('<I', self.data, begin + size, len(types) // 16)
        if role == 'registry-data':
            name = 'boom_class_loading_type_rows'
            self.public[name] = (name, len(self.data), 3, 0, 2)
            self.data.extend(types)
            name = 'boom_class_loading_name_rows'
            self.public[name] = (name, len(self.data), 3, 0, 2)
            self.refs.append((64, 1, 8, self.public[name]))
        self.data.extend(b'unchanged')
        self.sections = {3: dict(id=3, name='.rdata', flags=0x40000040,
                                 nrel=len(self.refs), size=len(self.data)),
                         4: dict(id=4, name='.bss', flags=0xc0000080, size=48, start=0, nrel=0)}
        self.symbols = dict(enumerate(self.public.values()))

    def bytes(self, section, start, length):
        return self.data[start:start + length]

    def relocations(self, section):
        return iter(self.refs)


class EpochTests(unittest.TestCase):
    def setUp(self):
        self.before = Object('registry-data', OLD, PREFIX)
        self.after = Object('registry-data', NEW, EXTENDED)
        self.args = dict(old_epoch=OLD, epoch=NEW, old_types=PREFIX, types=EXTENDED, manifests=[LOCAL])

    def check(self):
        return C.verify(self.before, self.after, 'registry-data', **self.args)

    def test_each_consumer(self):
        for role in C.HEADERS:
            result = C.verify(Object(role, OLD, PREFIX), Object(role, NEW, EXTENDED), role, **self.args)
            self.assertEqual(result['appended_bytes'], 16 if role == 'registry-data' else 0)
            self.assertEqual(result['guards'], len(C.HEADERS[role]) + int(role == 'archive-data'))

    def test_reject_stale_guard_in_otherwise_valid_object(self):
        pack_into('<Q', self.after.data, 24, OLD)
        self.assertRaises(ValueError, self.check)

    def test_precise_name_pool_rebase(self):
        self.after.refs = self.before.refs
        self.assertRaises(ValueError, self.check)

    def test_changed_previous_prefix(self):
        self.args['types'] = bytes(len(EXTENDED))
        self.assertRaises(ValueError, self.check)

    def test_changed_payload_or_new_row(self):
        for pos in (-1, -10, -28, 8, 128 + 16):
            self.after.data[pos] ^= 1
            self.assertRaises(ValueError, self.check)
            self.after.data[pos] ^= 1

    def test_local_archive_manifest_coverage(self):
        self.args['manifests'] = []
        self.assertRaises(ValueError, C.verify, Object('archive-data', OLD, PREFIX),
                          Object('archive-data', NEW, EXTENDED), 'archive-data', **self.args)

    def test_reject_relocation_through_guard(self):
        for obj in (self.before, self.after):
            obj.refs[0] = (24, *obj.refs[0][1:])
        self.assertRaises(ValueError, self.check)

    def test_reject_initialized_definition_state(self):
        self.after.sections[4]['start'] = 16
        self.assertRaises(ValueError, self.check)

    def test_reject_writable_metadata(self):
        self.after.sections[3]['flags'] |= 0x80000000
        self.assertRaises(ValueError, self.check)
