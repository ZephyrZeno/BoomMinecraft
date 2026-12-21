"""Byte-level tests for append-only generated Class metadata."""
from struct import pack, pack_into
import unittest

from management_library import load

Q = load('normal-lambda-class-query-coff')
INTERFACES = 'class-interfaces-service'


def fixture():
    return dict(type_capacity=6, normal_record_source_verified=True, original_contracts_replayed=True,
                absent_lexical_annotation_and_sealed_attributes=True,
                qualified_records=[dict(type_id=4, interface_type_id=1), dict(type_id=5, interface_type_id=3)],
                direct_interface_rows=[dict(type_id=4, interfaces=[1, 2], offset=1),
                                       dict(type_id=5, interfaces=[3], offset=3)])


class Object:
    def __init__(self, role, capacity):
        tag, magic, header, rows, payload = Q.TABLES[role]
        pool = 'boom_class_' + tag + '_pool'
        self.public = {pool: (pool, 0, 3, 0, 2)}
        start = header + 16 * capacity
        data = bytearray(header)
        pack_into('<4I', data, 0, magic, 1, header, capacity)
        data.extend(pack('<IIQ', 1, 0, 0) * capacity)
        self.refs = []

        def ref(pos, name, at=None):
            target = (name, 0, 0, 0, 2) if at is None else (name, at, 3, 0, 3)
            self.refs.append((pos, 1, 8, target))

        ref(16 if header == 96 else 24, 'boom_java_class_pool')
        ref(24 if header == 96 else 32, 'boom_heap_ptr')
        ref(32 if header == 96 else 16, rows, header)
        ref(48 if header == 80 else 40, payload, start)
        if header == 80:
            ref(40, 'boom_t8')
            ids = [2]
            if role == INTERFACES and capacity == 6:
                pack_into('<IIQIIQ', data, header + 64, 1, 2, 1, 1, 1, 3)
                ids.extend([1, 2, 3])
            pack_into('<4I', data, 56, len(ids), 16, 8, 0)
            for uid in ids:
                data.extend(pack('<I', uid))
        else:
            pack_into('<Q', data, 48, 2)
            pack_into('<I', data, 80 if header == 96 else 56, 16)
            if header == 96:
                ref(56, 'boom_layout1')
            data.extend(b'ABCD' if header == 96 else b'AB')
        self.refs.sort()
        self.sections = {1: dict(id=1, name='.text$mn', flags=0x60000020, size=1, nrel=0),
                         3: dict(id=3, name='.rdata', flags=0x40000040, size=len(data), nrel=len(self.refs))}
        self.data, self.code = data, b'\xc3'

    def bytes(self, section, at, size):
        return (self.data if section['id'] == 3 else self.code)[at:at + size]

    def relocations(self, section):
        return iter(self.refs if section['id'] == 3 else [])


class ClassQueryTests(unittest.TestCase):
    def setUp(self):
        self.old, self.new = Object(INTERFACES, 4), Object(INTERFACES, 6)
        self.model = fixture()

    def reject(self):
        self.assertRaises(ValueError, Q.verify, self.old, self.new, INTERFACES, self.model, 4)

    def test_five_layouts(self):
        for role in Q.TABLES:
            result = Q.verify(Object(role, 4), Object(role, 6), role, self.model, 4)
            self.assertEqual(result['added'], 2)
            self.assertEqual(result['interfaces'], 3 if role == INTERFACES else 0)

    def test_every_header_row_and_payload_byte_is_checked(self):
        for at in range(len(self.new.data)):
            self.new.data[at] ^= 1
            self.reject()
            self.new.data[at] ^= 1

    def test_absent_attribute_or_name_is_not_an_unavailable_row(self):
        for role in set(Q.TABLES) - {INTERFACES}:
            new = Object(role, 6)
            new.data[Q.TABLES[role][2] + 64] = 0
            self.assertRaises(ValueError, Q.verify, Object(role, 4), new, role, self.model, 4)

    def test_declaration_order_and_offsets(self):
        row = self.model['direct_interface_rows'][0]
        row['interfaces'].reverse()
        self.reject()
        row['interfaces'].reverse()
        row['offset'] = 0
        self.reject()

    def test_missing_duplicate_or_unbound_interface(self):
        for values in ([], [1, 1], [2, 3], [1, 4]):
            self.model['direct_interface_rows'][0]['interfaces'] = values
            self.reject()

    def test_new_types_must_cover_the_tail(self):
        self.model['qualified_records'].reverse()
        self.reject()
        self.model['qualified_records'].pop()
        self.reject()

    def test_changed_instructions_or_public_symbols(self):
        self.new.code = b'\x90'
        self.reject()
        self.new.code = self.old.code
        self.new.public.clear()
        self.reject()

    def test_relocation_target_and_width(self):
        pos, _, _, sym = self.new.refs[-1]
        for changed in ((pos, 4, 4, sym), (pos, 1, 8, (sym[0], sym[1] - 16, *sym[2:])),
                        (pos, 1, 8, ('wrong', *sym[1:]))):
            self.new.refs[-1] = changed
            self.reject()

    def test_extra_reference_in_tail(self):
        self.new.refs.append((144, 1, 8, self.new.refs[0][3]))
        self.new.sections[3]['nrel'] += 1
        self.reject()

    def test_gated_on_class_evidence(self):
        for key in ('normal_record_source_verified', 'original_contracts_replayed',
                    'absent_lexical_annotation_and_sealed_attributes'):
            self.model = fixture()
            self.model[key] = False
            self.reject()
