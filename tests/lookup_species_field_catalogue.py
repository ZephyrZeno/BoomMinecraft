"""Focused byte-level tests for the generated FLUP data extension."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location('test_species_fields',
    Path(__file__).resolve().parents[1]/'scripts/lookup-species-field-catalogue.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class Catalogue(unittest.TestCase):
    def setUp(self):
        classes = struct.pack('<8I', 0, 0, 0, 0, 0xffffffff, 0, 1, 1)
        classes += struct.pack('<8I', 0, 0, 0, 0, 0, 1, 2, 1)
        self.parts = [classes, b'', b'', struct.pack('<3I', 0, 1, 0), 'A'.encode('utf-16-le')]
        self.payload = F.pack(self.parts)
        self.field = dict(class_id=6, index=0, id=50, name='argI1', descriptor='I',
                          type_id=2, storage_bytes=4, access=16, kind=5)

    def test_index_offset_is_not_field_id(self):
        updated = F.extend(self.payload, 6, 1, [self.field])
        classes, fields, _, order, text = F.unpack(updated)
        self.assertEqual(classes[64:192], bytes(128))
        self.assertEqual(struct.unpack_from('<8I', classes, 192), (0, 1, 0, 0, 1, 3, 3, 1))
        self.assertEqual(struct.unpack('<10I', fields), (1, 5, 6, 1, 50, 0, 16, 2, 4, 5))
        self.assertEqual(struct.unpack('<6I', order), (0, 1, 0, 6, 1, 0))
        self.assertEqual(text.decode('utf-16-le'), 'AargI1I')

    def test_reject_ambiguous_classes(self):
        for cid, parent in [(1, 1), (6, 6), (6, 2), (0x100000, 1)]:
            with self.subTest(cid=cid, parent=parent), self.assertRaises(ValueError):
                F.extend(self.payload, cid, parent, [self.field])

    def test_unavailable_and_cyclic_parent(self):
        for pos, value in [(60, 0), (52, 3), (56, 0)]:
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                parts = self.parts.copy()
                parts[0] = bytearray(parts[0])
                struct.pack_into('<I', parts[0], pos, value)
                F.extend(F.pack(parts), 6, 1, [self.field])
        self.parts[3] = struct.pack('<3I', 0, 1, 1)
        with self.assertRaises(ValueError):
            F.extend(F.pack(self.parts), 6, 1, [self.field])

    def test_duplicate_and_foreign_field(self):
        cases = [[self.field, dict(self.field, id=51, index=1)],
                 [dict(self.field, class_id=5)], [dict(self.field, index=4)],
                 [self.field, dict(self.field, name='other', id=52, index=1)]]
        for fields in cases:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                F.extend(self.payload, 6, 1, fields)

    def test_reject_unsupported_header(self):
        for pos, value in [(0, 1), (4, 2), (8, 0), (32, 88), (64, 4)]:
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                payload = bytearray(self.payload)
                struct.pack_into('<I', payload, pos, value)
                F.unpack(payload)

    def test_no_suffix_or_truncation(self):
        for payload in [self.payload[:-1], self.payload+b'xx', bytes(79)]:
            with self.assertRaises(ValueError):
                F.unpack(payload)


def original_service():
    return ('boom_mhn_field_pool DWORD 05246484Dh,1,256,3\n'
            ' DWORD 2,0\n QWORD 0,0,0\n'
            'ALIGN 8\nmhf_exceptions LABEL QWORD\n'
            'mhf_record_classes LABEL BYTE\n BYTE 0,1\n'
            'ALIGN 8\nmhf_descriptors LABEL BYTE\n'
            + ''.join(f' QWORD OFFSET mhf_descriptor{i}\n DWORD 1,257\n' for i in range(3))
            + 'mhf_descriptor0 LABEL WORD\n; MHFR256/1.\n'
            'mhf_service PROC FRAME\n mov rbx,rcx\n lea r13,boom_mhn_field_pool\n'
            ' mov QWORD PTR [rsp+40],0\n ret\nmhf_service ENDP\n')


class Resolver(unittest.TestCase):
    name = 'java/lang/invoke/BoundMethodHandle$Species_LI'

    def test_shared_counts_stay_original(self):
        before = original_service()
        after, proof = F.resolver(before, 6, self.name, 2, 3)
        self.assertTrue(after.startswith(before.split('ALIGN 8')[0]))
        self.assertIn('boom_mhn_named_field_pool DWORD 05246484Dh,1,256,7\n', after)
        self.assertIn(' lea r13,boom_mhn_named_field_pool\n', after)
        self.assertIn(' QWORD 6 DUP(0)\n', after)
        self.assertIn(' BYTE 5 DUP(0)\n', after)
        for old, new in reversed(proof['edits']):
            after = after.replace(new, old, 1)
        self.assertEqual(after, before)

    def test_invalid_old_directory(self):
        for text in (original_service().replace(' BYTE 0,1', ' BYTE 0'),
                     original_service().replace(' lea r13', ' lea r12'),
                     original_service().replace('DWORD 2,0', 'DWORD 1,0')):
            with self.assertRaises(ValueError):
                F.resolver(text, 6, self.name, 2, 3)

    def test_wrong_class_rejected(self):
        with self.assertRaises(ValueError):
            F.resolver(original_service(), 6, self.name + 'I', 2, 3)


if __name__ == '__main__':
    unittest.main()
