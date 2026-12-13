"""Check field identity, packed layout, and relocation of static reference CAS."""
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile


path = Path(__file__).resolve().parents[1] / 'scripts/varhandle-static-reference-cas-assembly.py'
spec = importlib.util.spec_from_file_location('static_cas_assembly', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class FieldMaps(unittest.TestCase):
    def setUp(self):
        uid = 7
        self.family = dict(id=uid)
        owners = {}
        classes = {uid: SimpleNamespace(parent=M.BASE)}
        self.fields, self.rows = [], []
        offsets = iter([40, 8, 16, 24])
        for cid, (owner, fields) in enumerate([
            (M.Q.HANDLE, [('exact', 'Z', 1)]),
            (M.BASE, [('fieldType', 'Ljava/lang/Class;', 8), ('base', M.Q.OBJECT, 8), ('fieldOffset', 'J', 8)])
        ]):
            origin = dict(source_id='jdk:java.base', sha256=str(cid) * 64)
            owners[owner] = dict(id=cid, origin=origin)
            classes[cid] = SimpleNamespace(fields=[])
            for i, (name, desc, width) in enumerate(fields):
                record = dict(name=name, descriptor=desc, access=16, constant_value=None)
                classes[cid].fields.append(record)
                address = 100 + len(self.fields)
                self.fields.append(dict(record, class_id=cid, field_index=i, address_map=address,
                                        storage_bytes=width, class_sha256=origin['sha256'],
                                        reference=desc.startswith('L')))
                self.rows.append(dict(id=address, declaring_class=cid,
                                      rows=[dict(receiver_class=uid, offset=next(offsets))]))
        self.sources = SimpleNamespace(raw=lambda cls: classes[cls['id']], lookup=lambda loader, name: owners[name],
                                       summary=dict(unsafe_fields=dict(index=self.fields),
                                                    runtime_metadata=dict(index=self.rows)))

    def fields_from_source(self):
        def archive(rows):
            buf = BytesIO()
            with zipfile.ZipFile(buf, 'w') as data:
                data.writestr('fields.jsonl', '\n'.join(map(json.dumps, rows)))
            return buf

        with patch.object(M.IO, 'checked', side_effect=archive):
            return M._handle_fields(self.sources, self.family)

    def test_inherited_fields_use_real_address_map_ids(self):
        result = self.fields_from_source()
        self.assertEqual(result['exact']['symbol'], 'boom_field_map100')
        self.assertEqual(result['fieldType']['offset'], 8)
        self.assertEqual(result['fieldOffset']['symbol'], 'boom_field_map103')

    def test_stale_field_digest(self):
        self.fields[0]['class_sha256'] = 'f' * 64
        with self.assertRaises(ValueError):
            self.fields_from_source()

    def test_same_map_for_two_fields(self):
        self.fields[1]['address_map'] = self.fields[0]['address_map']
        with self.assertRaises(ValueError):
            self.fields_from_source()

    def test_wrong_receiver_class(self):
        self.rows[2]['rows'][0]['receiver_class'] += 1
        with self.assertRaises(ValueError):
            self.fields_from_source()

    def test_overlapping_or_unaligned_fields(self):
        for offset in [8, 9, -8]:
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.rows[3]['rows'][0]['offset'] = offset
                self.fields_from_source()

    def test_missing_offset(self):
        self.rows.pop()
        with self.assertRaises(ValueError):
            self.fields_from_source()


class Image(unittest.TestCase):
    def setUp(self):
        pointers = ['pointer' + str(i) for i in range(11)]
        self.model = dict(record='record', site=dict(symbol='call', destination=pointers[6]),
                          pointers=pointers, header=[M.MAGIC, 1, 160, 3, 7, 8, 9, 1], trailer=[10, 183, 182, 1])
        self.symbols = dict(record=128, call=64, **{M.SERVICE: 16})
        self.symbols.update({p: 320 + i * 8 for i, p in enumerate(pointers)})
        self.data = bytearray(512)
        self.image = SimpleNamespace(base=0x140000000, at=lambda rva, length: self.data[rva:rva + length])
        struct.pack_into('<8I11Q4I3Q', self.data, 128, *self.model['header'],
                         *(self.image.base + self.symbols[s] for s in pointers), *self.model['trailer'], 0, 0, 0)
        struct.pack_into('<3siBi', self.data, 64, b'\x4c\x8d\x05', 128 - 71, 0xe9, 16 - 76)

    def test_emitted_call_site(self):
        self.assertIn(' lea r8,record\n jmp ' + M.SERVICE, M.site_source(self.model))
        self.assertIn(M.SERVICE + ' PROC FRAME', M.service_source())
        self.assertEqual(M.verify_linked(self.image, self.symbols, self.model),
                         dict(site_RVA=128, entry_RVA=64, service_RVA=16, callback_RVA=368))

    def test_entry_and_record_mutations(self):
        for offset in [*range(64, 76), *range(128, 288)]:
            self.data[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                M.verify_linked(self.image, self.symbols, self.model)
            self.data[offset] ^= 1

    def test_callback_address_in_another_image(self):
        self.symbols['pointer6'] += 8
        with self.assertRaises(ValueError):
            M.verify_linked(self.image, self.symbols, self.model)


if __name__ == '__main__':
    unittest.main()
