"""Portable checks for the constructor's newarray and putfield path."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'array_fields', Path(__file__).resolve().parents[1] / 'scripts/original-array-field-linked.py')
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


class ArrayField(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.field = dict(name='values', descriptor='[S', access=1)
        self.member = dict(owner='Example', name='values', descriptor='[S')
        self.raw = SimpleNamespace(name='Example', fields=[self.field],
                                   methods=[dict(name='<init>', descriptor='(LObject;)V', access=1)],
                                   code=lambda _: dict(bytes=self.code, max_stack=2, max_locals=2),
                                   member=lambda cp: self.member if cp == 2 else {})
        self.method = dict(UID=80, Class=12, Class_SHA256='a' * 64, declared_slot=0, max_stack=2, max_locals=2,
                           **self.raw.methods[0])
        self.set_code('2a2bb700012a06bc09b50002b1')
        field = dict(member=dict(self.field, owner=12, index=0), offset=16, reference=True, storage_bytes=8)
        candidate = {'class': 12, 'fields': [field], 'payload_bytes': 24, 'reference_prefix': 3}
        self.layout = dict(class_id=12, name='Example', source_sha256='a' * 64, candidate=candidate, diagnostic=None)
        self.maps = [dict(id=5, declaring_class=12, declaring_field=0, storage_bytes=8, reference=True,
                          rows=[dict(receiver_class=12, offset=16), dict(receiver_class=13, offset=24)])]
        self.sites = self.plan()
        self.symbols = {'boom_m80_body': 4096, 'boom_array_new': 8192, 'boom_field_map5': 8208,
                        'boom_batch_field_record5': 12288, 'boom_runtime_type_map': 14000,
                        'boom_field_address': 8300, 'boom_heap_ptr': 15000}
        self.record = bytearray(struct.pack('<6IQ4I', 0x464d4150, 1, 2, 8, 1, 0, self.base+12320, 12, 16, 13, 24))
        self.thunk = bytearray(b'\x4c\x8d\x05' + struct.pack('<i', 12288-8208-7)
                               + b'\x4c\x8d\x0d' + struct.pack('<i', 14000-8208-14)
                               + b'\xe9' + struct.pack('<i', 8300-8208-19))
        self.body = bytearray()
        marker = lambda pc: b'\xc7\x84\x24' + struct.pack('<II', 248, pc)
        self.body += marker(5) + bytes.fromhex('488b8424c0000000 48898424d0000000')
        self.body += marker(6) + bytes.fromhex('48c7c003000000 48898424d8000000')
        self.body += marker(7) + b'\x48\x8b\x0d'
        self.relative(15000)
        self.body += bytes.fromhex('8b9424d8000000 41b809000000 4c8b4c2430 e8')
        self.relative(8192)
        self.body += bytes.fromhex('48898424d8000000')
        self.body += marker(9) + bytes.fromhex('488b8c24d0000000 488b542430 e8')
        self.relative(8208)
        self.body += bytes.fromhex('4c8bd8 488b8424d8000000 498903') + marker(12)
        self.owner = dict(runtime_functions=[(4096, 4096 + len(self.body), 0)])
        self.data_flags = 0x40000000

    def set_code(self, text):
        self.code = bytes.fromhex(text)
        self.method.update(Code_hex=text, Code_SHA256=sha256(self.code).hexdigest(),
                           emitted_PCs=[r['pc'] for r in A.IR.stream(self.code)])

    def relative(self, target):
        self.body += struct.pack('<i', target - 4096 - len(self.body) - 4)

    def at(self, offset, length):
        block = {4096: self.body, 8208: self.thunk, 12288: self.record}[offset]
        self.assertEqual(len(block), length)
        return bytes(block)

    def virtual_section(self, offset, _):
        return dict(flags=self.data_flags if offset == 12288 else 0x60000000)

    def plan(self):
        return A.plan(self.method, self.raw, self.layout, self.maps)

    def verify(self):
        return A.verify(self, self.symbols, self.owner, self.sites)

    def test_array_and_store_use_the_original_receiver(self):
        row, = self.verify()
        self.assertEqual((row['length'], row['kind'], row['offset']), (3, 9, 16))
        self.assertEqual((row['allocation']['PC'], row['store']['PC']), (7, 9))

    def test_signed_length_and_primitive_descriptor(self):
        for length, value in [('03', 0), ('1009', 9), ('11012c', 300)]:
            self.set_code('2a2bb700012a' + length + 'bc09b50002b1')
            self.assertEqual(self.plan()[0]['length'], value)
        for fragment in ['2a02bc09', '2a10ffbc09', '2a11ffffbc09', '2a06bc0a', '2b06bc09']:
            self.set_code('2a2bb70001' + fragment + 'b50002b1')
            self.assertRaises(ValueError, self.plan)

    def test_reject_layout_or_declaring_class_changes(self):
        for obj, key, value in [(self.method, 'Code_SHA256', '0'*64), (self.method, 'max_stack', 3),
                                (self.member, 'owner', 'Other'), (self.field, 'access', 9),
                                (self.layout['candidate'], 'reference_prefix', 2),
                                (self.maps[0], 'reference', False), (self.maps[0]['rows'][0], 'offset', 8),
                                (self.maps[0]['rows'][1], 'receiver_class', 12)]:
            old = obj[key]
            obj[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.plan()
            obj[key] = old
        self.maps.append(deepcopy(self.maps[0]))
        self.assertRaises(ValueError, self.plan)

    def test_reject_wrong_machine_arguments_and_store(self):
        for text in ['48c7c003', '488b0d', '41b809', '8b9424d8', '488b8c24d0', '498903']:
            part = bytes.fromhex(text)
            pos = self.body.index(part) + len(part) - 1
            self.body[pos] ^= 1
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.verify()
            self.body[pos] ^= 1

    def test_verify_the_entire_field_map_including_subtypes(self):
        for block, index in [(self.thunk, 3), (self.thunk, 10), (self.thunk, 15),
                             (self.record, 16), (self.record, 24), (self.record, 44)]:
            block[index] ^= 1
            self.assertRaises(ValueError, self.verify)
            block[index] ^= 1
        self.data_flags |= 0x80000000
        self.assertRaises(ValueError, self.verify)
