"""Supplier getters sharing a constant pool entry must retain distinct fields and casts."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest

spec = importlib.util.spec_from_file_location(
    'getter', Path(__file__).resolve().parents[1] / 'scripts' / 'original-supplier-getter-source.py')
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)


class Source:
    name = 'p/Host'
    fields = [dict(name=n, access=18, descriptor='Ljava/util/function/Supplier;') for n in ('cpu', 'memory')]
    methods = [dict(access=1, name='get' + t, descriptor='()Lp/' + t + ';', index=i)
               for i, t in enumerate(('CPU', 'Memory'))]

    def code(self, method):
        index = method['index']
        return dict(bytes=bytes([42, 180, 0, 1 + index, 185, 0, 3, 1, 0, 192, 0, 4 + index, 176]), handlers=[])

    def member(self, cp):
        if cp == 3:
            return dict(owner='java/util/function/Supplier', name='get', descriptor='()Ljava/lang/Object;',
                        interface=True)
        field = self.fields[cp - 1]
        return dict(owner=self.name, name=field['name'], descriptor=field['descriptor'])

    def class_name(self, cp):
        return {4: 'p/CPU', 5: 'p/Memory'}[cp]


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(512)
        for i in range(2):
            at = 256 + i * 48
            struct.pack_into('<Q', self.data, 80 + i * 8, self.base + at)
            struct.pack_into('<6IQ4I', self.data, at, 0x464d4150, 1, 2, 8, 1, 0, self.base + at + 32,
                             11, i * 8, 13, i * 8)

    def virtual_section(self, at, size):
        if not 0 < at <= len(self.data) - size:
            raise ValueError('Outside test image')
        return dict(flags=0x40000000)

    def at(self, at, size):
        return self.data[at:at + size]


class GetterTests(unittest.TestCase):
    def setUp(self):
        self.source = Source()
        self.owner = dict(id=11, name=self.source.name, method_ids=[40, 41])
        self.site = dict(opcode=185, constant=3, caller_class=11, class_sha256='source', caller_methods=[40, 41],
                         label='boom_batch_call_11_3_185', descriptor='()Ljava/lang/Object;', table=99,
                         dispatch=dict(interface=True), diagnostic=None)
        self.records, self.fields, self.types = [], [], []
        self.assembly = ''
        for i, m in enumerate(self.source.methods):
            raw = self.source.code(m)['bytes']
            self.records.append(dict(UID=40 + i, Class=11, declared_slot=i, name=m['name'], descriptor=m['descriptor'],
                                     Code_hex=raw.hex(), Code_SHA256=sha256(raw).hexdigest(), Class_SHA256='source',
                                     emitted_PCs=[0, 1, 4, 9, 12]))
            self.fields.append(dict(id=2 + i, declaring_class=11, declaring_field=i, reference=True, storage_bytes=8,
                                    rows=[dict(receiver_class=r, offset=8 * i) for r in (11, 13)]))
            self.types.append(dict(id=50 + i, name=self.source.class_name(4 + i)))
            name = f'boom_m{40 + i}_body'
            self.assembly += (f'{name} PROC FRAME\n call boom_field_map{2 + i}\n call boom_batch_call_11_3_185\n'
                              f' lea r8, boom_t{50 + i}\n call boom_runtime_cast\n{name} ENDP\n')
        self.symbols = dict(boom_batch_field_records=64)

    def plan(self, i=0):
        getter = G.original(self.source, self.owner, self.records[i], self.site)
        return G.bind(getter, self.fields, self.types, self.assembly)

    def test_shared_site_and_distinct_inherited_fields(self):
        first, second = self.plan(), self.plan(1)
        self.assertEqual(first['label'], second['label'])
        self.assertEqual((first['field'], second['field']), ('cpu', 'memory'))
        for i, plan in enumerate([first, second]):
            self.assertEqual(G.verify_linked(Image(), self.symbols, plan),
                             dict(uid=40 + i, slot=80 + 8 * i, record=256 + 48 * i, receivers=2))

    def test_wrong_owner_site_or_source(self):
        for key, value in [('caller_methods', [41]), ('caller_class', 12), ('class_sha256', 'stale'),
                           ('constant', 2), ('diagnostic', 7), ('opcode', 182)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                G.original(self.source, self.owner, self.records[0], dict(self.site, **{key: value}))
        self.records[0]['Code_SHA256'] = self.records[1]['Code_SHA256']
        with self.assertRaises(ValueError):
            self.plan()

    def test_swapped_body_operands(self):
        before = self.assembly
        for a, b in [('field_map2', 'field_map3'), ('boom_t50', 'boom_t51'), ('11_3_185', '11_7_185'),
                     ('call boom_runtime_cast', '')]:
            self.assembly = before.replace(a, b, 1)
            with self.subTest(a=a), self.assertRaises(ValueError):
                self.plan()

    def test_ambiguous_types_and_fields(self):
        self.types.append(dict(self.types[0], id=61))
        with self.assertRaises(ValueError):
            self.plan()
        self.types.pop()
        self.fields.append(deepcopy(self.fields[0]))
        with self.assertRaises(ValueError):
            self.plan()

    def test_invalid_receiver_offsets(self):
        for row in [dict(receiver_class=11, offset=0), dict(receiver_class=12, offset=4)]:
            self.fields[0]['rows'][1] = row
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.plan()

    def test_field_directory_header_and_inherited_row_corruption(self):
        for at in [80, 256, 264, 268, 272, 280, 288, 292, 296, 300]:
            image = Image()
            image.data[at] ^= 1
            with self.subTest(at=at), self.assertRaises(ValueError):
                G.verify_linked(image, self.symbols, self.plan())


if __name__ == '__main__':
    unittest.main()
