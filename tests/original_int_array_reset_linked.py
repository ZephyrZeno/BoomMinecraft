"""Check source and linked operands for fixed-size int[] resets."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'reset', Path(__file__).resolve().parents[1] / 'scripts/original-int-array-reset-linked.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class Reset(unittest.TestCase):
    def setUp(self):
        self.code = bytes.fromhex('2a b40001 03 1202 4f b1')
        decl = dict(name='clear', descriptor='()V', access=1)
        self.method = dict(decl, UID=7, Class=4, declared_slot=0, Class_SHA256='a' * 64,
                           Code_SHA256=sha256(self.code).hexdigest(), Code_hex=self.code.hex(),
                           emitted_PCs=[0, 1, 4, 5, 7, 8], max_stack=3, max_locals=1, original_handlers=[])
        field = dict(name='values', descriptor='[I', access=2)
        member = dict(owner='Buffer', name='values', descriptor='[I')
        self.raw = SimpleNamespace(name='Buffer', methods=[decl], fields=[field],
                                   member={1: member}.get, symbol={2: {'Int': -3}}.get,
                                   code=lambda _: dict(bytes=self.code))
        packed = dict(member=dict(field, owner=4, index=0), reference=True, offset=0, storage_bytes=8)
        self.maps = [dict(id=6, declaring_class=4, declaring_field=0, storage_bytes=8,
                          reference=True, rows=[dict(receiver_class=4, offset=0)])]
        self.layout = dict(name='Buffer', class_id=4, source_sha256='a' * 64, diagnostic=None,
                           candidate={'class': 4, 'reference_prefix': 1, 'payload_bytes': 8, 'fields': [packed]})
        self.alloc = dict(kind=10, length=1, field=member, offset=0, map_id=6)

    def plan(self):
        return R.project(self.method, self.raw, self.layout, self.maps, self.alloc)

    def test_source_constant(self):
        plan = self.plan()
        self.assertEqual([s['bits'] for s in plan['stores']], [0xfffffffd])
        self.assertEqual([s['PC'] for s in plan['calls']], [1, 7])

    def test_other_array(self):
        for key, value in [('kind', 11), ('length', 2), ('map_id', 9), ('offset', 8)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                R.project(self.method, self.raw, self.layout, self.maps, dict(self.alloc, **{key: value}))

    def test_wrong_index_or_store(self):
        for code in (self.code.replace(b'\x03', b'\x04'), self.code.replace(b'\x4f', b'\x50')):
            self.code = code
            self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
            with self.assertRaises(ValueError):
                self.plan()

    def test_not_an_integer(self):
        self.raw.symbol = lambda _: {'FloatBits': 0}
        with self.assertRaises(ValueError):
            self.plan()

    def linked(self, replace=None):
        start = 0x1000
        symbols = dict(boom_m7_body=start, boom_field_map6=0x2000, boom_array_store=0x3000)
        code = bytearray()
        assembly = []
        def mark(pc, body):
            assembly.append(f'boom_m7_body_L{pc}:\n mov DWORD PTR [rsp+248], {pc}\n')
            code.extend(bytes.fromhex('c78424 f8000000') + struct.pack('<I', pc) + bytes.fromhex(body))
        def call(dest):
            code.extend(b'\xe8' + struct.pack('<i', dest - (start + len(code) + 5)))
        mark(0, '488b8424 c0000000 48898424 c8000000')
        mark(1, '488b8c24 c8000000 488b542430')
        call(0x2000)
        code.extend(bytes.fromhex('488b00 48898424 c8000000'))
        mark(4, '48c7c0 00000000 48898424 d0000000')
        mark(5, '48b8 fdffffff00000000 48898424 d8000000')
        mark(7, '488b8c24 c8000000 8b9424 d0000000 4c8b8424 d8000000 41b9 0a000000 488b442430 4889442420')
        call(0x3000)
        mark(8, 'c3')
        if replace:
            old, new = map(bytes.fromhex, replace)
            self.assertEqual(code.count(old), 1)
            code = code.replace(old, new)
        image = SimpleNamespace(virtual_section=lambda *_: {'flags': 0x60000000},
                                at=lambda rva, size: bytes(code[rva-start:rva-start+size]))
        return R.verify(image, symbols, {'runtime_functions': [(start, start + len(code), 0)]},
                        self.method, ''.join(assembly), self.plan())

    def test_linked(self):
        self.assertEqual(self.linked()['stores'], 1)

    def test_negative_operand_must_be_zero_extended(self):
        with self.assertRaises(ValueError):
            self.linked(('fdffffff00000000', 'fdffffffffffffff'))

    def test_moved_slots_or_wrong_array_type(self):
        for pair in [('41b90a000000', '41b90b000000'), ('4c8b8424d8', '4c8b8424d0'),
                     ('488b8424c0', '488b8424c8'), ('4889442420', '4889442428')]:
            with self.subTest(pair=pair), self.assertRaises(ValueError):
                self.linked(pair)


if __name__ == '__main__':
    unittest.main()
