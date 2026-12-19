"""Check class provenance and object returns using small class files and Win64 byte sequences."""
from hashlib import sha256
from struct import pack
import unittest

from original_static_int_linked import reference_sample
from original_static_lambda import load


R = load('original-reference-return-linked')
VALUE = 'Lpkg/Value;'


def method_class(cid, uid, name, method, target, member, *, field=False, descriptor=VALUE,
                 tag=None, access=None, last=176):
    """Generate a class with one method whose sole operand refers to constant 6."""
    def utf(text):
        return pack('>BH', 1, len(text)) + text.encode('ascii')

    tag = (9 if field else 10) if tag is None else tag
    access = (9 if field else 1) if access is None else access
    locals_count = 0 if field else 1
    typ = '()' + VALUE
    pool = (utf(target) + pack('>BH', 7, 1) + utf(member) + utf(descriptor if field else typ)
            + pack('>BHH', 12, 3, 4) + pack('>BHH', tag, 2, 5) + utf(name)
            + pack('>BH', 7, 7) + utf('java/lang/Object') + pack('>BH', 7, 9)
            + utf(method) + utf(typ) + utf('Code'))
    code = bytes([178 if field else 184, 0, 6, last])
    body = pack('>HHI', 1, locals_count, 4) + code + bytes(4)
    blob = (pack('>IHHH', 0xcafebabe, 0, 52, 14) + pool + pack('>5H', 33, 8, 10, 0, 0)
            + pack('>6HI', 1, access, 11, 12, 1, 13, len(body)) + body + bytes(2))
    digest = sha256(blob).hexdigest()
    cls = dict(id=cid, name=name, access=33, method_ids=[uid], origin=dict(loader='example', sha256=digest))
    row = dict(Class=cid, UID=uid, declared_slot=0, name=method, descriptor=typ, access=access,
               Class_SHA256=digest, Code_SHA256=sha256(code).hexdigest(), Code_hex=code.hex(),
               emitted_PCs=[0, 3], max_stack=1, max_locals=locals_count, original_handlers=[])
    return row, cls, blob


def sample(*, field_type='Lpkg/Holder;', parent='pkg/Value', target='pkg/Reader', name='get', **kw):
    _, classes, blobs, directory = reference_sample(field_type, owner='pkg/Holder', parent=parent)
    caller, classes[1], blobs[1] = method_class(1, 10, 'pkg/Forward', 'read', target, name, **kw)
    getter, classes[2], blobs[2] = method_class(2, 20, 'pkg/Reader', 'get', 'pkg/Holder',
                                              'x', field=True, descriptor=field_type)
    return caller, getter, classes, blobs, directory


class OriginalPair(unittest.TestCase):
    def test_singleton_subclass(self):
        row = R.project(*sample())
        self.assertEqual((row['caller'], row['owner'], row['symbol'], row['root_index']),
                         (20, 7, 'boom_s7_0', 2))

    def test_exact_field_type(self):
        self.assertEqual(R.project(*sample(field_type=VALUE))['descriptor'], VALUE)

    def test_unrelated_field_type(self):
        with self.assertRaises(ValueError):
            R.project(*sample(parent='pkg/Other'))

    def test_static_call_identity(self):
        for change in (dict(target='pkg/Other'), dict(name='other'), dict(tag=11)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                R.project(*sample(**change))

    def test_invalid_caller(self):
        for change in (dict(last=172), dict(access=9), dict(access=33)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                R.project(*sample(**change))

    def test_separate_loader(self):
        args = sample()
        args[2][1]['origin']['loader'] = 'other'
        with self.assertRaises(ValueError):
            R.project(*args)

    def test_original_code_boundaries(self):
        for key, value in [('emitted_PCs', [0, 2, 3]), ('max_locals', 2), ('original_handlers', [{}])]:
            args = sample()
            args[0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                R.project(*args)

    def test_registered_root(self):
        args = sample()
        args[-1]['rows'][0]['root_index'] = 4
        with self.assertRaises(ValueError):
            R.project(*args)


class ReferenceFlow(unittest.TestCase):
    start = 0x5000

    def fixture(self, static=False):
        uid, pc_slot, frame, slot, spill = (20, 224, 264, 192, 248) if static else (10, 232, 280, 200, 256)
        self.method = dict(UID=uid, max_locals=int(not static), emitted_PCs=[0, 3])
        self.symbols = {}
        self.assembly = ''
        self.body = bytearray.fromhex('4881ec') + pack('<I', frame)

        def emit(hexadecimal):
            self.body.extend(bytes.fromhex(hexadecimal))

        def relative(prefix, name):
            emit(prefix)
            address = self.symbols[name] = 0x3000 + 0x100 * len(self.symbols)
            self.body.extend(pack('<i', address - self.start - len(self.body) - 4))

        def marker(pc):
            self.assembly += f'boom_m{uid}_body_L{pc}:\n    mov DWORD PTR [rsp+{pc_slot}], {pc}\n'
            emit('c78424')
            self.body.extend(pack('<II', pc_slot, pc))

        def stack(opcode, offset):
            emit(opcode)
            self.body.extend(pack('<I', offset))

        marker(0)
        if static:
            self.kwargs = dict(field=dict(owner=7, symbol='boom_s7_0'))
            relative('488d0d', 'boom_class7')
            emit('488b542430')
            relative('e8', 'boom_class_ensure32')
            emit('85c0 7417 4c8b542430 41c74204 00000000 41c74208 14000000 eb24')
            relative('488b05', 'boom_s7_0')
        else:
            self.kwargs = dict(target=20)
            emit('488b4c2430 488d542440')
            relative('e8', 'boom_m20')
            emit('4c8b542430 41833a00 751d')
        stack('48898424', slot)
        marker(3)
        stack('488b8424', slot)
        emit('eb0c 488b4c2430')
        relative('e8', 'boom_exception_materialize')
        emit('33c0')
        stack('48898424', spill)
        relative('488d0d', 'boom_trace_pool')
        stack('488d9424', pc_slot - 24)
        emit('4c8b442430')
        relative('e8', 'boom_trace_leave')
        stack('488b8424', spill)
        emit('4c8b542430 41ff4a0c eb1e')
        self.body.extend(bytes(30))
        stack('4881c4', frame)
        emit('c3')

    def flow(self):
        return R._flow(bytes(self.body), self.start, self.symbols, self.method, self.assembly, **self.kwargs)

    def test_aligned_frames(self):
        for static in [False, True]:
            self.fixture(static)
            row = self.flow()
            self.assertEqual(row['result_bits'], 64)
            self.assertTrue(row['producer_RVA'] < row['return_RVA'] < row['throw_RVA'])
            self.assertEqual(row['epilogue_RVA'], self.start + len(self.body) - 8)

    def test_relocations(self):
        for static in [False, True]:
            self.fixture(static)
            for name in self.symbols:
                self.symbols[name] += 1
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.flow()
                self.symbols[name] -= 1

    def test_throw_and_return_branches(self):
        for op in ['751d', 'eb24', '7417', 'eb0c', 'eb1e']:
            self.fixture(static=op in ('eb24', '7417'))
            self.body[self.body.index(bytes.fromhex(op)) + 1] -= 1
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.flow()

    def test_reference_width(self):
        for op in ['48898424', '488b8424', '488b05']:
            self.fixture(static=True)
            self.body[self.body.rindex(bytes.fromhex(op))] = 0x40
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.flow()

    def test_win64_frame(self):
        for offset in (3, -5, -1):
            self.fixture()
            self.body[offset] ^= 8
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.flow()

    def test_wrong_spill(self):
        self.fixture()
        self.body[self.body.rindex(bytes.fromhex('488b8424')) + 4] += 8
        with self.assertRaises(ValueError):
            self.flow()

    def test_missing_return_marker(self):
        self.fixture()
        self.assembly = self.assembly.split('boom_m10_body_L3:')[0]
        with self.assertRaises(ValueError):
            self.flow()


if __name__ == '__main__':
    unittest.main()
