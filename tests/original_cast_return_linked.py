"""Check that a cast returns exactly the reference produced by its preceding call."""
from hashlib import sha256
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load


L = load('original-cast-return-linked')


def u32(n):
    return struct.pack('<I', n)


class CastReturn(unittest.TestCase):
    def setUp(self):
        self.code = bytes.fromhex('b60001 c00002 b0')
        self.method = dict(UID=17, Class=5, name='get', descriptor='()Litem;', declared_slot=0,
                           Class_SHA256=sha256(b'owner').hexdigest(), access=1, max_locals=1, max_stack=1,
                           emitted_PCs=[0, 3, 6], original_handlers=[],
                           Code_hex=self.code.hex(), Code_SHA256=sha256(self.code).hexdigest())
        self.owner = dict(id=5, name='owner', origin=dict(loader='app', sha256=self.method['Class_SHA256']),
                          method_ids=[17])
        self.target = dict(id=9, name='item', origin=dict(loader='app'))
        self.assembly = ''.join(f'boom_m17_body_L{pc}:\n    mov DWORD PTR [rsp+232], {pc}\n'
                                for pc in self.method['emitted_PCs'])
        self.start = 0x1000
        self.symbols = dict(boom_m17_body=self.start)
        self.body = bytearray()
        self.offsets = {}

        def emit(hex_string):
            self.body.extend(bytes.fromhex(hex_string))

        def relative(opcode, name):
            self.offsets[name] = len(self.body)
            emit(opcode)
            address = self.start + 0x1000 + len(self.symbols) * 32
            self.symbols[name] = address
            self.body.extend(u32(address - self.start - len(self.body) - 4))

        def marker(pc):
            emit('c78424')
            self.body.extend(u32(232) + u32(pc))

        def branch(instruction):
            emit(instruction)
            self.body.append(0)
            return len(self.body) - 1

        def land(*offsets):
            for offset in offsets:
                self.body[offset] = len(self.body) - offset - 1

        emit('4881ec')
        self.body.extend(u32(280))
        marker(0)
        self.call = dict(caller=17, PC=0, opcode=182, constant=1, end_PC=3,
                         label='boom_m15', call_RVA=self.start + len(self.body))
        relative('e8', 'boom_m15')
        emit('4c8b542430 41833a00')
        failed = branch('75')
        self.offsets['invoke_failure'] = failed
        emit('48898424 c8000000')
        marker(3)
        emit('488b8c24 c8000000')
        relative('488d15', 'boom_runtime_type_map')
        relative('4c8d05', 'boom_t9')
        emit('4c8b4c2430')
        relative('e8', 'boom_runtime_cast')
        emit('4c8b542430 41833a00')
        ok = branch('74')
        self.offsets['cast_success'] = ok
        emit('41c74204 03000000 41c74208 11000000')
        cast_failed = branch('eb')
        self.offsets['cast_failure'] = cast_failed
        land(ok)
        self.offsets['result'] = len(self.body)
        emit('48898424 c8000000')
        marker(6)
        emit('488b8424 c8000000')
        success = branch('eb')
        land(failed, cast_failed)
        emit('488b4c2430')
        relative('e8', 'boom_exception_materialize')
        emit('33c0')
        land(success)
        emit('48898424 00010000')
        relative('488d0d', 'boom_trace_pool')
        emit('488d9424 d0000000 4c8b442430')
        relative('e8', 'boom_trace_leave')
        self.offsets['reload'] = len(self.body)
        emit('488b8424 00010000 4c8b542430 41ff4a0c')
        exit_jump = branch('eb')
        emit('90')
        land(exit_jump)
        emit('4881c4')
        self.body.extend(u32(280))
        emit('c3')

    def verify(self):
        image = SimpleNamespace(frames=[(self.start, self.start + len(self.body), 0)],
                                virtual_section=lambda *args: dict(flags=0x60000000),
                                at=lambda address, size: bytes(self.body[address - self.start:][:size]))
        raw = SimpleNamespace(name='owner', methods=[dict(name='get', descriptor='()Litem;', access=1)],
                              code=lambda _: dict(bytes=self.code, max_locals=1, max_stack=1, handlers=[]),
                              class_name=lambda index: {2: 'item'}[index])
        with patch.object(L.IR, 'Source', return_value=raw):
            return L.verify(image, self.symbols, self.method, self.assembly, self.call, self.owner,
                            b'owner', self.target)

    def test_whole_reference_reaches_return(self):
        report = self.verify()
        self.assertEqual(report['result_bits'], 64)
        self.assertEqual(report['cast_RVA'], self.start + self.offsets['boom_runtime_cast'])
        self.assertFalse(report['execution_inferred'])

    def test_wrong_receiver_loader_or_cast_class(self):
        self.target['origin']['loader'] = 'other'
        self.assertRaisesRegex(ValueError, 'loader', self.verify)
        self.target['origin']['loader'] = 'app'
        self.target['name'] = 'other'
        self.assertRaisesRegex(ValueError, 'return class', self.verify)

    def test_source_invoke_must_match(self):
        for k in ('caller', 'PC', 'opcode', 'constant', 'end_PC'):
            with self.subTest(key=k), patch.dict(self.call, {k: 999}):
                self.assertRaisesRegex(ValueError, 'invoke', self.verify)

    def test_rejects_wrong_code_or_frame(self):
        with patch.dict(self.method, Code_SHA256='changed'):
            self.assertRaisesRegex(ValueError, 'Code', self.verify)
        with patch.dict(self.method, max_stack=3):
            self.assertRaisesRegex(ValueError, 'declaration', self.verify)

    def test_wrong_relative_reference(self):
        for name in self.symbols.keys() - {'boom_m17_body'}:
            with self.subTest(name=name), patch.dict(self.symbols, {name: self.symbols[name] + 1}):
                self.assertRaisesRegex(ValueError, 'target', self.verify)

    def test_failure_and_success_branches(self):
        for name in ('invoke_failure', 'cast_success', 'cast_failure'):
            with self.subTest(name=name):
                offset = self.offsets[name]
                self.body[offset] += 1
                self.assertRaises(ValueError, self.verify)
                self.body[offset] -= 1

    def test_narrow_result_or_changed_spill(self):
        for name, index in [('result', 0), ('reload', 4)]:
            offset = self.offsets[name] + index
            self.body[offset] ^= 8
            self.assertRaisesRegex(ValueError, 'instruction', self.verify)
            self.body[offset] ^= 8

    def test_call_must_be_inside_invoke(self):
        self.call['call_RVA'] = self.start + self.offsets['boom_runtime_cast']
        self.assertRaisesRegex(ValueError, 'interval', self.verify)
