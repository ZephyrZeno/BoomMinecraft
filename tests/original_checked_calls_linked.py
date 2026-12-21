"""Check repeated method and type references against a complete Win64 PC trace."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'checked_calls', Path(__file__).resolve().parents[1] / 'scripts/original-checked-calls-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class CheckedCalls(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('2a c00006 b80007 c00006 b80007 b0')
        digest = sha256(code).hexdigest()
        pcs = [0, 1, 4, 7, 10, 13]
        self.method = dict(UID=5, Class=2, declared_slot=0, Class_SHA256='source', Code_hex=code.hex(),
                           Code_SHA256=digest, emitted_PCs=pcs)
        desc = '(Ljava/lang/Object;)Ljava/lang/Object;'
        self.current = dict(selected_methods={'5': dict(name='read', descriptor=desc, class_id=2,
                                                       source_sha256='source', code_sha256=digest)})
        cls = dict(id=2, name='j/Caller', access=1, method_ids=[5], origin=dict(loader='bootstrap', sha256='source'))
        member = dict(owner='j/Checks', name='check', descriptor=desc, interface=False)
        raw = SimpleNamespace(name='j/Caller', access=1, methods=[dict(name='read', descriptor=desc, access=9)],
                              code=lambda _: dict(bytes=code), class_name={6: 'j/A'}.__getitem__,
                              member={7: member}.__getitem__)
        target = dict(name='j/A', id=3, origin=dict(sha256='type'))
        self.sources = SimpleNamespace(classes={2: cls}, raw=lambda _: raw,
                                       lookup=lambda loader, name: target if name == 'j/A' else None)
        self.calls = [dict(caller=5, PC=pc, end_PC=pc + 3, opcode=184, constant=7, member=member.copy(),
                           target=9, kind='selected', label='boom_m9') for pc in (4, 10)]
        self.symbols = dict(boom_m5_body=256, boom_runtime_type_map=32, boom_t3=608,
                            boom_runtime_cast=176, boom_m9=980)
        self.data = bytearray()
        self.assembly = ''
        self.locations = {}

        def relative(op, destination):
            end = 256 + len(self.data) + len(op) + 4
            self.data.extend(op + struct.pack('<i', self.symbols[destination] - end))

        for pc in pcs:
            self.assembly += f'boom_m5_body_L{pc}:\n    mov DWORD PTR [rsp+48], {pc}\n'
            self.data.extend(b'\xc7\x44\x24\x30' + struct.pack('<I', pc))
            self.locations[pc] = len(self.data)
            if pc in (1, 7):
                relative(b'\x48\x8d\x15', 'boom_runtime_type_map')
                relative(b'\x4c\x8d\x05', 'boom_t3')
                self.data.extend(b'\x4c\x8b\x4c\x24\x30')
                relative(b'\xe8', 'boom_runtime_cast')
            if pc in (4, 10):
                relative(b'\xe8', 'boom_m9')
        self.image = SimpleNamespace(at=lambda at, size: bytes(self.data[at - 256:at - 256 + size]),
                                     virtual_section=lambda *_: dict(flags=0x20000000))
        self.frames = dict(runtime_functions=[(256, 256 + len(self.data), 0)])

    def check(self):
        casts = M.prepare(self.sources, self.current, [self.method], self.calls)
        return M.verify(self.image, self.symbols, self.frames, [self.method], self.assembly, self.calls, casts)

    def test_interleaved_repeated_targets(self):
        self.calls.reverse()
        steps = self.check()
        self.assertEqual([s['PC'] for s in steps], [1, 4, 7, 10])
        self.assertEqual([s['adapter_RVA'] for s in steps], [176, 980, 176, 980])
        self.assertEqual([s['type_RVA'] for s in steps[::2]], [608, 608])
        self.assertEqual(len({s['call_RVA'] for s in steps}), 4)

    def test_missing_or_duplicate_call(self):
        second = self.calls.pop()
        self.assertRaises(ValueError, self.check)
        self.calls.extend([second, second.copy()])
        self.assertRaises(ValueError, self.check)

    def test_unrelated_method_or_position(self):
        for change in (dict(caller=6), dict(PC=9), dict(end_PC=12), dict(PC=7)):
            with patch.dict(self.calls[-1], change):
                self.assertRaises(ValueError, self.check)

    def test_mismatched_opcode_constant_and_member(self):
        for change in (dict(opcode=182), dict(constant=6), dict(member={}), dict(target=10), dict(kind='native')):
            with patch.dict(self.calls[-1], change):
                self.assertRaises(ValueError, self.check)

    def test_broken_second_null_check(self):
        self.data[self.locations[10] + 1] ^= 1
        self.assertRaises(ValueError, self.check)

    def test_wrong_second_cast_type_address(self):
        self.data[self.locations[7] + 10] ^= 1
        self.assertRaises(ValueError, self.check)

    def test_wrong_assembly_slot(self):
        self.assembly = self.assembly.replace('rsp+48', 'rsp+52', 1)
        self.assertRaises(ValueError, self.check)

    def test_duplicate_source_method(self):
        self.assertRaises(ValueError, M.prepare, self.sources, self.current, [self.method] * 2, self.calls)


if __name__ == '__main__':
    unittest.main()
