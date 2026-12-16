"""Synthetic ThreadLocal classes and Win64 allocation references, without game data."""
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location('test_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('original-thread-local-batch')
L = load('original-thread-local-linked')


class Factories(unittest.TestCase):
    def setUp(self):
        self.members = {3: dict(owner='pkg/Value', name='<init>', descriptor='()V', interface=False),
                        6: dict(owner='pkg/Value', name='reset', descriptor='()V', interface=False)}
        self.raw = SimpleNamespace(cp=[None, None, None, (5,)], class_name=lambda i: 'pkg/Value',
                                   member=self.members.__getitem__)
        self.short = bytes.fromhex('bb0002 59 b70003 b0')
        self.long = bytes.fromhex('bb0002 59 140003 b70005 4c 2b b60006 2b b0')
        self.members[5] = dict(self.members[3], descriptor='(J)V')

    def shape(self, data, handlers=()):
        return B.factory(self.raw, dict(bytes=data, handlers=handlers))

    def test_return_new(self):
        self.assertEqual(self.shape(self.short), dict(allocation='pkg/Value', constructor_PC=4, virtual_PC=None))

    def test_long_argument_and_post_allocation_call(self):
        self.assertEqual(self.shape(self.long), dict(allocation='pkg/Value', constructor_PC=7, virtual_PC=12))

    def test_reject_wrong_constructor_or_extra_operation(self):
        for data in [self.short + b'\x00', self.short[:-1] + b'\xb1', self.short[:6] + b'\x05\xb0']:
            self.assertIsNone(self.shape(data))
        self.assertIsNone(self.shape(self.short, [1]))
        self.members[3]['owner'] = 'pkg/Wrong'
        self.assertIsNone(self.shape(self.short))

    def test_reject_changed_receiver_or_constant(self):
        for pos, byte in [(3, 90), (4, 18), (6, 0), (10, 77), (11, 42), (12, 183), (15, 42)]:
            with self.subTest(pos=pos):
                self.assertIsNone(self.shape(self.long[:pos] + bytes([byte]) + self.long[pos+1:]))
        self.raw.cp[3] = (6,)
        self.assertIsNone(self.shape(self.long))

    def test_reject_changed_action_signature(self):
        for key, value in [('owner', 'pkg/Other'), ('name', '<init>'), ('interface', True), ('descriptor', '()I')]:
            with self.subTest(key=key), patch.dict(self.members[6], {key: value}):
                self.assertIsNone(self.shape(self.long))


class Bridges(unittest.TestCase):
    def setUp(self):
        name = 'pkg/Local'
        self.cls = dict(name=name, id=2, access=0x30, method_ids=[31, 32],
                        origin=dict(loader='vanilla-application', sha256='a' * 64))
        self.alloc = dict(name='pkg/Value', id=3, access=0x21, method_ids=[41],
                          origin=dict(loader='vanilla-application', sha256='b' * 64))
        self.bridge = dict(name='initialValue', descriptor=B.ERASED, access=0x1044)
        self.typed = dict(name='initialValue', descriptor='()Lpkg/Value;', access=0x24)
        self.members = {1: dict(owner=name, name='initialValue', descriptor=self.typed['descriptor'], interface=False),
                        3: dict(owner='pkg/Value', name='<init>', descriptor='()V', interface=False)}
        self.body = bytes.fromhex('2ab60001b0')
        self.raw = SimpleNamespace(name=name, access=0x30, parent=B.BASE, methods=[self.bridge, self.typed],
                                   class_name=lambda i: 'pkg/Value', member=self.members.__getitem__,
                                   code=lambda m: dict(bytes=self.body if m is self.bridge else
                                                      bytes.fromhex('bb000259b70003b0'), handlers=[]))
        ctor = SimpleNamespace(name='pkg/Value', access=0x21, methods=[dict(name='<init>', descriptor='()V', access=1)],
                               code=lambda m: dict(bytes=b'\xb1', handlers=[]))
        self.sources = SimpleNamespace(raw=lambda cls: ctor if cls is self.alloc else self.raw,
            lookup=lambda loader, owner: next((c for c in (self.cls, self.alloc) if c['name'] == owner), None))
        item, _, _ = B.B._method(self.sources, self.alloc, 0, {})
        self.selected = {'41': dict(class_id=3, name='<init>', descriptor='()V', code_sha256=item['Code_SHA256'],
                                    source_sha256='b' * 64)}

    def pair(self):
        return B.pair(self.sources, self.cls, 31, self.selected)

    def test_bridge_and_synchronized_target(self):
        result = self.pair()
        self.assertEqual((result['bridge']['UID'], result['implementation']['UID'], result['constructor']),
                         (31, 32, 41))
        self.assertTrue(result['implementation']['access'] & 0x20)

    def test_do_not_directly_bind_overridable_method(self):
        self.raw.access = self.cls['access'] = 0x20
        self.assertIsNone(self.pair())

    def test_reject_unmarked_or_static_bridge(self):
        for flags in (4, 0x44, 0x1004, 0x104c):
            with self.subTest(flags=flags), patch.dict(self.bridge, access=flags):
                self.assertIsNone(self.pair())

    def test_require_installed_constructor(self):
        self.selected.clear()
        self.assertIsNone(self.pair())

    def test_reject_wrong_base_or_wrong_invocation(self):
        self.raw.parent = 'pkg/Other'
        self.assertIsNone(self.pair())
        self.raw.parent = B.BASE
        self.body = bytes.fromhex('2ab70001b0')
        self.assertIsNone(self.pair())


class AllocationLinks(unittest.TestCase):
    def setUp(self):
        self.symbols = {'boom_class7': 0x800, 'boom_layout7': 0x3800}
        self.calls = [dict(label='boom_class_ensure32', PC=0, call_RVA=0x2100),
                      dict(label='boom_object_new', PC=0, call_RVA=0x2150)]
        self.data = {}
        for call, name, prefix, tail in zip(self.calls, self.symbols, ['488d0d', '488d15'],
                                            ['488b542430', '4c8b442430']):
            pc = call['call_RVA']
            self.data[pc-12] = (bytes.fromhex(prefix) + struct.pack('<i', self.symbols[name] - pc + 5)
                                + bytes.fromhex(tail))
        self.image = SimpleNamespace(at=lambda addr, size: self.data[addr][:size])

    def verify(self):
        L.allocation_references(self.image, self.symbols, self.calls, 7)

    def test_negative_and_positive_displacements(self):
        self.verify()

    def test_reject_layout_from_another_class(self):
        self.symbols['boom_layout7'] += 16
        self.assertRaises(ValueError, self.verify)

    def test_reject_context_or_argument_register_change(self):
        for offset in (2, 7, 11):
            addr = self.calls[1]['call_RVA'] - 12
            body = bytearray(self.data[addr])
            body[offset] ^= 1
            with self.subTest(offset=offset), patch.dict(self.data, {addr: body}), self.assertRaises(ValueError):
                self.verify()

    def test_reject_reversed_helpers(self):
        self.calls.reverse()
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
