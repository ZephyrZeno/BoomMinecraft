"""Exercise array calls without registering fictitious Class files for descriptors."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = spec_from_file_location('array_copy', Path(__file__).resolve().parents[1] /
                               'scripts/original-array-clone-linked.py')
X = module_from_spec(spec)
spec.loader.exec_module(X)


class CloneCalls(unittest.TestCase):
    def setUp(self):
        origin = dict(loader='vanilla-application', sha256='f' * 64)
        cls = dict(id=7, name='app/Copy', access=1, origin=origin, method_ids=[42])
        self.code = bytes.fromhex('2a b60003 57 2a b60003 b0')
        decl = dict(name='copies', descriptor='([I)Ljava/lang/Object;', access=9)
        self.member = dict(owner='[I', name='clone', descriptor='()Ljava/lang/Object;', interface=False)
        raw = SimpleNamespace(name=cls['name'], access=1, methods=[decl], member=lambda _: self.member,
                              code=lambda _: dict(bytes=self.code))
        self.src = SimpleNamespace(classes={7: cls}, raw=lambda _: raw,
                                   lookup=lambda loader, name: cls if name == cls['name'] else None,
                                   types={}, type_names={})
        self.add(1, 'I', 'bootstrap', 0, None)
        self.add(2, '[I', 'bootstrap', 3, 1)
        self.add(3, '[[I', 'bootstrap', 3, 2)
        self.add(7, cls['name'], origin['loader'], 1, None, origin['sha256'])
        self.add(8, '[Lapp/Copy;', origin['loader'], 3, 7)
        self.caller = dict(ClassID=7, origin=origin)
        self.label = 'boom_batch_call_7_3_182'
        site = dict(label=self.label, caller_class=7, constant=3, opcode=182, array_type=2,
                    descriptor=self.member['descriptor'])
        self.contracts = {self.label: dict(site, class_sha256=origin['sha256'], caller_methods=[42])}
        self.method = dict(decl, UID=42, Class=7, declared_slot=0, Class_SHA256=origin['sha256'],
                           Code_hex=self.code.hex(), Code_SHA256=sha256(self.code).hexdigest(),
                           emitted_PCs=[0, 1, 4, 5, 6, 9],
                           bindings=[dict(site, caller_method=42, kind='array_clone') for _ in range(2)])

    def add(self, ident, name, loader, kind, parent, digest=None):
        row = dict(id=ident, name=name, defining_loader=loader, kind=kind,
                   parent_component=parent, source_sha256=digest)
        self.src.types[ident] = self.src.type_names[loader, name] = row

    def resolve(self, owner, opcode=182):
        self.member['owner'] = owner
        op = dict(pc=1, opcode=opcode, operand={'Constant': 3})
        return X.BATCH._resolve(self.src, {}, self.caller, self.src.raw(None), op)

    def test_multi_dimension_primitive(self):
        edge, target = self.resolve('[[I')
        self.assertEqual((edge['kind'], edge['array_type'], edge['label']), ('array-clone', 3, self.label))
        self.assertIsNone(target)

    def test_reference_uses_defining_loader(self):
        self.add(9, '[Lapp/Copy;', 'bootstrap', 3, 7)
        self.assertEqual(self.resolve('[Lapp/Copy;')[0]['array_type'], 8)
        self.src.types[7]['source_sha256'] = 'x' * 64
        self.assertEqual(self.resolve('[Lapp/Copy;')[0]['kind'], 'unresolved-owner')

    def test_inconsistent_component(self):
        self.src.types[2]['parent_component'] = 7
        self.assertEqual(self.resolve('[[I')[0]['kind'], 'unresolved-owner')

    def test_missing_or_invalid_descriptor(self):
        for owner in ('[', '[V', '[II', '[L;', '[Lapp.Copy;', '[Lunknown;', '[' * 256 + 'I'):
            with self.subTest(owner=owner):
                self.assertEqual(self.resolve(owner)[0]['kind'], 'unresolved-owner')

    def test_missing_type_inventory(self):
        del self.src.type_names
        self.assertEqual(self.resolve('[I')[0]['kind'], 'unresolved-owner')

    def test_wrong_invocation(self):
        for change in (dict(interface=True), dict(descriptor='()[I'), dict(name='other')):
            with self.subTest(change=change):
                old = self.member
                self.member = dict(old, **change)
                self.assertEqual(self.resolve('[I')[0]['kind'], 'unresolved-owner')
                self.member = old
        self.assertEqual(self.resolve('[I', 184)[0]['kind'], 'unresolved-owner')

    def test_repeated_adapter(self):
        calls = X.project(self.src, self.method, self.contracts)
        self.assertEqual([(c['PC'], c['end_PC'], c['array_type']) for c in calls], [(1, 4, 2), (6, 9, 2)])
        self.method['bindings'].pop()
        with self.assertRaises(ValueError):
            X.project(self.src, self.method, self.contracts)

    def test_contract_type_disagrees_with_source(self):
        self.contracts[self.label]['array_type'] = 3
        with self.assertRaises(ValueError):
            X.project(self.src, self.method, self.contracts)

    def adapter(self, redirect=0, writable=False):
        symbols = {self.label: 100, 'boom_t2': 200, 'boom_array_clone': 300}
        code = (b'\x4c\x8d\x05' + struct.pack('<i', 400 - 107)
                + b'\x4c\x8d\x0d' + struct.pack('<i', 200 - 114)
                + b'\xe9' + struct.pack('<i', 300 + redirect - 119))
        blocks = {100: code, 200: struct.pack('<4I', 0x54595045, 1, 3, 0)}
        image = SimpleNamespace(at=lambda pos, count: blocks[pos][:count],
                                virtual_section=lambda pos, _: dict(flags=0x40000000 if pos == 200
                                    else 0xe0000000 if writable else 0x60000000))
        return X._adapter(image, symbols, dict(label=self.label, array_type=2), 400)

    def test_linked_target(self):
        self.assertEqual(self.adapter(), dict(type_RVA=200, runtime_RVA=300))

    def test_wrong_jump_or_writable_code(self):
        with self.assertRaises(ValueError):
            self.adapter(redirect=1)
        with self.assertRaises(ValueError):
            self.adapter(writable=True)


if __name__ == '__main__':
    unittest.main()
