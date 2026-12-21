"""Covariant interface bridges must preserve the receiver, dispatch and reference result."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = spec_from_file_location('interface_return', Path(__file__).resolve().parents[1] / 'scripts/original-interface-return-bridge.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Bridges(unittest.TestCase):
    def setUp(self):
        bridge = dict(access=0x1041, name='values', descriptor='()LWide;')
        self.target = dict(access=1, name='values', descriptor='()LNarrow;')
        self.member = dict(owner='I', interface=True, name='values', descriptor='()LNarrow;')
        code = bytes.fromhex('2ab900070100b0')
        self.code = dict(handlers=[], max_stack=1, max_locals=1, bytes=code)
        self.method = dict(bridge, UID=12, Class=0, declared_slot=1, Class_SHA256='class', emitted_PCs=[0, 1, 6],
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), max_stack=1,
                           max_locals=1, original_handlers=[])
        self.raw = SimpleNamespace(name='I', methods=[self.target, bridge], code=lambda decl: self.code,
                                   member=lambda cp: self.member if cp == 7 else None)
        self.owner = dict(id=0, name='I', origin=dict(sha256='class', loader='app'), method_ids=[11, 12])
        self.sources = SimpleNamespace(classes=[self.owner], raw=lambda cls: self.raw,
                                       assignable=lambda loader, a, b: (loader, a, b) == ('app', 'LNarrow;', 'LWide;'))
        self.call = dict(PC=1, end_PC=6, opcode=185, constant=7, caller=12, label='boom_batch_call_0_7_185',
                         kind='interface-dispatch', member=self.member.copy())
        self.site = dict(label=self.call['label'], caller_class=0, caller_methods=[12], class_sha256='class',
                         constant=7, opcode=185, table=5, resolved_method=11, descriptor='()LNarrow;', diagnostic=None,
                         dispatch=dict(symbolic_owner=0, receiver_constraint=0, resolved_owner=0,
                                       resolved_index=0, interface=True))
        self.table = dict(id=5, resolved_method=11, interface=True, diagnostic=None)

    def project(self):
        return M.project(self.sources, self.method, self.call, self.site, self.table)

    def test_resolution(self):
        row = self.project()
        self.assertEqual((row['resolved_method'], row['declared_return'], row['return_type']),
                         (11, 'LNarrow;', 'LWide;'))
        self.assertFalse(row['execution_inferred'])

    def test_wrong_class_loader(self):
        self.owner['origin']['loader'] = 'other'
        self.assertRaises(ValueError, self.project)

    def test_method_missing_bridge_flag(self):
        self.method['access'] = self.raw.methods[1]['access'] = 0x1001
        self.assertRaises(ValueError, self.project)

    def test_unrelated_descriptor(self):
        self.call['member']['descriptor'] = '()LWrong;'
        self.assertRaises(ValueError, self.project)

    def test_different_constraint(self):
        self.site['dispatch']['receiver_constraint'] = 1
        self.assertRaises(ValueError, self.project)

    def test_unrelated_slot(self):
        self.site['dispatch']['resolved_index'] = 1
        self.assertRaises(ValueError, self.project)

    def test_static_target(self):
        self.target['access'] |= 8
        self.assertRaises(ValueError, self.project)

    def test_invoke_argument_count(self):
        code = bytes.fromhex('2ab900070200b0')
        self.code['bytes'] = code
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.assertRaises(ValueError, self.project)

    def test_table_target_changed(self):
        self.table['resolved_method'] = 12
        self.assertRaises(ValueError, self.project)

    def test_changed_code_hash(self):
        self.method['Code_SHA256'] = 'other'
        self.assertRaises(ValueError, self.project)

    def linked(self, change=None):
        data, source = bytearray(), []
        symbols = dict(boom_m12_body=100, boom_batch_call_0_7_185=500, boom_exception_materialize=700)

        def pc(i):
            source.append(f'boom_m12_body_L{i}:\n    mov DWORD PTR [rsp+232], {i}\n')
            data.extend(bytes.fromhex('c78424 e8000000') + struct.pack('<I', i))

        def rel(dst):
            data.extend(b'\xe8' + struct.pack('<i', dst - 105 - len(data)))

        pc(0)
        data.extend(bytes.fromhex('488b8424 c0000000 48898424 c8000000'))
        pc(1)
        data.extend(bytes.fromhex('4c8b542430 41c74204 01000000 41c74208 0c000000 4883bc24 c8000000 00 751e'))
        data.extend(bytes.fromhex('4c8b542430 41c702 04000000 41c74204 01000000 41c74208 0c000000 eb00'))
        null = len(data) - 1
        data.extend(bytes.fromhex('488b8424 c8000000 4889442440 488b4c2430 488d542440'))
        rel(500)
        data.extend(bytes.fromhex('4c8b542430 41833a00 7500'))
        fault = len(data) - 1
        data.extend(bytes.fromhex('48898424 c8000000'))
        pc(6)
        data.extend(bytes.fromhex('488b8424 c8000000 eb0c'))
        for branch in (null, fault):
            data[branch] = len(data) - branch - 1
        data.extend(bytes.fromhex('488b4c2430'))
        rel(700)
        data.extend(bytes.fromhex('33c0 48898424 00010000'))
        if change:
            data[dict(receiver=15, null=null, exception=fault, result=-16, throw=-10, spill=-3)[change]] ^= 1
        image = SimpleNamespace(at=lambda rva, size: bytes(data[rva - 100:rva - 100 + size]),
                                virtual_section=lambda rva, size: dict(flags=0x20000000))
        material = dict(runtime_functions=[(100, 100 + len(data), 0)])
        return M.verify(image, symbols, material, self.method, ''.join(source), self.project())

    def test_linked_reference_result(self):
        result = self.linked()
        self.assertTrue(result['verified'])
        self.assertFalse(result['execution_inferred'])
        self.assertLess(result['edge']['call_RVA'], result['return_RVA'])
        self.assertLess(result['return_RVA'], result['failure_RVA'])

    def test_wrong_argument_and_exits(self):
        for change in ('receiver', 'null', 'exception', 'result', 'throw', 'spill'):
            with self.subTest(change=change):
                self.assertRaises(ValueError, self.linked, change)
