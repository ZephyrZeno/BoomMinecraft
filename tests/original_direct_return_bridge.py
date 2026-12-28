"""Direct covariant bridges must preserve the receiver, direct call and reference result."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = spec_from_file_location('direct_return', Path(__file__).resolve().parents[1] / 'scripts/original-direct-return-bridge.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Bridges(unittest.TestCase):
    def setUp(self):
        bridge = dict(access=0x1041, name='iterator', descriptor='()LWide;')
        self.target = dict(access=1, name='iterator', descriptor='()LNarrow;')
        self.member = dict(owner='I', interface=False, name='iterator', descriptor='()LNarrow;')
        code = bytes.fromhex('2ab60007b0')
        self.code = dict(handlers=[], max_stack=1, max_locals=1, bytes=code)
        self.method = dict(bridge, UID=12, Class=0, declared_slot=1, Class_SHA256='class', emitted_PCs=[0, 1, 4],
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), max_stack=1,
                           max_locals=1, original_handlers=[])
        self.raw = SimpleNamespace(name='I', access=0x30, methods=[self.target, bridge],
                                   code=lambda decl: self.code if decl is bridge else dict(bytes=b'\x01\xb0'),
                                   member=lambda cp: self.member if cp == 7 else None)
        self.owner = dict(id=0, name='I', origin=dict(sha256='class', loader='app'), method_ids=[11, 12])
        self.sources = SimpleNamespace(classes=[self.owner], raw=lambda cls: self.raw,
                                       assignable=lambda loader, a, b: (loader, a, b) == ('app', 'LNarrow;', 'LWide;'))
        self.call = dict(PC=1, end_PC=4, opcode=182, constant=7, caller=12, label='boom_m11',
                         kind='selected', member=self.member.copy(), target=11, defining_class=0)
        self.selected = dict(class_id=0, name='iterator', descriptor='()LNarrow;', source_sha256='class',
                             code_sha256=sha256(b'\x01\xb0').hexdigest())

    def project(self):
        return M.project(self.sources, self.method, self.call, self.selected)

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

    def test_non_final_dispatch(self):
        self.raw.access &= ~0x10
        self.assertRaises(ValueError, self.project)
        self.target['access'] |= 0x10
        self.assertEqual(self.project()['resolved_method'], 11)

    def test_wrong_target_kind(self):
        for flag in (2, 8, 0x100, 0x400):
            with self.subTest(flag=flag):
                self.target['access'] = 1 | flag
                self.assertRaises(ValueError, self.project)

    def test_wrong_definition(self):
        self.call['defining_class'] = 1
        self.assertRaises(ValueError, self.project)

    def test_recursive_call(self):
        self.call.update(target=12, label='boom_m12')
        self.assertRaises(ValueError, self.project)

    def test_unrelated_slot(self):
        self.owner['method_ids'][0] = 13
        self.assertRaises(ValueError, self.project)

    def test_stale_selection(self):
        for field in self.selected:
            with self.subTest(field=field):
                previous = self.selected[field]
                self.selected[field] = 'stale'
                self.assertRaises(ValueError, self.project)
                self.selected[field] = previous

    def test_wrong_label(self):
        self.call['label'] = 'boom_m11_body'
        self.assertRaises(ValueError, self.project)

    def test_changed_invoke(self):
        code = bytes.fromhex('2ab70007b0')
        self.code['bytes'] = code
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.assertRaises(ValueError, self.project)

    def test_handlers(self):
        self.code['handlers'] = [dict(start=0, end=4)]
        self.assertRaises(ValueError, self.project)

    def test_changed_code_hash(self):
        self.method['Code_SHA256'] = 'other'
        self.assertRaises(ValueError, self.project)

    def linked(self, change=None):
        data, source = bytearray(), []
        symbols = dict(boom_m12_body=100, boom_m11=500, boom_exception_materialize=700)

        def pc(i):
            source.append(f'boom_m12_body_L{i}:\n    mov DWORD PTR [rsp+232], {i}\n')
            data.extend(bytes.fromhex('c78424 e8000000') + struct.pack('<I', i))

        def rel(dst):
            data.extend(b'\xe8' + struct.pack('<i', dst - 105 - len(data)))

        pc(0)
        data.extend(bytes.fromhex('488b8424 c0000000 48898424 c8000000'))
        pc(1)
        data.extend(bytes.fromhex('4883bc24 c8000000 00 751e'))
        data.extend(bytes.fromhex('4c8b542430 41c702 04000000 41c74204 01000000 41c74208 0c000000 eb00'))
        null = len(data) - 1
        data.extend(bytes.fromhex('488b8424 c8000000 4889442440 488b4c2430 488d542440'))
        invoke = len(data)
        rel(500)
        data.extend(bytes.fromhex('4c8b542430 41833a00 7500'))
        fault = len(data) - 1
        data.extend(bytes.fromhex('48898424 c8000000'))
        pc(4)
        data.extend(bytes.fromhex('488b8424 c8000000 eb0c'))
        for branch in (null, fault):
            data[branch] = len(data) - branch - 1
        data.extend(bytes.fromhex('488b4c2430'))
        rel(700)
        data.extend(bytes.fromhex('33c0 48898424 00010000'))
        if change:
            data[dict(receiver=15, null=null, call=invoke + 1, exception=fault, result=-16, throw=-10, spill=-3)[change]] ^= 1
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
        for change in ('receiver', 'null', 'call', 'exception', 'result', 'throw', 'spill'):
            with self.subTest(change=change):
                self.assertRaises(ValueError, self.linked, change)

    def with_reference(self, param='Ljava/lang/Object;'):
        raw = bytes.fromhex('2a2bb60007b0')
        self.code.update(max_stack=2, max_locals=2, bytes=raw)
        self.method.update(max_stack=2, max_locals=2, emitted_PCs=[0, 1, 2, 5],
                           Code_hex=raw.hex(), Code_SHA256=sha256(raw).hexdigest())
        self.call.update(PC=2, end_PC=5)
        for decl in (self.raw.methods[1], self.method, self.target, self.member, self.call['member'], self.selected):
            decl.update(descriptor=decl['descriptor'].replace('()', '(' + param + ')'))

    def test_forward_reference_argument(self):
        self.with_reference()
        self.assertEqual(self.project()['call']['PC'], 2)
        self.assertEqual(self.project()['return_type'], 'LWide;')

    def test_forward_array_reference(self):
        self.with_reference('[[I')
        self.assertEqual(self.project()['declared_return'], 'LNarrow;')

    def test_different_callee_parameter(self):
        self.with_reference()
        for decl in (self.target, self.member, self.call['member'], self.selected):
            decl.update(descriptor='(LOther;)LNarrow;')
        self.assertRaises(ValueError, self.project)

    def test_non_reference_parameter(self):
        for param in ('I', 'J', 'V', 'LOne;LTwo;', 'L;'):
            with self.subTest(param=param):
                self.setUp()
                self.with_reference(param)
                self.assertRaises(ValueError, self.project)

    def test_duplicated_receiver_instead_of_argument(self):
        self.with_reference()
        raw = bytes.fromhex('2a2ab60007b0')
        self.code.update(bytes=raw)
        self.method.update(Code_hex=raw.hex(), Code_SHA256=sha256(raw).hexdigest())
        self.assertRaises(ValueError, self.project)

    def test_stale_reference_invoke_pc(self):
        self.with_reference()
        self.call.update(PC=1, end_PC=4)
        self.assertRaises(ValueError, self.project)

    def linked_reference(self, change=None):
        data, source, offsets = bytearray(), [], {}

        def pc(i):
            source.append(f'boom_m12_body_L{i}:\n    mov DWORD PTR [rsp+248], {i}\n')
            data.extend(bytes.fromhex('c78424 f8000000') + struct.pack('<I', i))

        def part(name, hex_bytes):
            offsets[name] = len(data)
            data.extend(bytes.fromhex(hex_bytes))

        def rel(name, target):
            offsets[name] = len(data)
            data.extend(b'\xe8' + struct.pack('<i', target - 105 - len(data)))

        pc(0)
        part('receiver', '488b8424 c0000000 48898424 d0000000')
        pc(1)
        part('argument', '488b8424 c8000000 48898424 d8000000')
        pc(2)
        part('null', '4883bc24 d0000000 00 751e 4c8b542430 41c702 04000000')
        part('origin', '41c74204 02000000 41c74208 0c000000 eb58')
        part('this_slot', '488b8424 d0000000 4889442440')
        part('arg_slot', '488b8424 d8000000 4889442448 488b4c2430 488d542440')
        rel('call', 500)
        part('fault', '4c8b542430 41833a00 7524')
        part('pending', '49837a1000 751d')
        part('result', '48898424 d0000000')
        pc(5)
        part('return', '488b8424 d0000000 eb0c')
        part('throw', '488b4c2430')
        rel('exception', 700)
        part('spill', '33c0 48898424 10010000')
        if change:
            name, index = change
            data[offsets[name] + index] ^= 1
        image = SimpleNamespace(at=lambda rva, size: bytes(data[rva - 100:rva - 100 + size]),
                                virtual_section=lambda rva, size: dict(flags=0x20000000))
        symbols = dict(boom_m12_body=100, boom_m11=500, boom_exception_materialize=700)
        material = dict(runtime_functions=[(100, 100 + len(data), 0)])
        return M.verify(image, symbols, material, self.method, ''.join(source), self.project())

    def test_linked_forwarded_reference(self):
        self.with_reference()
        result = self.linked_reference()
        self.assertEqual(result['edge']['adapter_RVA'], 500)
        self.assertEqual(result['edge']['PC'], 2)
        self.assertFalse(result['execution_inferred'])

    def test_reject_mutated_forwarding_path(self):
        self.with_reference()
        for name, index in (('receiver', 4), ('argument', 4), ('argument', 12), ('null', 4), ('origin', 3),
                            ('origin', 17), ('this_slot', 12), ('arg_slot', 4), ('arg_slot', 12), ('call', 1),
                            ('fault', 10), ('pending', 3), ('pending', 6), ('result', 4), ('return', 4),
                            ('throw', 4), ('exception', 1), ('spill', 6)):
            with self.subTest(part=name, offset=index):
                self.assertRaises(ValueError, self.linked_reference, (name, index))
