"""Bytecode, receiver flow, exception and result checks for chained dispatch."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'query', Path(__file__).resolve().parents[1] / 'scripts/original-interface-query-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class QueryFixture(unittest.TestCase):
    def setUp(self):
        self.method = dict(UID=11, Class=3, Class_SHA256='a' * 64, access=1, descriptor='()I',
                           max_locals=1, max_stack=1, emitted_PCs=[0, 1, 4, 9],
                           original_handlers=[], deferred_types=[], bindings=[])
        self.code('2a b6 0003 b9 0008 01 00 ac')
        self.calls = []
        self.sites = {}
        for pc, end, op, index, owner, desc, kind in (
                (1, 4, 182, 3, 'View', '()LItems;', 'virtual-dispatch'),
                (4, 9, 185, 8, 'Items', '()I', 'interface-dispatch')):
            label = f'boom_batch_call_3_{index}_{op}'
            common = dict(label=label, constant=index, opcode=op)
            edge = dict(common, caller=11, PC=pc, end_PC=end, kind=kind,
                        member=dict(owner=owner, descriptor=desc, interface=op == 185))
            self.calls.append(edge)
            entry = dict(common, caller_class=3, resolved_method=20 + index,
                         descriptor=desc, dispatch=dict(interface=op == 185))
            self.sites[label] = dict(entry, class_sha256='a' * 64, diagnostic=None, caller_methods=[11])
            self.method['bindings'].append(dict(entry, caller_method=11, kind='virtual_dispatch'))
        self.calls[0]['target'] = 23

    def code(self, text):
        raw = bytes.fromhex(text)
        self.method.update(Code_hex=raw.hex(), Code_SHA256=hashlib.sha256(raw).hexdigest())

    def qualify(self):
        M.qualify(self.method, self.calls, self.sites)


class InterfaceQuery(QueryFixture):
    def test_forward(self):
        self.qualify()

    def test_bad_constant_pool_indices(self):
        for body in ('2ab60004b900080100ac', '2ab60003b900070100ac'):
            self.code(body)
            with self.assertRaises(ValueError):
                self.qualify()

    def test_bad_count_reserved_byte_or_result(self):
        for suffix in ('0200ac', '0101ac', '0100b0'):
            self.code('2ab60003b90008' + suffix)
            with self.assertRaises(ValueError):
                self.qualify()

    def test_different_source_or_calling_convention(self):
        for change in (dict(access=9), dict(access=33), dict(max_stack=2),
                       dict(descriptor='()J'), dict(deferred_types=[12]), dict(original_handlers=[0]),
                       dict(Code_SHA256='b' * 64), dict(emitted_PCs=[0, 1, 4, 7, 9])):
            with self.assertRaises(ValueError):
                M.qualify(dict(self.method, **change), self.calls, self.sites)

    def test_unrelated_result_type(self):
        self.calls[1]['member']['owner'] = 'Other'
        with self.assertRaises(ValueError):
            self.qualify()

    def test_reordered_or_extra_calls(self):
        for calls in (self.calls[::-1], self.calls[:1], self.calls * 2):
            with self.assertRaises(ValueError):
                M.qualify(self.method, calls, self.sites)

    def test_changed_getter_or_site(self):
        for change in (dict(caller=13), dict(target=22), dict(end_PC=9),
                       dict(label=self.calls[1]['label']), dict(kind='selected')):
            with self.assertRaises(ValueError):
                M.qualify(self.method, [dict(self.calls[0], **change), self.calls[1]], self.sites)

    def test_different_binding(self):
        for change in (dict(caller_method=9), dict(caller_class=2), dict(resolved_method=77),
                       dict(dispatch=dict(interface=False)), dict(constant=9)):
            with self.assertRaises(ValueError):
                first, last = self.method['bindings']
                M.qualify(dict(self.method, bindings=[first, dict(last, **change)]), self.calls, self.sites)

    def test_unverified_dispatch_site(self):
        label = self.calls[1]['label']
        for change in (dict(diagnostic=44), dict(caller_methods=[9]), dict(class_sha256='b' * 64)):
            with self.assertRaises(ValueError):
                M.qualify(self.method, self.calls, {**self.sites, label: dict(self.sites[label], **change)})


class LinkedQuery(QueryFixture):
    """An independent frame fixture with two relocations and a shared throw helper."""
    def setUp(self):
        super().setUp()
        self.start = 0x4000
        self.symbols = {'boom_m11_body': self.start, 'boom_exception_materialize': 0x3900}
        body = bytearray()

        def emit(text):
            body.extend(bytes.fromhex(text))

        def call(label):
            target = self.symbols[label]
            body.extend(b'\xe8' + struct.pack('<i', target - (self.start + len(body) + 5)))

        self.assembly = ''.join(f'boom_m11_body_L{pc}:\n    mov DWORD PTR [rsp+232], {pc}\n'
                                for pc in (0, 1, 4, 9))
        emit('488b9424 08010000 488b02 48898424 c0000000 c78424 e8000000 00000000'
             '488b8424 c0000000 48898424 c8000000')
        for i, edge in enumerate(self.calls):
            pc = edge['PC']
            emit(f'c78424 e8000000 0{pc}000000 4c8b542430 41c74204 0{pc}000000 41c74208 0b000000'
                 '4883bc24 c8000000 00')
            emit('751e' if i else '7521')
            emit(f'4c8b542430 41c702 04000000 41c74204 0{pc}000000 41c74208 0b000000')
            emit('eb43' if i else 'e9bf000000')
            emit('488b8424 c8000000 4889442440 488b4c2430 488d542440')
            self.symbols[edge['label']] = 0x5000 + i * 16
            call(edge['label'])
            emit('4c8b542430 41833a00')
            emit('751c' if i else '0f8594000000')
            emit('48898424 c8000000')
        emit('c78424 e8000000 09000000 8b8424 c8000000 eb0c 488b4c2430')
        call('boom_exception_materialize')
        emit('33c0 48898424 00010000')
        self.body = bytes(body)
        self.material = dict(runtime_functions=[(self.start, self.start + len(body), 0)])

    def at(self, start, size):
        self.assertEqual((start, size), (self.start, len(self.body)))
        return self.body

    def virtual_section(self, start, size):
        return dict(flags=0x60000000)

    def verify(self):
        return M.verify(self, self.symbols, self.material, self.method, self.assembly, self.calls, self.sites)

    def test_result_and_receiver_flow(self):
        report = self.verify()
        self.assertTrue(report['verified'])
        self.assertFalse(report['execution_inferred'])
        first, second = report['steps']
        addresses = [report['load_RVA'], first['call_RVA'], report['forward_RVA'],
                     second['call_RVA'], report['throw_call_RVA'], report['spill_RVA']]
        self.assertEqual(addresses, sorted(set(addresses)))

    def test_changed_call_destination(self):
        for key in [e['label'] for e in self.calls] + ['boom_exception_materialize']:
            self.symbols[key] += 1
            with self.assertRaises(ValueError):
                self.verify()
            self.symbols[key] -= 1

    def test_changed_frame_bytes(self):
        original = self.body
        for offset in range(len(original)):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.body = original[:offset] + bytes([original[offset] ^ 1]) + original[offset+1:]
                self.verify()
        self.body = original
