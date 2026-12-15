"""Original JNA pointer conversion, installation and report regression cases."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'pointer_store', Path(__file__).resolve().parents[1] / 'scripts/jna-pointer-store.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


class PointerStore(unittest.TestCase):
    def setUp(self):
        self.members = {
            9: dict(owner=P.F.POINTER, name='peer', descriptor='J'),
            12: dict(owner=P.J.OWNER, name=P.NAME, descriptor=P.NATIVE, interface=False),
            13: dict(owner=P.J.OWNER, name='POINTER_SIZE', descriptor='I'),
            14: dict(owner=P.MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False),
            15: dict(owner=P.F.POINTER, name=P.NAME, descriptor=P.SIGNATURE, interface=False)}
        self.raw = SimpleNamespace(member=self.members.get)
        self.pointer = bytes.fromhex('2a 2a b4 0009 1f 2d c6 000a 2d b4 0009 a7 0004 09 b8 000c b1')
        self.checked = bytes.fromhex('2a 1f b2 000d 85 b6 000e 2a 1f 2d b7 000f b1')
        entry = dict(method=31, class_id=4, owner=P.J.OWNER, name=P.NAME, descriptor=P.NATIVE, access=264,
                     class_sha256='a'*64, loader='vanilla-application', source_id=P.J.JAR, operation=1,
                     width=8, diagnostic_row=10)
        wrappers = {str(i): dict(class_id=i-20, name=P.NAME, descriptor=P.SIGNATURE, code_sha256='b'*64,
                                 source_sha256='c'*64) for i in (22, 23)}
        self.binding = dict(verified=True, class_id=4, class_sha256='a'*64, entries=[entry],
                            pointer=dict(wrappers['22'], UID=22), memory=dict(wrappers['23'], UID=23),
                            calls=[dict(edge=dict(caller=22, target=31, PC=18, constant=12))])
        self.base = dict(selected_runtime_provider_natives={'30': {'family': 'jna_memory'}},
                         selected_methods=wrappers, unprovided_diagnostic_symbols=['boom_m31', 'boom_m32'])
        self.retired = dict(retired=[dict(symbol='boom_m31', row=10)])

    def test_pointer_branch_and_peer_loads(self):
        self.assertEqual(P.check_pointer(self.raw, self.pointer), 12)
        for i in range(len(self.pointer)):
            data = bytearray(self.pointer)
            data[i] ^= 1
            with self.subTest(at=i), self.assertRaises(ValueError):
                P.check_pointer(self.raw, data)
        self.members[9]['descriptor'] = 'I'
        with self.assertRaises(ValueError):
            P.check_pointer(self.raw, self.pointer)

    def test_memory_preserves_check_width_and_superclass(self):
        P.check_memory(self.raw, self.checked)
        for i in range(len(self.checked)):
            data = bytearray(self.checked)
            data[i] ^= 1
            with self.subTest(at=i), self.assertRaises(ValueError):
                P.check_memory(self.raw, data)
        self.members[13]['name'] = 'LONG_SIZE'
        with self.assertRaises(ValueError):
            P.check_memory(self.raw, self.checked)

    def test_retire_only_matching_native(self):
        result = P.install(self.base, self.binding, {}, self.retired)
        self.assertEqual(result['unprovided_diagnostic_symbols'], ['boom_m32'])
        self.assertEqual(set(result['selected_runtime_provider_natives']), {'30', '31'})
        self.assertEqual(result['selected_methods'], self.base['selected_methods'])
        self.assertNotIn('31', self.base['selected_runtime_provider_natives'])
        with self.assertRaises(ValueError):
            P.install(result, self.binding, {}, self.retired)
        for change in [dict(row=11), dict(symbol='boom_m32')]:
            with self.assertRaises(ValueError):
                P.install(self.base, self.binding, {}, dict(retired=[dict(self.retired['retired'][0], **change)]))

    def test_reject_changed_native_declaration(self):
        for key, value in [('method', 22), ('class_id', 3), ('name', 'setLong'), ('descriptor', '(JJJ)V'),
                           ('access', 265), ('operation', 5), ('width', 4), ('diagnostic_row', 0)]:
            binding = deepcopy(self.binding)
            binding['entries'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                P.project(binding)

    def test_stale_caller_and_changed_call_site(self):
        self.base['selected_methods']['23']['code_sha256'] = 'd'*64
        with self.assertRaises(ValueError):
            P.install(self.base, self.binding, {}, self.retired)
        self.binding['calls'][0]['edge']['PC'] = 6
        with self.assertRaises(ValueError):
            P.validate(self.binding)

    def test_native_call_uses_only_the_owner(self):
        text = P.project(self.binding)
        self.assertEqual(text.count(' call boom_native_memory_service\n'), 1)
        self.assertIn('boom_m31_native PROC\n lea r8,boom_jna_dispatch_module\n mov r9d,1\n'
                      ' jmp boom_jna_pointer_store_service\n', text)
        self.assertIn(' cmp QWORD PTR [rsp+120],8\n', text)
        self.assertNotIn('boom_jna_scalar_store_report', text)

    def test_append_private_report(self):
        old = (' lea rcx,jload_report_name\n lea rdx,boom_jna_scalar_load_report\n mov r8d,64\n'
               ' call WriteFile\n cmp DWORD PTR [n],64\n call boom_main_jimage_write_report\nEND\n')
        text = P.project_entry(old)
        self.assertIn(' lea rdx,boom_jna_pointer_store_report\n mov r8d,32\n', text)
        self.assertEqual(text.count(' call WriteFile\n'), 2)
        with self.assertRaises(ValueError):
            P.project_entry(text)

    def test_report_abi(self):
        header = [0x50534e4a, 1, 32, 8]
        raw = struct.pack('<8I', *header, 0, 0, 0, 0)
        self.assertEqual(P.decode(raw), P.empty_report())
        self.assertEqual(P.decode(struct.pack('<8I', *header, 1, 2, 3, 4)),
                         dict(null=1, nonzero=2, invalid=3, unavailable=4))
        for data in (raw[:-1], raw+b'\0', bytes(32), raw[:12]+bytes(20)):
            with self.assertRaises(ValueError):
                P.decode(data)


if __name__ == '__main__':
    unittest.main()
