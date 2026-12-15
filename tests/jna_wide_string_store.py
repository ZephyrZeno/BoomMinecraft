"""Checked Java wide-string calls and direct Win64 assembly bindings."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'wide_store', Path(__file__).resolve().parents[1] / 'scripts/jna-wide-string-store.py')
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)


class WideStore(unittest.TestCase):
    def setUp(self):
        self.members = {
            1: dict(owner=W.F.POINTER, name='peer', descriptor='J'),
            2: dict(owner=W.J.OWNER, name=W.NAME, descriptor=W.NATIVE, interface=False),
            3: dict(owner=W.STRING, name='length', descriptor='()I', interface=False),
            4: dict(owner=W.J.OWNER, name='WCHAR_SIZE', descriptor='I'),
            5: dict(owner=W.MEMORY, name='boundsCheck', descriptor='(JJ)V', interface=False),
            6: dict(owner=W.F.POINTER, name=W.NAME, descriptor=W.SIGNATURE, interface=False)}
        self.raw = SimpleNamespace(member=self.members.get)
        self.pointer = bytes.fromhex('2a 2a b4 0001 1f 2d b8 0002 b1')
        self.memory = bytes.fromhex('2a 1f 2d b6 0003 85 0a 61 b2 0004 85 69 b6 0005 2a 1f 2d b7 0006 b1')
        chars = dict(class_id=9, name='toCharArray', descriptor='()[C', code_sha256='1'*64, source_sha256='2'*64)
        pointer = dict(UID=21, class_id=6, name=W.NAME, descriptor=W.SIGNATURE,
                       source_sha256='3'*64, code_sha256='4'*64)
        item = dict(method=30, class_id=3, access=264, owner=W.J.OWNER, name=W.NAME,
                    descriptor=W.NATIVE, class_sha256='a'*64, loader='vanilla-application',
                    source_id=W.J.JAR, operation=1, width=2)
        edge = dict(PC=7, opcode=184, constant=2, target=30, defining_class=3,
                    member=self.members[2], kind='native', caller=21)
        self.proof = dict(verified=True, class_id=3, class_sha256='a'*64, entries=[item],
                          calls=[dict(edge=edge, Code_SHA256='4'*64, descriptor=W.SIGNATURE)],
                          chars=dict(chars, UID=55), pointer=pointer, pointer_id=6, pointer_sha256='3'*64,
                          memory=dict(pointer, UID=22, class_id=7))
        self.selection = dict(selected_methods={'55': chars}, selected_runtime_provider_natives={},
                              unprovided_diagnostic_symbols=['boom_m22'])

    def test_original_wrapper_and_native_call(self):
        self.assertEqual(W.check_pointer(self.raw, self.pointer), 2)
        W.check_memory(self.raw, self.memory)
        for check, code in ((W.check_pointer, self.pointer), (W.check_memory, self.memory)):
            for index in range(len(code)):
                changed = bytearray(code)
                changed[index] ^= 1
                with self.subTest(check=check, index=index), self.assertRaises(ValueError):
                    check(self.raw, changed)

    def test_no_substitution_for_width_or_native_method(self):
        self.members[4]['name'] = 'POINTER_SIZE'
        self.members[2]['name'] = 'setString'
        with self.assertRaises(ValueError):
            W.check_memory(self.raw, self.memory)
        with self.assertRaises(ValueError):
            W.check_pointer(self.raw, self.pointer)
        with self.assertRaises(ValueError):
            W.validate(self.proof)

    def test_empty_and_completed_reports(self):
        header = (0x53574e4a, 1, 48, 2)
        self.assertEqual(W.decode(struct.pack('<8I2Q', *header, 0, 0, 0, 0, 0, 0)), W.empty_report())
        self.assertEqual(W.decode(struct.pack('<8I2Q', *header, 2, 1, 2, 2, 12, 0))['written_bytes'], 12)

    def test_reject_unbalanced_lease_bad_width_and_short_terminator(self):
        for values in [(2, 1, 0, 1, 0, 4, 0), (2, 2, 0, 2, 2, 2, 0), (2, 1, 0, 2, 2, 4, 0),
                       (2, 1, 0, 1, 1, 3, 0), (4, 1, 0, 1, 1, 4, 0), (2, 1, 0, 1, 1, 4, 1)]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                W.decode(struct.pack('<8I2Q', 0x53574e4a, 1, 48, *values))
        with self.assertRaises(ValueError):
            W.decode(bytes(47))

    def test_install_and_resolve_compiled_char_array_method(self):
        prior = deepcopy(self.selection)
        result = W.install(self.selection, self.proof, 'binding')
        self.assertEqual(self.selection, prior)
        self.assertEqual(result['selected_runtime_provider_natives']['30']['family'], 'jna_wide_store')
        self.assertEqual(result['unprovided_diagnostic_symbols'], ['boom_m22'])
        with self.assertRaises(ValueError):
            W.install(result, self.proof, 'again')
        self.selection['selected_methods']['55']['code_sha256'] = '0'*64
        with self.assertRaises(ValueError):
            W.install(self.selection, self.proof, 'wrong method')

    def test_assembly_uses_selected_characters_and_owner(self):
        source = W.project(self.proof)
        self.assertIn('lea rdx,boom_layout9', source)
        self.assertIn('call boom_m55\n', source)
        self.assertNotIn('JWS_STRING_', source)
        self.assertEqual(source.count('call boom_native_memory_service'), 2)
        self.assertLess(source.index('call boom_m55'), source.index('call boom_native_memory_service'))
        self.assertIn('boom_m30_native PROC', source)

    def test_stale_call_or_width_cannot_be_emitted(self):
        for field, value in (('PC', 6), ('opcode', 182), ('target', 31), ('constant', 0)):
            proof = deepcopy(self.proof)
            proof['calls'][0]['edge'][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                W.project(proof)
        self.proof['entries'][0]['width'] = 4
        with self.assertRaises(ValueError):
            W.project(self.proof)


if __name__ == '__main__':
    unittest.main()
