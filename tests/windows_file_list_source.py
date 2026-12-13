"""Offline checks for the original wrapper and the single File.list0 binding."""
import hashlib
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'test_file_list_source', Path(__file__).resolve().parents[1] / 'scripts/windows-file-list-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class Wrapper:
    def __init__(self):
        self.body = bytes.fromhex('2b b60001 2a 2b b60002 b0')
        self.target = dict(owner=F.OWNER, name='list0', descriptor=F.DESC, interface=False)

    def code(self, method):
        return dict(bytes=self.body)

    def member(self, index):
        if index == 1:
            return dict(owner='java/io/File', name='getPath', descriptor='()Ljava/lang/String;', interface=False)
        return self.target


class FileListSourceTests(unittest.TestCase):
    def setUp(self):
        self.raw = Wrapper()
        self.method = dict(access=1, name='list', descriptor=F.DESC)
        self.native = dict(method=17, class_id=8, owner=F.OWNER, name='list0', descriptor=F.DESC,
                           access=258, operation=7, diagnostic_row=41)
        self.proof = dict(verified=True, native=self.native)
        self.selection = dict.fromkeys(F.A.IDENTITIES, None)
        self.selection.update(selected_methods={}, selected_classes=[], selected_function_sha256={},
                              selected_runtime_provider_natives={}, unprovided_diagnostic_symbols=['boom_m17', 'boom_m18'])
        self.stop = ('PUBLIC boom_m17\nboom_m17 PROC\n lea rdx,boom_diagnostic_row41\n'
                     ' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m17 ENDP\n')
        self.other = self.stop.replace('boom_m17', 'boom_m18').replace('row41', 'row42')

    def test_caller_and_constant_pool_index(self):
        site, digest = F.call_site(self.raw, self.method)
        self.assertEqual(site, dict(PC=6, CP=2, opcode=182))
        self.assertEqual(digest, hashlib.sha256(self.raw.body).hexdigest())

    def test_wrong_wrapper(self):
        for change in (dict(name='listFiles'), dict(access=9), dict(descriptor='()V')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                F.call_site(self.raw, dict(self.method, **change))

    def test_wrong_native_member(self):
        for change in (dict(name='list'), dict(owner='other/FS'), dict(interface=True), dict(descriptor='()V')):
            raw = Wrapper()
            raw.target.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                F.call_site(raw, self.method)

    def test_wrong_receiver_or_file(self):
        for operands in ('2b2b', '2a2a'):
            self.raw.body = bytes.fromhex(operands + ' b60002 b0')
            with self.subTest(operands=operands), self.assertRaises(ValueError):
                F.call_site(self.raw, self.method)

    def test_missing_duplicate_or_static_invocation(self):
        for body in ('01 b0', '2a2b b60002 57 2a2b b60002 b0', '2a2b b80002 b0'):
            self.raw.body = bytes.fromhex(body)
            with self.subTest(body=body), self.assertRaises(ValueError):
                F.call_site(self.raw, self.method)

    def test_only_native_stop_is_retired(self):
        original = self.stop + self.other
        updated, after, inverse, delta = F.install(self.selection, original, self.proof, {'fixture': True})
        self.assertEqual(after, self.other)
        self.assertEqual(F.Z.restore(after, inverse), original)
        self.assertEqual(self.selection['selected_runtime_provider_natives'], {})
        self.assertEqual(updated['unprovided_diagnostic_symbols'], ['boom_m18'])
        self.assertEqual(updated['selected_runtime_provider_natives']['17']['operation'], 7)
        self.assertEqual(delta['new_method_ids'], [])
        self.assertEqual(delta['new_Class_states'], [])
        with self.assertRaises(ValueError):
            F.install(updated, original, self.proof, {})

    def test_wrong_diagnostic_rejected(self):
        for body in (self.other, self.stop * 2, self.stop.replace('row41', 'row42')):
            with self.subTest(body=body), self.assertRaises(ValueError):
                F.install(self.selection, body, self.proof, {})

    def test_wrong_operation_or_access_rejected(self):
        for change in (dict(operation=1), dict(access=266)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                F.project(dict(self.proof, native=dict(self.native, **change)))


if __name__ == '__main__':
    unittest.main()
