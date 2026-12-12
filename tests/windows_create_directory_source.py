"""Offline checks for the Windows NIO directory creation binding."""
from pathlib import Path
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/windows-create-directory-source.py'
spec = importlib.util.spec_from_file_location('test_wcd_source', path)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class Wrapper:
    def __init__(self):
        self.body = bytes.fromhex('2d b60007 1f b80009 b1')
        self.members = {7: dict(owner='sun/nio/fs/NativeBuffer', name='address', descriptor='()J', interface=False),
                        9: dict(owner=F.OWNER, name=F.NAME, descriptor=F.DESC, interface=False)}

    def member(self, cp):
        return self.members[cp]

    def code(self, method):
        return dict(bytes=self.body)


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.raw = Wrapper()
        self.method = dict(access=8, name='CreateDirectory', descriptor='(Ljava/lang/String;J)V')

    def test_caller_address_pc_and_real_native_site_are_distinct(self):
        site, digest = F.call_site(self.raw, self.method)
        self.assertEqual((site['address_PC'], site['PC'], site['CP']), (1, 5, 9))
        self.assertEqual(len(digest), 64)

    def test_unrelated_static_method_is_rejected(self):
        for key, value in [('name', 'DeleteFile0'), ('owner', 'other/Dispatcher'),
                           ('descriptor', '(J)V'), ('interface', True)]:
            raw = Wrapper()
            raw.members[9][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.call_site(raw, self.method)

    def test_wrong_first_long_or_security_descriptor_is_rejected(self):
        self.raw.members[7]['name'] = 'length'
        with self.assertRaises(ValueError):
            F.call_site(self.raw, self.method)
        raw = Wrapper()
        raw.body = raw.body.replace(bytes([31]), bytes([30]))
        with self.assertRaises(ValueError):
            F.call_site(raw, self.method)

    def test_duplicate_or_missing_call_is_rejected(self):
        for body in (self.raw.body+self.raw.body, bytes([177])):
            raw = Wrapper()
            raw.body = body
            with self.assertRaises(ValueError):
                F.call_site(raw, self.method)

    def test_exact_pool_and_adapter_are_preserved(self):
        kernel = (F.ROOT/'native/providers'/F.C.SPECS['attributes'][0]).read_text('utf8')
        current, _ = F.C.project(kernel, 'attributes')
        previous = 'option casemap:none\n'+current+'\nEND\n'
        proof = dict(verified=True, default_security_only=True, rule='WindowsNativeDispatcher.CreateDirectory0',
                     inputs=[F.A.artifact(F.KERNEL)], native=dict(method=123, class_id=71, owner=F.OWNER,
                     name=F.NAME, descriptor=F.DESC, access=266, operation=0))
        result = F.project(previous, proof)
        self.assertTrue(result.startswith(previous[:-4]))
        self.assertEqual(result.count(F.R.native_adapter(123, 71, F.POOL, F.SERVICE, 0)), 1)
        self.assertEqual(result.count('call CreateDirectoryW'), 1)
        for invalid in ('option casemap:none\n'+kernel+'\nEND\n', previous+'\n', result):
            with self.assertRaises(ValueError):
                F.project(invalid, proof)
        for invalid in (dict(proof, inputs=[]), dict(proof, default_security_only=False),
                        dict(proof, native=dict(proof['native'], operation=1))):
            with self.assertRaises(ValueError):
                F.project(previous, invalid)


if __name__ == '__main__':
    unittest.main()
