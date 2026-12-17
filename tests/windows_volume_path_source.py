"""Offline checks for the Windows NIO volume path binding."""
from pathlib import Path
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/windows-volume-path-source.py'
spec = importlib.util.spec_from_file_location('test_wvp_source', path)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class Wrapper:
    def __init__(self):
        self.body = bytes.fromhex('2d b60007 b80009 b0')
        self.members = {7: dict(owner='sun/nio/fs/NativeBuffer', name='address', descriptor='()J', interface=False),
                        9: dict(owner=F.OWNER, name=F.NAME, descriptor=F.DESC, interface=False)}

    def member(self, cp):
        return self.members[cp]

    def code(self, method):
        return dict(bytes=self.body)


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.raw = Wrapper()
        self.method = dict(access=8, name='GetVolumePathName', descriptor='(Ljava/lang/String;)Ljava/lang/String;')

    def test_caller_address_pc_and_real_native_site_are_distinct(self):
        site, digest = F.call_site(self.raw, self.method)
        self.assertEqual((site['address_PC'], site['PC'], site['CP']), (1, 4, 9))
        self.assertEqual(len(digest), 64)

    def test_unrelated_static_method_is_rejected(self):
        for key, value in [('name', 'DeleteFile0'), ('owner', 'other/Dispatcher'),
                           ('descriptor', '(J)V'), ('interface', True)]:
            raw = Wrapper()
            raw.members[9][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.call_site(raw, self.method)

    def test_wrong_or_indirect_address_is_rejected(self):
        self.raw.members[7]['name'] = 'length'
        with self.assertRaises(ValueError):
            F.call_site(self.raw, self.method)
        raw = Wrapper()
        raw.body = raw.body[:4] + bytes([31]) + raw.body[4:]
        with self.assertRaises(ValueError):
            F.call_site(raw, self.method)

    def test_duplicate_or_missing_call_is_rejected(self):
        for body in (self.raw.body+self.raw.body, bytes([177])):
            raw = Wrapper()
            raw.body = body
            with self.assertRaises(ValueError):
                F.call_site(raw, self.method)

    def test_exact_pool_and_adapter_are_preserved(self):
        kernel = (F.ROOT/'native/providers'/F.W.C.SPECS['attributes'][0]).read_text('utf8')
        current, _ = F.W.C.project(kernel, 'attributes')
        shared = dict(class_id=71, owner=F.OWNER, class_sha256='a'*64, access=266, operation=0)
        directory = dict(verified=True, default_security_only=True, rule='WindowsNativeDispatcher.CreateDirectory0',
                         inputs=[F.A.artifact(F.W.KERNEL)], native=dict(shared, method=122, name=F.W.NAME,
                         descriptor=F.W.DESC))
        previous = F.W.project('option casemap:none\n'+current+'\nEND\n', directory)
        proof = dict(verified=True, buffer_units=261, rule='WindowsNativeDispatcher.GetVolumePathName0',
                     inputs=[F.A.artifact(F.KERNEL)], native=dict(shared, method=123, name=F.NAME, descriptor=F.DESC))
        result = F.project(previous, proof, directory)
        self.assertTrue(result.startswith(previous[:-4]))
        self.assertEqual(result.count(F.R.native_adapter(123, 71, F.POOL, F.SERVICE, 0)), 1)
        self.assertEqual(result.count('call GetVolumePathNameW'), 1)
        self.assertIn('lea rdx,boom_java_platform_properties_pool\n call boom_java_property_copy', result)
        for invalid in ('option casemap:none\n'+kernel+'\nEND\n', previous+'\n', result):
            with self.assertRaises(ValueError):
                F.project(invalid, proof, directory)
        for invalid in (dict(proof, inputs=[]), dict(proof, buffer_units=260),
                        dict(proof, native=dict(proof['native'], class_sha256='b'*64)),
                        dict(proof, native=dict(proof['native'], method=122)),
                        dict(proof, native=dict(proof['native'], operation=1))):
            with self.assertRaises(ValueError):
                F.project(previous, invalid, directory)


if __name__ == '__main__':
    unittest.main()
