"""Keep Native.initIDs dependent on the original ABI queries and exact JNA fields."""
import importlib.util
from pathlib import Path
import unittest

import jna_dispatch_source as dispatch


spec = importlib.util.spec_from_file_location(
    'test_jna_init_source', Path(__file__).resolve().parents[1] / 'scripts/jna-init-ids-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class Raw(dispatch.Initializer):
    def __init__(self):
        super().__init__()
        self.members[20] = dict(owner=F.J.OWNER, name='initIDs', descriptor='()V', interface=False)
        self.body = self.body[:-1] + bytes.fromhex('b8 00 14 b1')
        self.fields = [dict(name='peer', descriptor='J', access=4),
                       dict(name='ffi_type_pointer', descriptor=F.POINTER, access=8)]

    def code(self, method):
        return dict(bytes=self.body)


class InitRequests(unittest.TestCase):
    def setUp(self):
        self.raw = Raw()
        self.init = dict(name='<clinit>', descriptor='()V', access=8)

    def test_after_six_sizes(self):
        self.assertEqual(F.call_site(self.raw, self.init, '7.0.0'), dict(PC=48, CP=20, opcode=184))

    def test_cannot_substitute_another_native(self):
        for key, value in [('owner', 'other/Native'), ('descriptor', '(I)V'), ('name', 'init'),
                           ('interface', True)]:
            raw = Raw()
            raw.members[20][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.call_site(raw, self.init, '7.0.0')

    def test_early_missing_duplicate_or_nonadjacent_call(self):
        body = self.raw.body
        prefix, invoke = body[:-4], body[-4:-1]
        for bad in (prefix, invoke+prefix, prefix+invoke*2, prefix+b'\0'+invoke):
            self.raw.body = bad + b'\xb1'
            with self.subTest(body=bad), self.assertRaises(ValueError):
                F.call_site(self.raw, self.init, '7.0.0')

    def test_fields_must_match_name_descriptor_and_storage(self):
        self.assertEqual(F.field(self.raw, 'peer', 'J', False), 0)
        self.assertEqual(F.field(self.raw, 'ffi_type_pointer', F.POINTER, True), 1)
        for args in [('peer', 'I', False), ('peer', 'J', True), ('ffi_type_pointer', F.POINTER, False)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                F.field(self.raw, *args)
        self.raw.fields.append(self.raw.fields[0])
        with self.assertRaises(ValueError):
            F.field(self.raw, 'peer', 'J', False)

    def test_changed_dispatch_rejected_before_extraction(self):
        with self.assertRaises(ValueError):
            F.inventory(b'Java_com_sun_jna_Native_initIDs(JNIEnv *env, jclass cls) {}')


if __name__ == '__main__':
    unittest.main()
