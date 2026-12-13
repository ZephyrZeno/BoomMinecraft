"""Check the source and diagnostic identities of the Windows File.delete adapter."""
import copy
import unittest

import windows_file_exclusive_source as files
import windows_file_list_source as listings


F = listings.F


class FileDeleteTests(unittest.TestCase):
    def setUp(self):
        fixture = files.FileExclusiveTests()
        fixture.setUp()
        self.base, self.mkdir, self.exclusive = fixture.base, fixture.mkdir, fixture.exclusive
        self.delete = copy.deepcopy(self.mkdir)
        self.delete['native'].update(method=17, name='delete0', descriptor=F.DELETE_DESC,
                                     operation=10, diagnostic_row=41)

    def project(self, binding):
        return F.project(self.base, create=self.mkdir, exclusive=self.exclusive, delete=binding)

    def test_file_argument_and_exact_method_name(self):
        raw = listings.Wrapper()
        raw.target.update(name='delete0', descriptor=F.DELETE_DESC)
        method = dict(access=1, name='delete', descriptor=F.DELETE_DESC)
        site, _ = F.call_site(raw, method, 10)
        self.assertEqual(site, dict(PC=6, CP=2, opcode=182))
        for key, value in [('name', 'createDirectory0'), ('descriptor', F.EXCLUSIVE_DESC),
                           ('interface', True), ('owner', 'java/io/File')]:
            bad = copy.deepcopy(raw)
            bad.target[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.call_site(bad, method, 10)

    def test_receiver_and_file_must_be_passed_in_order(self):
        raw = listings.Wrapper()
        raw.target.update(name='delete0', descriptor=F.DELETE_DESC)
        method = dict(access=1, name='delete', descriptor=F.DELETE_DESC)
        raw.body = bytes.fromhex('2b 2a b60002 ac')
        with self.assertRaises(ValueError):
            F.call_site(raw, method, 10)

    def test_adapter_reuses_path_provider_with_separate_operation(self):
        before, after = self.project(None), self.project(self.delete)
        for name in ('WFL_ENABLE_DELETE EQU 1', 'PUBLIC boom_m17_native', 'EXTERN boom_trace_method17:BYTE',
                     'EXTERN DeleteFileW:PROC', 'EXTERN RemoveDirectoryW:PROC', 'EXTERN SetFileAttributesW:PROC'):
            self.assertNotIn(name, before)
            self.assertEqual(after.count(name), 1)
        for name in ('PUBLIC boom_m11_native', 'PUBLIC boom_m13_native', 'PUBLIC boom_m16_native',
                     'wfq_nt_path PROC PRIVATE FRAME', 'EXTERN GetFileAttributesW:PROC'):
            self.assertEqual(before.count(name), 1)
            self.assertEqual(after.count(name), 1)

    def test_binding_cannot_reuse_other_entry_or_mix_layouts(self):
        for current in (self.base, self.mkdir, self.exclusive):
            for key in ('method', 'diagnostic_row', 'name', 'operation'):
                bad = copy.deepcopy(self.delete)
                bad['native'][key] = current['native'][key]
                with self.subTest(key=key), self.assertRaises(ValueError):
                    self.project(bad)
        for key in ('path_field', 'query_object', 'aliases'):
            bad = copy.deepcopy(self.delete)
            bad[key] = None
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.project(bad)

    def test_retire_only_delete_and_preserve_the_other_bindings(self):
        fixture = listings.FileListSourceTests()
        fixture.setUp()
        sel = fixture.selection
        prior = {'11': self.base, '13': self.mkdir, '16': self.exclusive}
        sel['selected_runtime_provider_natives'] = prior
        body = fixture.stop + fixture.other
        updated, rest, log, delta = F.install(sel, body, self.delete, {'path': 'original'})
        self.assertEqual(rest, fixture.other)
        self.assertEqual(F.Z.restore(rest, log), body)
        self.assertEqual(delta['removed_diagnostic_symbols'], ['boom_m17'])
        selected = updated['selected_runtime_provider_natives']
        self.assertEqual(selected['17']['family'], 'Windows_File_delete')
        self.assertEqual({key: selected[key] for key in prior}, prior)
        self.assertNotIn('17', prior)
        for bad in (fixture.other, body.replace('row41', 'row47')):
            with self.assertRaises(ValueError):
                F.install(sel, bad, self.delete, {})


if __name__ == '__main__':
    unittest.main()
