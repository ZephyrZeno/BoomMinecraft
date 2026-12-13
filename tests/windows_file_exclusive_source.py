"""Original String-based exclusive creation and the existing directory adapters."""
import copy
import unittest

import windows_file_create_source as directories
import windows_file_list_source as listings


F = listings.F


class FileExclusiveTests(unittest.TestCase):
    def setUp(self):
        fixture = directories.FileCreateTests()
        fixture.setUp()
        self.base, self.mkdir = fixture.original, fixture.create
        for binding in (self.base, self.mkdir):
            binding['aliases'].update(WFQ_ERROR_LAYOUT='boom_layout32', WFQ_ERROR_CLASS='boom_class32',
                                      WFQ_ERROR_CTOR='boom_m76', WFQ_THROWABLE_TYPE='boom_t27')
        self.exclusive = copy.deepcopy(self.mkdir)
        self.exclusive['native'].update(method=16, name='createFileExclusively0', descriptor=F.EXCLUSIVE_DESC,
                                        operation=9, diagnostic_row=227)

    def test_file_wrapper_takes_a_string(self):
        raw = listings.Wrapper()
        raw.target.update(name='createFileExclusively0', descriptor=F.EXCLUSIVE_DESC)
        method = dict(access=1, name='createFileExclusively', descriptor=F.EXCLUSIVE_DESC)
        site, _ = F.call_site(raw, method, 9)
        self.assertEqual(site, dict(PC=6, CP=2, opcode=182))
        raw.target['descriptor'] = F.CREATE_DESC
        with self.assertRaises(ValueError):
            F.call_site(raw, method, 9)

    def test_old_provider_has_no_exclusive_call(self):
        before = F.project(self.base, create=self.mkdir)
        after = F.project(self.base, create=self.mkdir, exclusive=self.exclusive)
        for name in ('WFL_ENABLE_EXCLUSIVE EQU 1', 'EXTERN CreateFileW:PROC', 'EXTERN CloseHandle:PROC',
                     'PUBLIC boom_m16_native', 'EXTERN boom_trace_method16:BYTE', 'EXTERN boom_m76:PROC',
                     'EXTERN boom_exception_set32:PROC', 'EXTERN boom_runtime_type_map:BYTE'):
            self.assertNotIn(name, before)
            self.assertEqual(after.count(name), 1)
        for name in ('PUBLIC boom_m11_native', 'PUBLIC boom_m13_native', 'wfq_nt_path PROC PRIVATE FRAME'):
            self.assertEqual(before.count(name), 1)
            self.assertEqual(after.count(name), 1)

    def test_collisions_are_rejected_across_all_operations(self):
        for binding in (self.base, self.mkdir):
            for key in ('method', 'diagnostic_row', 'descriptor', 'operation'):
                bad = copy.deepcopy(self.exclusive)
                bad['native'][key] = binding['native'][key]
                with self.subTest(key=key), self.assertRaises(ValueError):
                    F.project(self.base, create=self.mkdir, exclusive=bad)

    def test_error_constructor_must_match_existing_pool(self):
        self.exclusive['aliases']['WFQ_ERROR_CTOR'] = 'boom_m77'
        with self.assertRaises(ValueError):
            F.project(self.base, create=self.mkdir, exclusive=self.exclusive)

    def test_selection_keeps_existing_native_operations(self):
        fixture = listings.FileListSourceTests()
        fixture.setUp()
        sel = fixture.selection
        old = {'11': self.base, '13': self.mkdir}
        sel['selected_runtime_provider_natives'] = old
        sel['unprovided_diagnostic_symbols'] = ['boom_m16', 'boom_m18']
        stub = fixture.stop.replace('boom_m17', 'boom_m16').replace('row41', 'row227')
        installed, remaining, record, delta = F.install(sel, stub + fixture.other, self.exclusive, {})
        self.assertEqual(remaining, fixture.other)
        self.assertEqual(F.Z.restore(remaining, record), stub + fixture.other)
        self.assertEqual(delta['removed_diagnostic_symbols'], ['boom_m16'])
        for key in old:
            self.assertEqual(installed['selected_runtime_provider_natives'][key], old[key])
        self.assertEqual(installed['selected_runtime_provider_natives']['16']['operation'], 9)


if __name__ == '__main__':
    unittest.main()
