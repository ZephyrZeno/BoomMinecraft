"""Bind File.mkdir only when the native and its existing list provider agree."""
from copy import deepcopy
import unittest

import windows_file_list_source as listing


F = listing.F


class FileCreateTests(unittest.TestCase):
    def setUp(self):
        self.wrapper = listing.Wrapper()
        self.wrapper.body = bytes.fromhex('b80011 41 2a 2b b60002 3604 20 b80012 1504 ac')
        self.wrapper.target.update(name='createDirectory0', descriptor=F.CREATE_DESC)
        self.method = dict(access=1, name='createDirectory', descriptor=F.CREATE_DESC)
        native = dict(owner=F.OWNER, class_id=9, class_sha256='class', source_id='jdk:java.base',
                      loader='bootstrap', method=11, operation=7, name='list0', access=258,
                      descriptor=F.DESC, diagnostic_row=224)
        aliases = dict(WFQ_FS_LAYOUT='boom_layout9', WFQ_FILE_LAYOUT='boom_layout10', WFQ_FILE_CLASS=10,
                       WFQ_PATH_OFFSET=0, WFQ_PATH_INDEX=0, WFQ_STRING_LAYOUT='boom_layout14',
                       WFQ_LENGTH='boom_m98', WFQ_CHARS='boom_m99')
        self.original = dict(verified=True, native=native, aliases=aliases, path_field=12, array=dict(id=70),
                             query_object={'digest': 'object'})
        self.create = deepcopy(self.original)
        self.create['native'].update(method=13, operation=8, name='createDirectory0',
                                     descriptor=F.CREATE_DESC, diagnostic_row=225)

    def test_original_call_after_blocker_begin(self):
        site, _ = F.call_site(self.wrapper, self.method, 8)
        self.assertEqual(site, dict(PC=6, CP=2, opcode=182))

    def test_list_and_create_are_not_interchangeable(self):
        with self.assertRaises(ValueError):
            F.call_site(self.wrapper, self.method)
        self.wrapper.target.update(name='list0', descriptor=F.DESC)
        with self.assertRaises(ValueError):
            F.call_site(self.wrapper, self.method, 8)

    def test_creation_is_opt_in_and_has_a_distinct_adapter(self):
        readonly = F.project(self.original)
        combined = F.project(self.original, create=self.create)
        for name in ('WFL_ENABLE_CREATE EQU 1', 'EXTERN CreateDirectoryW:PROC',
                     'PUBLIC boom_m13_native', 'EXTERN boom_trace_method13:BYTE'):
            self.assertNotIn(name, readonly)
            self.assertEqual(combined.count(name), 1)
        for source in (readonly, combined):
            self.assertEqual(source.count('PUBLIC boom_m11_native'), 1)
            self.assertEqual(source.count('wfq_nt_path PROC PRIVATE FRAME'), 1)

    def test_same_source_and_path_required(self):
        for key in ('path_field', 'query_object', 'array', 'aliases'):
            wrong = deepcopy(self.create)
            wrong[key] = None
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.project(self.original, create=wrong)

    def test_declaration_and_owner_must_be_exact(self):
        for key, value in (('class_sha256', 'other'), ('class_id', 16), ('loader', 'application'),
                           ('operation', 7), ('method', 11), ('descriptor', F.DESC), ('diagnostic_row', 224)):
            wrong = deepcopy(self.create)
            wrong['native'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.project(self.original, create=wrong)


if __name__ == '__main__':
    unittest.main()
