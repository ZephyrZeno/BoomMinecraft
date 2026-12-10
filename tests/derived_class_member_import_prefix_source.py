"""An import prefix must not be mistaken for a new implementation or header."""
from pathlib import Path
import importlib.util
import inspect
import hashlib
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'member_import_prefix', ROOT / 'scripts/derived-class-member-import-prefix-source.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class ImportPrefixTests(unittest.TestCase):
    def test_canonical_header(self):
        self.assertEqual(M.insertion_offset(M.HEADER + '.const\nEND\n'), len(M.HEADER))

    def test_retained_imports_stay_before_header(self):
        prefix = 'EXTERN boom_m17:PROC\nEXTERN boom_table:BYTE\n'
        old = prefix + M.HEADER + '.const\nEND\n'
        at = M.insertion_offset(old)
        added = 'EXTERN boom_m18:PROC\n'
        new = old[:at] + added + old[at:]
        self.assertEqual(new[:at], prefix + M.HEADER)
        self.assertEqual(new[:at] + new[at + len(added):], old)

    def test_foreign_or_defining_prefix_is_rejected(self):
        for prefix in ('PUBLIC boom_m1\n', 'boom_m1 PROC\n', 'boom_data QWORD ?\n',
                       'EXTERN other:PROC\n', 'EXTERN boom_x:QWORD\n', '; comment\n',
                       '\n', '.code\n', 'include other.inc\n', 'EXTERN boom_x:PROC\n\n'):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                M.insertion_offset(prefix + M.HEADER)

    def test_duplicate_prefix_name_including_different_kind(self):
        for second in ('PROC', 'BYTE'):
            with self.subTest(second=second), self.assertRaises(ValueError):
                M.insertion_offset('EXTERN boom_x:PROC\nEXTERN boom_x:' + second + '\n' + M.HEADER)

    def test_exact_single_lf_header_required(self):
        for text in ('', M.HEADER * 2, M.HEADER.replace('\n', '\r\n'),
                     'OPTION CASEMAP:NONE\n', M.HEADER + ';' + M.HEADER):
            with self.subTest(text=text), self.assertRaises(ValueError):
                M.insertion_offset(text)

    def test_nontext_rejected(self):
        for value in (None, b'option casemap:none\n', 17):
            with self.subTest(value=value), self.assertRaises(ValueError):
                M.insertion_offset(value)

    def test_projector_receives_one_exact_change_and_owned_binding(self):
        writer = lambda: None
        bindings = {'x': object()}
        def projector(given, edits, scope):
            self.assertIs(given, writer)
            self.assertEqual(edits, [(M.GUARD, 'at=MEMBER_IMPORT_OFFSET(c)')])
            self.assertIs(scope['MEMBER_IMPORT_OFFSET'], M.insertion_offset)
            self.assertIs(scope['x'], bindings['x'])
            return 'writer', 'inverse'
        self.assertEqual(M.project_writer(writer, projector, **bindings), ('writer', 'inverse'))
        self.assertNotIn('MEMBER_IMPORT_OFFSET', bindings)

    def test_binding_override_and_missing_callables_rejected(self):
        for writer, projector, bindings in ((None, lambda: None, {}),
                                             (lambda: None, None, {}),
                                             (lambda: None, lambda: None,
                                              {'MEMBER_IMPORT_OFFSET': lambda: 0})):
            with self.subTest(bindings=bindings), self.assertRaises(ValueError):
                M.project_writer(writer, projector, **bindings)

    def test_maintained_member_writer_has_one_reversible_seam(self):
        def load(name, filename):
            spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        members = load('prefix_test_members', 'derived-class-members-source.py')
        source = load('prefix_test_inverse', 'normal-lambda-initializer-source.py')
        writer = members.append_assemblies
        before = inspect.getsource(writer)
        scope = dict(writer.__globals__)
        projected, inverse = M.project_writer(writer, source.project)
        self.assertIs(writer, members.append_assemblies)
        self.assertEqual(writer.__globals__, scope)
        self.assertEqual(inspect.getsource(writer), before)
        self.assertTrue(inverse['whole_original_function_inverse'])
        self.assertEqual(inverse['original_function_SHA256'],
                         hashlib.sha256(before.encode()).hexdigest())
        self.assertEqual(inverse['edits'],
                         [{'before': M.GUARD, 'after': 'at=MEMBER_IMPORT_OFFSET(c)'}])
        self.assertIs(projected.__globals__['MEMBER_IMPORT_OFFSET'], M.insertion_offset)
        self.assertIs(projected.__globals__['require'], writer.__globals__['require'])


if __name__ == '__main__':
    unittest.main()
