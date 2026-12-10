"""Retain header/import order; reject malformed prefixes and changed seams."""
from pathlib import Path
import importlib.util
import inspect
import hashlib
import types
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'named_import_prefix_tests', ROOT / 'scripts/named-member-import-prefix-source.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
require = M.H.require


def insertion(c):
    at=len('option casemap:none\n');require(c.startswith('option casemap:none\n'),'Known MASM header required')
    return at


def append_fixture(model, source):
    require(model.get('admitted') is True, 'Fixture metadata admission required')
    return M.append_assemblies(source), dict(whole_inverse=True)


class HeaderTests(unittest.TestCase):
    def test_original_header_offset_unchanged(self):
        self.assertEqual(M.header_end(M.HEADER + '.const\nEND\n'), len(M.HEADER))

    def test_explicit_import_prefix_is_retained(self):
        prefix = 'EXTERN boom_m42:PROC\nEXTERN boom_t5:BYTE\n'
        text = prefix + M.HEADER + '.const\nEND\n'
        at = M.header_end(text)
        added = 'EXTERN boom_m99:PROC\n'
        after = text[:at] + added + text[at:]
        self.assertTrue(after.startswith(prefix + M.HEADER))
        self.assertEqual(after[:at] + after[at + len(added):], text)

    def test_missing_or_duplicate_header_rejected(self):
        for text in ('END\n', M.HEADER * 2 + 'END\n'):
            with self.assertRaises(ValueError):
                M.header_end(text)

    def test_comments_blank_lines_and_directives_not_hidden(self):
        for prefix in ('\n', '; retained\n', '.code\n', 'PUBLIC boom_x\n'):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                M.header_end(prefix + M.HEADER + 'END\n')

    def test_only_supported_explicit_import_kinds(self):
        for prefix in ('EXTERN boom_x:QWORD\n', 'EXTERN foreign:PROC\n',
                       ' EXTERN boom_x:PROC\n', 'EXTERN boom_x:PROC ; comment\n'):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                M.header_end(prefix + M.HEADER + 'END\n')

    def test_duplicate_import_identity_rejected(self):
        for prefix in ('EXTERN boom_x:PROC\n' * 2,
                       'EXTERN boom_x:PROC\nEXTERN boom_x:BYTE\n'):
            with self.assertRaises(ValueError):
                M.header_end(prefix + M.HEADER + 'END\n')

    def test_non_LF_and_nontext_rejected(self):
        for source in (M.HEADER.replace('\n', '\r\n'), b'option casemap:none\n'):
            with self.assertRaises(ValueError):
                M.header_end(source)

    def test_case_sensitive_import_names_remain_distinct(self):
        prefix = 'EXTERN boom_x:PROC\nEXTERN boom_X:PROC\n'
        self.assertEqual(M.header_end(prefix + M.HEADER), len(prefix + M.HEADER))

    def test_real_source_projection_has_one_inverse(self):
        api = M.load('named-generated-class-members-source')
        original = api.M.append_assemblies
        before = inspect.getsource(original)
        projected, inverse = M.project(original)
        self.assertEqual(len(inverse['edits']), 1)
        self.assertIs(projected.__globals__['header_end'], M.header_end)
        self.assertNotEqual(inverse['projected_function_SHA256'], inverse['original_function_SHA256'])
        self.assertEqual(inverse['original_function_SHA256'], hashlib.sha256(before.encode()).hexdigest())
        self.assertEqual(inspect.getsource(original), before)

    def test_projected_insertion_executes_on_both_header_shapes(self):
        projected, proof = M.project(insertion)
        prefix = 'EXTERN boom_old:PROC\n'
        self.assertEqual(projected(M.HEADER), insertion(M.HEADER))
        self.assertEqual(projected(prefix + M.HEADER), len(prefix + M.HEADER))
        with self.assertRaises(ValueError):
            insertion(prefix + M.HEADER)
        self.assertTrue(proof['whole_original_function_inverse'])

    def test_changed_insertion_seam_rejected(self):
        def unrelated(model, sources):
            return model, sources
        with self.assertRaises(ValueError):
            M.project(unrelated)

    def test_append_uses_private_writer_and_preserves_module_globals(self):
        writer = types.SimpleNamespace(append_assemblies=insertion)
        api = types.SimpleNamespace(M=writer, append_assemblies=append_fixture)
        text = 'EXTERN boom_old:PROC\n' + M.HEADER
        result, proof, projection = M.append(api, dict(admitted=True), text)
        self.assertEqual(result, len(text))
        self.assertEqual(proof, dict(whole_inverse=True))
        self.assertIs(writer.append_assemblies, insertion)
        self.assertIs(append_fixture.__globals__['M'], M)
        self.assertFalse(projection['published_module_globals_modified'])
        self.assertTrue(projection['member_and_Code_admission_rules_unchanged'])

    def test_append_still_runs_member_admission(self):
        writer = types.SimpleNamespace(append_assemblies=insertion)
        api = types.SimpleNamespace(M=writer, append_assemblies=append_fixture)
        with self.assertRaisesRegex(ValueError, 'Fixture metadata admission'):
            M.append(api, dict(admitted=False), M.HEADER)
        self.assertIs(writer.append_assemblies, insertion)
        self.assertIs(append_fixture.__globals__['M'], M)


if __name__ == '__main__':
    unittest.main()
