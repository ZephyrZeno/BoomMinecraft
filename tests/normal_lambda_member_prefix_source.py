"""Member import placement cannot discard or normalize the owned Source prefix."""
from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('member_prefix_source', ROOT/'scripts/normal-lambda-member-prefix-source.py')
M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def legacy_offset(c):
    at=len('option casemap:none\n');require(c.startswith('option casemap:none\n'),'Known MASM header required')
    return at


class PrefixTests(unittest.TestCase):
    def test_canonical_owner_keeps_identical_insertion_offset(self):
        text = M.HEADER + 'EXTERN boom_old:PROC\n.const\nEND\n'
        self.assertEqual(M.member_import_offset(text), legacy_offset(text))

    def test_actual_readiness_import_shape_keeps_complete_prefix_and_tail(self):
        prefix = 'EXTERN boom_m221454:PROC\nEXTERN boom_m221428:PROC\n'
        tail = 'EXTERN boom_normal_method_pool:BYTE\n.const\nEND\n'
        text = prefix + M.HEADER + tail
        at = M.member_import_offset(text)
        projected = text[:at] + 'EXTERN boom_m549642:PROC\n' + text[at:]
        self.assertEqual(projected, prefix + M.HEADER + 'EXTERN boom_m549642:PROC\n' + tail)

    def test_unqualified_or_mutable_prefix_is_rejected(self):
        for prefix in ('.code\n', '.data\n', 'PUBLIC boom_m1\n', 'boom_value QWORD 0\n',
                       'EXTERN boom_m1:PROC', 'EXTERN boom_m1:UNKNOWN\n',
                       'EXTERN boom_m1:PROC\nEXTERN boom_m1:PROC\n', ' ; comment\n'):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                M.member_import_offset(prefix + M.HEADER + '.const\nEND\n')

    def test_missing_duplicate_or_noncanonical_header_is_rejected(self):
        for text in ('', '.const\nEND\n', M.HEADER + M.HEADER, M.HEADER.replace('\n', '\r\n'), None):
            with self.subTest(text=text), self.assertRaises(ValueError):
                M.member_import_offset(text)

    def test_source_projection_preserves_default_behavior_and_globals(self):
        before = dict(legacy_offset.__globals__)
        function, proof = M.project(legacy_offset)
        self.assertEqual(function(M.HEADER), legacy_offset(M.HEADER))
        prefixed = 'EXTERN boom_m1:PROC\n' + M.HEADER
        self.assertEqual(function(prefixed), len(prefixed))
        with self.assertRaises(ValueError):
            legacy_offset(prefixed)
        self.assertTrue(proof['whole_original_function_inverse'])
        self.assertTrue(proof['only_member_import_insertion_offset_changed'])
        self.assertFalse(proof['game_runtime_modified'])
        self.assertEqual(dict(legacy_offset.__globals__), before)

    def test_unrecognized_writer_is_rejected(self):
        with self.assertRaises(ValueError):
            M.project(require)


if __name__ == '__main__':
    unittest.main()
