"""Large blank runs must not alter statement ownership or import classification."""
from pathlib import Path
import hashlib
import importlib.util
import inspect
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'projection_lexical_tests', ROOT / 'scripts/original-source-projection-lexical-source.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def scan(body):
    definitions=set(re.findall(r'(?m)^\s*(boom_\w+)(?::|\s+(?:PROC|LABEL|QWORD|DWORD|WORD|BYTE)\b)',body))
    calls=set(re.findall(r'(?m)^\s*(?:call|jmp)\s+(boom_\w+)\b',body));imports=set(re.findall(r'\bboom_\w+\b',body))-definitions
    return definitions, calls, imports


class LexicalTests(unittest.TestCase):
    def setUp(self):
        self.fast, self.proof = M.project(scan)

    def test_valid_source_matches_original(self):
        for gap in ('', '\n', '\n\n', '\t\n\n'):
            body = ('boom_fn PROC\n call boom_other\n' + gap
                    + '\t jmp\tboom_tail\nboom_fn ENDP\n'
                    + 'boom_label:\n QWORD OFFSET boom_data\n'
                    + 'boom_storage QWORD ?\n')
            with self.subTest(gap=gap):
                self.assertEqual(self.fast(body), scan(body))

    def test_large_blank_region_scans_exact_statements(self):
        body = 'boom_fn PROC\n' + '\n' * 200000 + ' ret\nboom_fn ENDP\n call boom_target\n'
        self.assertEqual(self.fast(body), ({'boom_fn'}, {'boom_target'}, {'boom_target'}))

    def test_call_cannot_take_an_operand_from_another_line(self):
        definitions, calls, imports = self.fast(' call\nboom_data QWORD ?\n')
        self.assertEqual(definitions, {'boom_data'})
        self.assertEqual(calls, set())
        self.assertEqual(imports, set())

    def test_definition_cannot_take_a_directive_from_another_line(self):
        definitions, calls, imports = self.fast('boom_absent\n DWORD 0\n')
        self.assertEqual(definitions, set())
        self.assertEqual(imports, {'boom_absent'})

    def test_PUBLIC_and_EXTERN_are_not_definitions(self):
        definitions, calls, imports = self.fast('PUBLIC boom_a\nEXTERN boom_b:BYTE\n')
        self.assertEqual(definitions, set())
        self.assertEqual(imports, {'boom_a', 'boom_b'})

    def test_exact_function_source_inverse_and_original_unchanged(self):
        original = inspect.getsource(scan)
        projected, inverse = M.project(scan)
        self.assertEqual(inspect.getsource(scan), original)
        self.assertTrue(inverse['whole_original_function_inverse'])
        self.assertEqual(inverse['original_function_SHA256'], hashlib.sha256(original.encode()).hexdigest())
        self.assertEqual(inverse['edits'], [{'before': a, 'after': b} for a, b in M.EDITS])

    def test_real_producer_has_exact_two_seams(self):
        spec = importlib.util.spec_from_file_location(
            'lexical_real_original', ROOT / 'scripts/original-source-delta.py')
        original = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(original)
        before = inspect.getsource(original.project_code)
        projected, proof = M.project(original.project_code)
        self.assertEqual(len(proof['edits']), 2)
        self.assertEqual(inspect.getsource(original.project_code), before)
        self.assertIs(projected.__globals__['original_class'], original.original_class)


if __name__ == '__main__':
    unittest.main()
