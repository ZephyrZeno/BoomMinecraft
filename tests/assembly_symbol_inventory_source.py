"""Conservative symbol scanning must not span arbitrary blank-line regions."""
from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'assembly_inventory_tests', ROOT / 'scripts/assembly-symbol-inventory-source.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class InventoryTests(unittest.TestCase):
    def test_procedures_labels_and_data_are_definitions(self):
        text = 'boom_fn PROC\nboom_local:\nboom_fn ENDP\n'
        for directive in ('LABEL BYTE', 'QWORD ?', 'DWORD 0', 'WORD 0', 'BYTE 0', 'EQU 8'):
            text += 'boom_' + directive.split()[0] + ' ' + directive + '\n'
        result = M.inventory(text)
        self.assertEqual(len(result['definitions']), 8)
        self.assertEqual(result['missing'], [])

    def test_PUBLIC_is_not_a_definition(self):
        self.assertEqual(M.inventory('PUBLIC boom_missing\n')['missing'], ['boom_missing'])

    def test_undefined_tail_and_call_are_PROC_dependencies(self):
        prefix, result = M.external_prefix(' call boom_call\n jmp boom_tail\n QWORD OFFSET boom_data\n')
        self.assertEqual(result['missing'], ['boom_call', 'boom_data', 'boom_tail'])
        self.assertEqual(prefix, 'EXTERN boom_call:PROC\nEXTERN boom_data:BYTE\nEXTERN boom_tail:PROC\n')

    def test_declared_external_is_not_redeclared(self):
        self.assertEqual(M.external_prefix('\tEXTERN\tboom_call:PROC\n call boom_call\n')[0], '')

    def test_calls_cannot_cross_line_boundaries(self):
        result = M.inventory(' call\nboom_data QWORD ?\n jmp\nboom_other QWORD ?\n')
        self.assertEqual(result['calls'], [])
        self.assertEqual(result['missing'], [])

    def test_definition_cannot_take_a_directive_from_another_line(self):
        result = M.inventory('boom_undefined\n QWORD 0\n')
        self.assertEqual(result['definitions'], [])
        self.assertEqual(result['missing'], ['boom_undefined'])

    def test_large_cached_blank_line_run(self):
        text = ('\n' * 200000) + 'boom_table LABEL BYTE\n QWORD OFFSET boom_target\n'
        self.assertEqual(M.inventory(text)['missing'], ['boom_target'])

    def test_missing_declarations_change_no_assembly_body(self):
        original = 'boom_entry PROC\n call boom_target\nboom_entry ENDP\n'
        prefix, _ = M.external_prefix(original)
        candidate = prefix + original
        self.assertEqual(candidate[len(prefix):], original)
        self.assertEqual(M.inventory(candidate)['missing'], [])

    def test_comments_remain_conservative_lexical_references(self):
        self.assertEqual(M.inventory('; boom_comment is not an implementation\n')['missing'], ['boom_comment'])

    def test_non_LF_or_non_text_rejected(self):
        for text in ('boom_data DWORD 0\r\n', b'boom_data DWORD 0\n', None):
            with self.subTest(text=text), self.assertRaises(ValueError):
                M.inventory(text)

    def test_Trace_cohort_read_in_one_pass(self):
        text = '\n' * 200000
        for uid in (1, 2, 3):
            text += f'boom_trace_method{uid} DWORD {uid},8\n QWORD OFFSET boom_t4\n DWORD 5,4\n QWORD 0\n'
        self.assertEqual(M.original_trace_rows(text, [3, 1]), [
            dict(id=1, class_id=4, flags=8, code_length=5),
            dict(id=3, class_id=4, flags=8, code_length=5)])

    def test_Trace_duplicate_or_malformed_identity_rejected(self):
        text = 'boom_trace_method1 DWORD 1,8\n QWORD OFFSET boom_t4\n DWORD 5,4\n QWORD 0\n'
        cases = [text + text, text.replace(' DWORD 1,8', ' DWORD 2,8'),
                 text.replace('DWORD 5,4', 'DWORD 0,4'),
                 text.replace('DWORD 5,4', 'DWORD 65536,4'),
                 text.replace('DWORD 5,4', 'DWORD 5,6')]
        for bad in cases:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                M.original_trace_rows(bad, [1])

    def test_Trace_requested_scope_is_complete(self):
        text = 'boom_trace_method1 DWORD 1,8\n QWORD OFFSET boom_t4\n DWORD 5,4\n QWORD 0\n'
        for scope in ([], [1, 1], [True], [-1], ['1'], [1, 2]):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                M.original_trace_rows(text, scope)

    def test_Trace_flags_are_returned_without_granting_semantics(self):
        text = 'boom_trace_method1 DWORD 1,4294967295\n QWORD OFFSET boom_t4\n DWORD 5,4\n QWORD 0\n'
        self.assertEqual(M.original_trace_rows(text, [1])[0]['flags'], 4294967295)


if __name__ == '__main__':
    unittest.main()
