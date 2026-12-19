"""Verify the generated failure cells and the two complete root enumerations."""
from pathlib import Path
import tempfile
import unittest

from normal_lambda_package_instance_source import ROOT, load


R = load('test_lambda_roots', ROOT / 'scripts/normal-lambda-root-registration.py')


class LambdaRootRegistration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / '.boom', prefix='failure-root-test-')
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'entry.asm'
        self.scope = dict(total_spans=11, selected_spans=1, selected_cells=3)
        self.bank = dict(symbol='boom_test_bank', count=2, kind='strong_oop')
        self.records = [dict(type_id=i, class_id=i, origin={'generated': True},
                             class_failure_root_initial=0, class_initialization_state_initial=0)
                        for i in (21, 22)]
        self.span = dict(self.bank, type_ids=[21, 22])
        self.code = ''.join(f"""EXTERN boom_lambda_failure_root{i}:BYTE
PUBLIC boom_class{i}
boom_class{i} DWORD 0434C4153h,2,0,0
 QWORD OFFSET boom_lambda_initialize{i}
 DWORD {i},0
 QWORD 0,0,0,OFFSET boom_lambda_failure_root{i}
""" for i in (21, 22))
        self.entry = """OPTION CASEMAP:NONE
PUBLIC boom_selected_provider_root_spans
boom_selected_provider_root_spans LABEL QWORD
 QWORD OFFSET boom_original_bank,3
PUBLIC boom_selected_provider_root_span_count
boom_selected_provider_root_span_count QWORD 1
PUBLIC boom_selected_provider_root_cell_count
boom_selected_provider_root_cell_count QWORD 3
.code
boom_provider_native_roots_full_snapshot PROC FRAME
 sub rsp,232
 .allocstack 232
 .endprolog
 mov r10,rcx
 mov r11d,edx
 mov QWORD PTR [rsp+32],r8
"""
        for i, (name, count) in enumerate(R.COFF.STANDARD_SOURCE_SPANS + [R.COFF.PRIMORDIAL_SPAN]):
            self.entry += (f' lea rax,{name}\n mov QWORD PTR [rsp+{48+16*i}],rax\n'
                           f' mov rax,QWORD PTR [{count}]\n mov QWORD PTR [rsp+{56+16*i}],rax\n')
        self.entry += """ lea rax,boom_original_bank
 mov QWORD PTR [rsp+208],rax
 mov QWORD PTR [rsp+216],3
 lea rcx,[rsp+48]
 mov edx,11
 mov r8,r10
 mov r9d,r11d
 call boom_provider_native_roots_snapshot
 add rsp,232
 ret
boom_provider_native_roots_full_snapshot ENDP
main PROC
 ret
main ENDP
END
"""

    def append(self):
        self.path.write_bytes(self.entry.encode('ascii'))
        unit = dict(role='test-entry', assembly=R.ASM.artifact(self.path), object={})
        return R._append(R.ASM.Edit(unit), self.bank, self.scope)

    def test_owning_array_is_one_span(self):
        result = self.append()
        new = result['text']
        self.assertTrue(result['exact_complete_source_inverse'])
        self.assertEqual(R.SCOPE.selected_spans(new), [('boom_original_bank', 3), ('boom_test_bank', 2)])
        self.assertEqual(result['detail']['selected_cells'], 5)
        self.assertEqual(result['detail']['total_spans'], 12)
        self.assertIn(' sub rsp,248\n .allocstack 248\n', new)
        self.assertIn(' mov QWORD PTR [rsp+232],2\n', new)
        self.assertIn(' add rsp,248\n ret\n', new)
        self.assertTrue(new.endswith('main PROC\n ret\nmain ENDP\nEND\n'))

    def test_adjacent_aliases_have_distinct_offsets(self):
        aliases = R._aliases(self.records, self.span, self.code)
        self.assertEqual([(r['symbol'], r['offset_cells']) for r in aliases],
                         [('boom_lambda_failure_root21', 0), ('boom_lambda_failure_root22', 1)])

    def test_wrong_alias_and_initializer(self):
        for key in ('OFFSET boom_lambda_failure_root21', 'OFFSET boom_lambda_initialize21'):
            with self.subTest(symbol=key):
                self.assertRaises(ValueError, R._aliases, self.records, self.span,
                                  self.code.replace(key, key[:-2] + '22'))

    def test_class_order_and_count_are_significant(self):
        for span in (dict(self.span, count=1), dict(self.span, type_ids=[22, 21])):
            self.assertRaises(ValueError, R._aliases, self.records, span, self.code)

    def test_disallows_seeded_failure(self):
        self.records[0]['class_failure_root_initial'] = 1
        self.assertRaises(ValueError, R._aliases, self.records, self.span, self.code)

    def test_stale_linked_counts(self):
        for key in self.scope:
            self.scope[key] += 1
            self.assertRaises(ValueError, self.append)
            self.scope[key] -= 1

    def test_no_duplicate_registration(self):
        self.entry = self.append()['text']
        self.scope.update(total_spans=12, selected_spans=2, selected_cells=5)
        self.assertRaises(ValueError, self.append)

    def test_wrong_dynamic_bank_rejected(self):
        self.entry = self.entry.replace('boom_java_properties_root_count', 'boom_java_class_root_count')
        self.assertRaises(ValueError, self.append)

    def test_corrupt_count_store_rejected(self):
        self.entry = self.entry.replace('[rsp+216],3', '[rsp+216],2')
        self.assertRaises(ValueError, self.append)

    def test_mismatched_stack_unwind_rejected(self):
        self.entry = self.entry.replace('.allocstack 232', '.allocstack 216')
        self.assertRaises(ValueError, self.append)


if __name__ == '__main__':
    unittest.main()
