"""Original STE insertion and source identity regressions; no game or JVM."""
from pathlib import Path
import copy
import importlib.util
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


API = load('original_STE_tests', ROOT / 'scripts/original-stack-trace-delta-source.py')
F = load('original_STE_fixtures', ROOT / 'tests/test_stack_trace_elements_source.py')


class OriginalFrameDeltaTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.text = '''option casemap:none
.const
boom_stack_trace_elements_pool DWORD 050455453h,1,2,128
ste_methods LABEL BYTE
 DWORD 1,0,0,1
 QWORD OFFSET boom_trace_method1,OFFSET old_name,0,0
 DWORD 3,0,0,0
 DWORD 5000,20,0,1
 QWORD OFFSET boom_trace_method5000,OFFSET generated_name,0,0
 DWORD 3,0,0,0
old_name LABEL WORD
 WORD 111,108,100
generated_name LABEL WORD
 WORD 103,101,110
END
'''
        self.path = Path(self.directory.name) / 'rom.asm'
        self.unit(self.text)
        self.contract = F.record('example/Original', 10, [], [dict(name='run', descriptor='()V', access=9,
            code=b'\0\xb1', lines=[(0, 11), (1, 12)])])
        self.contract['traces'] = [dict(id=1000, class_id=10, flags=0, code_length=2)]

    def unit(self, text):
        self.path.write_text(text, encoding='utf8', newline='\n')
        self.owner = dict(role='StackTraceElement-original-frame-ROM',
            assembly=API.R.artifact(self.path), object=API.R.artifact(self.path))

    def project(self):
        return API.project(self.owner, [self.contract])

    def test_merge_before_generated_uid_preserves_retained_rows_and_payload(self):
        plan, records = self.project()
        text = plan['text']
        _, _, rows = API.read_rows(text, 3)
        self.assertEqual(list(rows), [1, 1000, 5000])
        self.assertIn('old_name LABEL WORD\n WORD 111,108,100', text)
        self.assertIn('generated_name LABEL WORD\n WORD 103,101,110', text)
        self.assertIn(' DWORD 0,11\n DWORD 1,12', text)
        self.assertEqual(records[0]['file_name'], 'Example.java')
        self.assertTrue(plan['exact_complete_source_inverse'])
        self.assertEqual(plan['detail']['runtime_roots_added'], 0)

    def batches(self):
        original = self.owner['object']
        receipts = []
        for cid in (10, 2):
            contract = F.record('example/Batch' + str(cid), cid, [], [dict(
                name='run', descriptor='()V', access=9, code=b'\0\xb1', lines=[(0, 11), (1, 12)])])
            contract['traces'] = [dict(id=contract['Class']['method_ids'][0], class_id=cid,
                                       flags=0, code_length=2)]
            plan, records = API.project(self.owner, [contract])
            text = plan.pop('text')
            previous = self.owner['object']
            self.unit(text)
            unit = dict(role=self.owner['role'], previous=previous, object=self.owner['object'],
                        projected_sha256=API.R.sha(text), complete_COFF_equal=True)
            receipts.append(dict(verified=True, records=records, edits=plan, unit=unit))
        return text, (self.text, receipts, original, self.owner['object'], API.R.sha(text))

    def test_history_merge_matches_separate_inserts(self):
        final, args = self.batches()
        self.assertEqual(API.rebuild(*args), final)
        self.assertEqual(list(API.read_rows(final, 4)[2]), [1, 200, 1000, 5000])

    def test_history_must_follow_object_order(self):
        _, args = self.batches()
        args[1].reverse()
        self.assertRaises(ValueError, API.rebuild, *args)

    def test_history_must_end_at_installed_object(self):
        _, args = self.batches()
        self.assertRaises(ValueError, API.rebuild, *args[:3], args[2], args[-1])

    def test_history_preserves_payload(self):
        _, args = self.batches()
        args[1][0]['records'][0]['file_name'] = 'Other.java'
        self.assertRaisesRegex(ValueError, 'differs from installed', API.rebuild, *args)

    def test_history_checks_predecessor_count(self):
        _, args = self.batches()
        args[1][-1]['edits']['detail']['old_rows'] -= 1
        self.assertRaises(ValueError, API.rebuild, *args)

    def test_history_rejects_duplicate_frames(self):
        _, args = self.batches()
        batch = args[1][-1]
        batch['records'][0]['uid'] = 1000
        batch['edits']['detail']['added_UIDs'] = [1000]
        self.assertRaises(ValueError, API.rebuild, *args)

    def test_history_checks_externs(self):
        _, args = self.batches()
        args[1][0]['edits']['added_externs'].clear()
        self.assertRaises(ValueError, API.rebuild, *args)

    def test_history_needs_a_verified_pair(self):
        _, args = self.batches()
        args[1][0]['unit']['complete_COFF_equal'] = False
        self.assertRaises(ValueError, API.rebuild, *args)

    def test_changed_base_payload(self):
        _, args = self.batches()
        self.assertRaises(ValueError, API.rebuild, args[0].replace('111,108', '110,108'), *args[1:])

    def test_old_header_count_must_not_hide_extra_row(self):
        self.unit(self.text.replace('1,2,128', '1,1,128'))
        with self.assertRaisesRegex(ValueError, 'entire method directory'):
            self.project()

    def test_truncated_row_rejected(self):
        self.unit(self.text.replace(' QWORD OFFSET boom_trace_method5000,OFFSET generated_name,0,0\n DWORD 3,0,0,0\n',
            ' QWORD OFFSET boom_trace_method5000,OFFSET generated_name,0,0\n'))
        with self.assertRaisesRegex(ValueError, 'Row64'):
            self.project()

    def test_unsorted_retained_rows_rejected(self):
        self.unit(self.text.replace(' DWORD 1,0,0,1', ' DWORD 6000,0,0,1').replace('boom_trace_method1,', 'boom_trace_method6000,'))
        with self.assertRaisesRegex(ValueError, 'Sorted unique'):
            self.project()

    def test_existing_uid_cannot_be_overwritten(self):
        self.unit(self.text.replace(' DWORD 1,0,0,1', ' DWORD 1000,0,0,1').replace('boom_trace_method1,', 'boom_trace_method1000,'))
        with self.assertRaisesRegex(ValueError, 'replace retained'):
            self.project()

    def test_changed_class_bytes_rejected(self):
        self.contract['bytes'] += b'\0'
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.project()

    def test_wrong_trace_code_length_rejected(self):
        self.contract['traces'][0]['code_length'] = 1
        with self.assertRaisesRegex(ValueError, 'Trace row'):
            self.project()

    def test_generated_or_transformed_classes_rejected(self):
        for key in ('generated', 'transformed'):
            contract = copy.deepcopy(self.contract)
            contract['Class']['origin'][key] = dict(kind='fixture')
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'untransformed'):
                API.project(self.owner, [contract])

    def test_duplicate_contract_or_uid_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Unique untransformed'):
            API.project(self.owner, [self.contract, self.contract])

    def test_missing_sourcefile_remains_null(self):
        contract = F.record('example/NoFile', 11, [], [dict(name='nativeRun', descriptor='()V', access=0x109, code=None)], None)
        contract['traces'] = [dict(id=1100, class_id=11, flags=32, code_length=0)]
        plan, records = API.project(self.owner, [contract])
        self.assertIsNone(records[0]['file_name'])
        self.assertEqual(records[0]['lines'], [])
        self.assertIn('boom_trace_method1100,OFFSET original_ste_1100_text_0,0,0', plan['text'])


if __name__ == '__main__':
    unittest.main()
