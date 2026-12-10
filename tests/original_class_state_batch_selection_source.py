"""Empty state cohorts are exact no-ops, not new Class/runtime implementations."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'state_selection_tests', ROOT / 'scripts/original-class-state-batch-selection-source.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def fixture():
    old = {key: 'same-' + key for key in M.OLD.A.IDENTITIES}
    old.update({key: {} for key in M.OLD.A.MAPS})
    old.update(selected_classes=[dict(class_id=0, name='Existing', diagnostic=None,
                                     fields=[], dependencies=[], initializer=None)],
               unprovided_diagnostic_symbols=[])
    text = ('option casemap:none\n.data?\nboom_probe_static_roots LABEL QWORD\n'
            'PUBLIC boom_batch_class_failure_root0\nboom_batch_class_failure_root0 QWORD ?\n'
            '.const\nboom_probe_static_root_count QWORD 1\n'
            'boom_java_class_initialization_map LABEL QWORD\n'
            ' QWORD OFFSET boom_class0,0\n QWORD 0,OFFSET boom_batch_initialize_1\nEND\n')
    return old, text


class StateSelectionTests(unittest.TestCase):
    def setUp(self):
        self.old, self.text = fixture()
        self.new = copy.deepcopy(self.old)

    def project(self, **kw):
        args = dict(physical=self.text, old=self.old, new=self.new,
                    compiler_initialization_source='', root_count=1, defined={'boom_class0'})
        args.update(kw)
        return M.class_state_delta(**args)

    def test_whole_source_and_root_bank_are_exact(self):
        before = copy.deepcopy(self.old)
        text, proof = self.project()
        self.assertEqual(text, self.text)
        self.assertEqual(M.restore(text, proof['edits']), self.text)
        self.assertEqual(proof['previous_Source_SHA256'], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(proof['new_Source_SHA256'], proof['previous_Source_SHA256'])
        self.assertEqual(proof['ordinary_roots_before'], proof['ordinary_roots_after'])
        self.assertEqual(proof['root_symbols'], [])
        self.assertEqual(proof['provided_data_symbols'], [])
        self.assertTrue(proof['empty_cohort_no_op'])
        self.assertFalse(proof['new_Class_or_static_storage_supplied'])
        self.assertEqual(self.old, before)

    def test_method_selection_can_grow_without_Class_storage(self):
        self.new['selected_methods']['9'] = {'class_id': 0, 'name': 'later'}
        text, proof = self.project()
        self.assertEqual(text, self.text)
        self.assertTrue(proof['empty_cohort_no_op'])
        self.assertFalse(proof['Native_executed'])

    def test_new_declarations_cannot_hide_in_an_empty_cohort(self):
        with self.assertRaises(ValueError):
            self.project(compiler_initialization_source='boom_s0_0 QWORD ?\n')

    def test_physical_root_count_must_match(self):
        for count in (0, 2, -1, True, '1'):
            with self.subTest(count=count), self.assertRaises(ValueError):
                self.project(root_count=count)

    def test_missing_or_duplicate_root_counter_rejected(self):
        line = 'boom_probe_static_root_count QWORD 1\n'
        for text in (self.text.replace(line, ''), self.text.replace(line, line * 2)):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.project(physical=text)

    def test_missing_or_duplicate_span_rejected(self):
        for marker in ('boom_probe_static_roots LABEL QWORD\n',
                       'boom_java_class_initialization_map LABEL QWORD\n'):
            for text in (self.text.replace(marker, ''), self.text.replace(marker, marker * 2)):
                with self.subTest(marker=marker), self.assertRaises(ValueError):
                    self.project(physical=text)

    def test_incomplete_or_non_LF_source_rejected(self):
        for text in (self.text.removesuffix('END\n'), self.text.replace('\n', '\r\n')):
            with self.assertRaises(ValueError):
                self.project(physical=text)

    def test_old_Class_state_cannot_change(self):
        self.new['selected_classes'][0]['name'] = 'Changed'
        with self.assertRaises(ValueError):
            self.project()

    def test_duplicate_Class_selection_rejected(self):
        self.new['selected_classes'] *= 2
        with self.assertRaises(ValueError):
            self.project()

    def test_old_identity_or_method_cannot_change(self):
        bad = copy.deepcopy(self.new)
        bad['source_classes_sha256'] = 'different'
        with self.assertRaises(ValueError):
            self.project(new=bad)
        self.old['selected_methods']['9'] = {'name': 'old'}
        self.new['selected_methods']['9'] = {'name': 'changed'}
        with self.assertRaises(ValueError):
            self.project()

    def test_empty_cached_declarations_are_empty(self):
        text, proof = M.cached_declarations([], {}, lambda ref: self.fail('Unexpected source read'))
        self.assertEqual(text, '')
        self.assertEqual((proof['classes'], proof['cells'], proof['original_units']), (0, 0, []))

    def test_nonempty_batch_matches_maintained_writer(self):
        state = dict(class_id=1, name='Added', diagnostic=None, dependencies=[], initializer=None,
                     fields=[dict(index=0, name='value', reference=True, constant=None)])
        self.new['selected_classes'].append(state)
        cached = ('boom_class1 DWORD 0434C4153h,2,0,0\n QWORD 0\n DWORD 1,0\n'
                  ' QWORD 0,0,0,OFFSET boom_batch_class_failure_root1\n'
                  'boom_s1_0 QWORD ?\nboom_batch_class_failure_root1 QWORD ?\n')
        expected, oldproof = M.OLD.class_state_delta(
            self.text, self.old, self.new, cached, root_count=1, defined={'boom_class0'})
        actual, proof = self.project(compiler_initialization_source=cached)
        self.assertEqual(actual, expected)
        self.assertEqual({k: v for k, v in proof.items() if k != 'empty_cohort_no_op'}, oldproof)
        self.assertFalse(proof['empty_cohort_no_op'])
        self.assertEqual(M.restore(actual, proof['edits']), self.text)


if __name__ == '__main__':
    unittest.main()
