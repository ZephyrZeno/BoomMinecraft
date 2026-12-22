"""Check the transition from unresolved callback traces to assembled providers."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('callback_admission', Path(__file__).resolve().parents[1]
                                            / 'scripts/original-callback-installation.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)


def ref(name):
    return dict(path=name, digest=name + '.digest')


def unit(name, old=None):
    return dict(role=name, object=ref(name), canonical_object=ref(name + '.canonical'),
                previous=ref(old) if old else None, complete_COFF_equal=True)


class CallbackInstallationTests(unittest.TestCase):
    def setUp(self):
        self.frame = unit('contiguous-frames', 'old-frames')
        self.table = unit('dispatch', 'old-table')
        self.installed = [ref(k) for k in ('old-frames', 'old-table', 'original')]
        self.labels = ['boom_trace_method51', 'boom_trace_method52']
        self.machine = dict(verified=True, linked=False, executed=False, all_imports_resolved=False,
                            actual_build=ref('build'), actual_PE=ref('pe'), units=[unit('caller'), unit('factory')],
                            exports=['a', 'b'], imports=['dispatch', 'other', 'runtime', 'frame0', *self.labels],
                            extra_owners=dict(dispatch=ref('old-table'), other=ref('original'), frame0=ref('old-frames')),
                            runtime_imports=['runtime'], absent_imports=self.labels.copy())
        self.trace = dict(verified=True, linked=False, executed=False, complete_candidate_imports=True,
                          actual_parent=ref('build'), actual_PE=ref('pe'), generated_rows=2,
                          units=[self.frame], added=self.labels.copy())
        self.objects = {
            'old-frames': ({'frame0'}, set()),
            'old-table': ({'dispatch', 'unrelated'}, set()),
            'original': ({'other'}, set()),
            'contiguous-frames': ({'frame0', *self.labels}, set()),
            'dispatch': ({'dispatch', 'unrelated', 'new'}, set()),
            'caller': ({'a'}, {'b', 'dispatch', 'frame0'}),
            'factory': ({'b'}, {'other', 'runtime', *self.labels}),
        }

    def resolve(self, **kwargs):
        options = dict(generated=[51, 52], replacements=[self.frame, self.table],
                       physical=self.installed, runtime_exports={'runtime'},
                       symbols=lambda obj: self.objects[obj['path']])
        return API.resolve(self.machine, self.trace, **dict(options, **kwargs))

    def test_resolves_generated_frames_and_replaced_tables(self):
        before = deepcopy(self.machine)
        actual = self.resolve()
        self.assertEqual(before, self.machine)
        self.assertTrue(actual['all_imports_resolved'])
        self.assertFalse(actual['linked'] or actual['executed'])
        self.assertEqual(actual['absent_imports'], [])
        self.assertEqual(actual['resolved_trace_imports'], self.labels)
        self.assertEqual(actual['extra_owners']['dispatch'], self.table['object'])
        self.assertEqual(actual['extra_owners']['other'], ref('original'))
        for name in ['frame0', *self.labels]:
            self.assertEqual(actual['extra_owners'][name], self.frame['object'])

    def test_unrelated_missing_symbols(self):
        self.machine['absent_imports'].append('extra')
        self.assertRaises(ValueError, self.resolve)

    def test_unreported_import(self):
        self.objects['factory'][1].add('new')
        self.assertRaises(ValueError, self.resolve)

    def test_missing_runtime_export(self):
        self.assertRaises(ValueError, self.resolve, runtime_exports=set())

    def test_old_image(self):
        self.trace['actual_PE'] = ref('other-image')
        self.assertRaises(ValueError, self.resolve)

    def test_unpaired_object(self):
        self.machine['units'][0]['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.resolve)

    def test_repeated_object_path(self):
        self.table['canonical_object'] = self.table['object'].copy()
        self.assertRaises(ValueError, self.resolve)

    def test_duplicate_method_or_wrong_identity(self):
        for methods in [[51, 51], [52, 53], [False, 52], [-1, 52], []]:
            with self.subTest(methods=methods):
                self.assertRaises(ValueError, self.resolve, generated=methods)

    def test_table_may_not_drop_an_unused_export(self):
        self.objects['dispatch'][0].remove('unrelated')
        self.assertRaises(ValueError, self.resolve)

    def test_frame_must_be_new(self):
        self.objects['old-frames'][0].add(self.labels[0])
        self.assertRaises(ValueError, self.resolve)

    def test_frame_not_in_new_object(self):
        self.objects['contiguous-frames'][0].remove(self.labels[0])
        self.assertRaises(ValueError, self.resolve)

    def test_same_trace_export_on_two_owners(self):
        self.objects['dispatch'][0].add(self.labels[1])
        self.assertRaises(ValueError, self.resolve)

    def test_generated_and_original_exports_may_not_overlap(self):
        self.objects['caller'][0].add('b')
        self.assertRaises(ValueError, self.resolve)

    def test_missing_replacement_for_frames(self):
        self.assertRaises(ValueError, self.resolve, replacements=[self.table])

    def test_same_predecessor_used_twice(self):
        self.assertRaises(ValueError, self.resolve,
                          replacements=[self.frame, self.table, unit('new-table', 'old-table')])

    def test_source_digest_changed(self):
        self.machine['extra_owners']['other']['digest'] = 'stale'
        self.assertRaises(ValueError, self.resolve)


if __name__ == '__main__':
    unittest.main()
