"""Dependency expansion must cover virtual methods and newly visible constructors."""
import copy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'entry_closure', Path(__file__).resolve().parents[1] / 'scripts/original-entry-closure.py')
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)


def step(ids, lazy=()):
    methods = {uid: dict(class_id=7, name='<init>' if uid == 5 else 'call', descriptor='()V',
                         source_sha256='a' * 64, code_sha256=f'{uid:064x}') for uid in ids}
    selected = dict(selected_classes=[dict(class_id=7, source_sha256='a' * 64)],
                    selected_methods={str(i): row.copy() for i, row in methods.items()})
    row = dict(owner=7, method=5, descriptor='()V', available=True, target_emitted=True,
               source_sha256='a' * 64, code_sha256=f'{5:064x}')
    ready = 5 in methods
    projection = dict(verified=True, original_constructor_rows=1, changed_indices=[0],
                      added_ready_indices=[0] if ready else [], pending_method_UIDs=[] if ready else [5])
    entry = ' QWORD OFFSET provider_cinvoke_site0,0' if ready else ' QWORD 0,OFFSET boom_m5'
    assembly = 'boom_provider_constructor_selected_sites LABEL QWORD\n' + entry + '\nEND\n'
    constructors = dict(model=dict(records=[row]), projection=projection,
                        selection=selected, assembly=assembly)
    return dict(methods=methods, lazy_targets=list(lazy), frontiers=[],
                new_native_selections={'other': []}, constructors=constructors)


class EntryClosure(unittest.TestCase):
    def test_virtual_constructor_virtual(self):
        calls = []
        steps = iter([step([1, 3], ['boom_m4', 'boom_m2']), step([1, 2, 3, 4]),
                      step(range(1, 6), ['boom_m6']), step(range(1, 7))])

        def select(ids):
            calls.append(ids)
            return next(steps)

        result = X.walk([1], select, max_methods=6)
        self.assertEqual(calls, [(1,), (1, 2, 4), (1, 2, 4, 5), (1, 2, 4, 5, 6)])
        self.assertEqual(result['rounds'][1]['constructors'], [5])
        self.assertEqual([r['method_id'] for r in result['requests']], list(range(1, 7)))
        self.assertTrue(result['fixed_point'])
        self.assertFalse(result['linked'] or result['executed'])

    def test_no_dependencies_preserves_input_and_root_order(self):
        item = step([1, 5])
        before = copy.deepcopy(item)
        result = X.walk([5, 1], lambda _: item)
        self.assertEqual(result['rounds'][0]['explicit'], [5, 1])
        self.assertEqual(item, before)

    def test_invalid_roots_and_limits_never_select(self):
        for roots, limit in [([], 1), ([1, 1], 2), ([True], 3), ([-1], 4), ([2**32], 2),
                             ([1, 2], 1), ([1], True)]:
            with self.subTest(roots=roots, limit=limit), self.assertRaises(ValueError):
                X.walk(roots, lambda _: self.fail('Unexpected selection'), max_methods=limit)

    def test_budget_counts_direct_and_pending_methods(self):
        for item in [step([1, 2]), step([1, 2], ['boom_m3']), step([1, 2, 5])]:
            with self.assertRaisesRegex(ValueError, 'budget'):
                X.walk([1], lambda _: item, max_methods=2)

    def test_rejects_stale_or_non_method_targets(self):
        for labels in [['boom_m1'], ['boom_m02'], ['boom_m2', 'boom_m2'], ['boom_m2_body'],
                       ['boom_m4294967296'], ['boom_batch_initialize_7'], [None]]:
            with self.subTest(labels=labels), self.assertRaises(ValueError):
                X.walk([1], lambda _: step([1], labels))

    def test_rejects_lost_direct_dependency_and_different_code(self):
        changed = step([1, 2, 3, 5])
        changed['methods'][2]['code_sha256'] = 'c' * 64
        for later in [step([1, 3, 5]), changed, step([1, 2])]:
            passes = iter([step([1, 2], ['boom_m3']), later])
            with self.assertRaises(ValueError):
                X.walk([1], lambda _: next(passes))

    def test_pending_constructor_cannot_change_identity(self):
        for key, value in [('class_id', 8), ('descriptor', '(J)V'), ('name', 'other'),
                           ('source_sha256', 'b' * 64), ('code_sha256', 'b' * 64)]:
            late = step([1, 5], ['boom_m6'])
            late['methods'][5][key] = value
            passes = iter([step([1]), late])
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'Constructor identity'):
                X.walk([1], lambda _: next(passes))

    def test_refuses_providers_and_frontiers(self):
        for change in [dict(new_native_selections={'JNI': [7]}), dict(frontiers=[{'symbol': 'pending'}])]:
            with self.assertRaisesRegex(ValueError, 'provider'):
                X.walk([1], lambda _: dict(step([1, 5]), **change))

    def test_stale_directory_or_missing_original(self):
        for key in ['projection', 'selection', 'assembly', 'model']:
            item = step([1])
            view = item['constructors']
            if key == 'projection':
                view[key]['verified'] = False
            if key == 'selection':
                view[key]['selected_methods']['1']['name'] = 'other'
            if key == 'assembly':
                view[key] = view[key].replace('boom_m5', 'boom_m6')
            if key == 'model':
                view[key]['records'][0]['target_emitted'] = False
            with self.subTest(key=key), self.assertRaises(ValueError):
                X.walk([1], lambda _: item)

    def test_incomplete_code_and_unknown_requested_method(self):
        item = step([1, 5])
        item['methods'][1]['code_sha256'] = ''
        for data in [step([5]), item]:
            with self.assertRaises(ValueError):
                X.walk([1], lambda _: data)


if __name__ == '__main__':
    unittest.main()
