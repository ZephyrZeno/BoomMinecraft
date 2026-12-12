"""Tests for carrying a pending-method inventory through native service changes."""
from pathlib import Path
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/retained-provider-list-source.py'
spec = importlib.util.spec_from_file_location('test_provider_list', path)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class ProviderTests(unittest.TestCase):
    def read(self, ref):
        return self.rows[ref]

    def setUp(self):
        method = dict(name='open0', operation=0, method=40)
        self.rows = {
            'original': dict(verified=True, namespace='A', pending_original_provider_methods=[5, 2]),
            'link': dict(verified=True, namespace='A', parent='original', native_Source='extension',
                         added_object_count=0),
            'extension': dict(verified=True, namespace='A', actual_parent='original',
                              Java_IDs_and_roots_unchanged=True, old_source_inverse_exact=True,
                              method=method, facts=dict(native=method), only_changed_operation='open0', inputs=[])}
        self.images = ['link', 'original']

    def test_preserve_order_and_origin(self):
        carried = F.replay(self, self.images)
        self.assertEqual(carried['origin'], 'original')
        self.assertEqual(carried['pending_original_provider_methods'], [5, 2])
        self.assertEqual(carried['changed_methods'], [40])

    def test_recompute_after_a_pending_method_changes(self):
        self.rows['original']['pending_original_provider_methods'].append(40)
        with self.assertRaisesRegex(ValueError, 'Recompute'):
            F.replay(self, self.images)

    def test_reject_conflicting_evidence(self):
        self.rows['link']['pending_original_provider_methods'] = [2, 5]
        with self.assertRaises(ValueError):
            F.replay(self, self.images)

    def test_reject_foreign_owner(self):
        self.rows['extension']['actual_parent'] = 'other'
        with self.assertRaises(ValueError):
            F.replay(self, self.images)

    def test_reject_changed_namespace_or_diagnostic(self):
        self.rows['link']['namespace'] = 'B'
        with self.assertRaises(ValueError):
            F.replay(self, self.images)
        self.rows['link'].update(namespace='A', diagnostic_only=True)
        with self.assertRaises(ValueError):
            F.replay(self, self.images)

    def test_require_exact_native_and_diagnostic_pair(self):
        self.rows['binding'] = dict(native=dict(method=14))
        source = dict(native_Source='binding', new_native_implementations=1,
                      source_delta=dict(verified_unchanged_prefix_and_explicit_additions=True,
                          new_method_ids=[], new_diagnostic_symbols=[], removed_diagnostic_symbols=['boom_m14'],
                          changed_top_level_keys=['selected_runtime_provider_natives', 'unprovided_diagnostic_symbols'],
                          source_map_added_counts=dict(selected_runtime_provider_natives=1),
                          source_map_additions=dict(selected_runtime_provider_natives={
                              '14': dict(method=14, qualified_Source='binding')})))
        self.assertEqual(F.changed_methods(self, source), {14})
        source['source_delta']['removed_diagnostic_symbols'] = ['boom_m15']
        with self.assertRaises(ValueError):
            F.changed_methods(self, source)


if __name__ == '__main__':
    unittest.main()
