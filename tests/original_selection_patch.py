"""Round-trip small source selections and reject unsupported parent changes."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HERE = Path(__file__).resolve().parent
patch = load('selection_patch', HERE.parent / 'scripts/original-selection-patch.py')
fixture = load('selection_fixture', HERE / 'original_source_delta.py')


class OriginalSelectionPatchTests(unittest.TestCase):
    def setUp(self):
        self.ref = {'path': 'parent.json', 'digest': {'sha256': 'a' * 64}}
        self.before = dict(fixture.selection(), requested_method_roots=[1], exports=['boom_m1'])
        self.after = deepcopy(self.before)
        self.after['selected_classes'].append(dict(class_id=2, fields=[]))
        self.after['selected_methods']['2'] = dict(class_id=2, name='added', descriptor='()V')
        self.after['selected_function_sha256']['boom_m2'] = 'b' * 64
        self.after['selected_Class_literals']['new-null'] = None
        self.after['exports'].append('boom_m2')
        self.after['requested_method_roots'].append(2)
        self.after['unprovided_diagnostic_symbols'] = ['boom_m3']

    def read(self, ref):
        if ref != self.ref:
            raise ValueError('Unverified parent')
        return self.before

    def delta(self):
        return patch.create(self.ref, self.after, read=self.read)

    def test_json_round_trip_stores_only_additions(self):
        saved = deepcopy(self.before)
        delta = json.loads(json.dumps(self.delta()))
        self.assertEqual(delta['additions']['selected_Class_literals'], {'new-null': None})
        self.assertEqual(list(delta['additions']['selected_methods']), ['2'])
        self.assertEqual(delta['tails'], dict(requested_method_roots=[2], exports=['boom_m2']))
        self.assertEqual(delta['retired'], self.before['unprovided_diagnostic_symbols'])
        self.assertEqual(delta['pending'], ['boom_m3'])
        self.assertEqual(patch.restore(delta, read=self.read), self.after)
        self.assertEqual(saved, self.before)

    def test_empty_patch(self):
        delta = patch.create(self.ref, self.before, read=self.read)
        self.assertEqual(delta['additions'], {})
        self.assertEqual(patch.restore(delta, read=self.read), self.before)

    def test_reject_reordered_prefix(self):
        for key in ('selected_classes', 'exports', 'requested_method_roots'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                patch.create(self.ref, {**self.after, key: self.after[key][::-1]}, read=self.read)

    def test_reject_changes_outside_supported_fields(self):
        for change in (dict(extra=None), dict(objects=[]), dict(selected_methods={}),
                       dict(unprovided_diagnostic_symbols=['b', 'a']),
                       dict(unprovided_diagnostic_symbols=['a', 'a'])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                patch.create(self.ref, {**self.after, **change}, read=self.read)

    def test_verify_parent_on_read_and_match_reconstructed_selection(self):
        delta = self.delta()
        with self.assertRaisesRegex(ValueError, 'Unverified parent'):
            patch.restore(dict(delta, previous_source={}), read=self.read)
        self.before['exports'].append('stale')
        with self.assertRaisesRegex(ValueError, 'digest differs'):
            patch.restore(delta, read=self.read)

    def test_never_shadow_parent_facts_or_add_arbitrary_keys(self):
        for key, rows in [('selected_methods', self.after['selected_methods']),
                          ('selected_Class_literals', {'old-null-literal': None}),
                          ('unsupported', {'code': 1}), ('selected_methods', {})]:
            delta = self.delta()
            delta['additions'][key] = rows
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'selection map'):
                patch.restore(delta, read=self.read)

    def test_reject_malformed_or_edited_patch(self):
        delta = self.delta()
        for change in (dict(schema=True), dict(schema=2), dict(extra=None), dict(classes=None),
                       dict(tails={}), dict(tails=dict(delta['tails'], exports=None)),
                       dict(pending=['boom_m3', 'boom_m3']), dict(retired=['unknown']),
                       dict(selection_sha256='0' * 64), dict(additions={})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                patch.restore({**delta, **change}, read=self.read)

    def test_tampered_method_body_changes_digest(self):
        delta = self.delta()
        delta['additions']['selected_methods']['2']['descriptor'] = '()Z'
        with self.assertRaisesRegex(ValueError, 'digest differs'):
            patch.restore(delta, read=self.read)


if __name__ == '__main__':
    unittest.main()
