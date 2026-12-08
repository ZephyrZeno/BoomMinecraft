import copy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('component_selection_test', Path(__file__).resolve().parents[1]/'scripts/runtime-component-selection-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


def ref(path, value=1):
    return dict(path=path, digest=dict(size=value, sha256=f'{value:064x}'))


class ComponentSelectionTests(unittest.TestCase):
    def setUp(self):
        self.old, self.keep, self.new = ref('old.obj'), ref('keep.obj'), ref('fresh.obj')
        self.current = [self.old, self.keep]
        self.required = dict(role='inherited-field-maps', object=self.new, previous=self.old)

    def test_omitted_required_metadata_is_automatically_selected(self):
        before = copy.deepcopy(self.current)
        result = S.compose(self.current, [], required_units=[self.required])
        self.assertEqual(result['objects'], [self.new, self.keep])
        self.assertEqual(result['replaced_roles'], ['inherited-field-maps'])
        self.assertEqual(self.current, before)

    def test_offered_and_required_same_component_is_not_duplicated(self):
        result = S.compose(self.current, [self.required], required_units=[self.required])
        self.assertEqual(len(result['selected_units']), 1)
        self.assertEqual(result['objects'].count(self.new), 1)

    def test_already_installed_component_is_exact_idempotent_plan(self):
        result = S.compose([self.new, self.keep], [], required_units=[self.required])
        self.assertEqual(result['unchanged_roles'], ['inherited-field-maps'])
        self.assertEqual(result['replaced_roles'], [])

    def test_missing_or_changed_predecessor_fails(self):
        for current in [[self.keep], [ref('old.obj', 2), self.keep]]:
            with self.assertRaises(ValueError): S.compose(current, [], required_units=[self.required])

    def test_conflicting_role_duplicate_path_or_overwrite_fails(self):
        bad = dict(self.required, object=ref('other.obj'))
        with self.assertRaises(ValueError): S.compose(self.current, [bad], required_units=[self.required])
        with self.assertRaises(ValueError): S.compose([self.old, ref('OLD.OBJ')], [], required_units=[])
        with self.assertRaises(ValueError): S.compose(self.current, [], required_units=[dict(self.required, object=self.old)])

    def test_new_component_and_forged_installed_digest(self):
        extra = dict(role='new-runtime-support', object=ref('support.obj'))
        result = S.compose(self.current, [extra], required_units=[self.required])
        self.assertEqual(result['added_roles'], ['new-runtime-support'])
        with self.assertRaises(ValueError): S.compose([ref('fresh.obj', 2), self.keep], [], required_units=[self.required])


if __name__ == '__main__':
    unittest.main()
