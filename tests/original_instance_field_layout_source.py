"""Reference-first storage retains every original instance declaration."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('field_layout_under_test', ROOT / 'scripts/original-instance-field-layout-source.py')


class FieldLayoutTests(unittest.TestCase):
    def setUp(self):
        self.fields = [dict(name='constant', descriptor='I', access=24),
                       dict(name='first', descriptor='Ljava/lang/Object;', access=4),
                       dict(name='flag', descriptor='Z', access=66),
                       dict(name='last', descriptor='Ljava/util/Set;', access=66)]
        self.own = [dict(owner=7, index=i, **self.fields[i]) for i in (1, 3, 2)]

    def test_reference_first_layout_is_a_complete_bijection(self):
        snapshot = copy.deepcopy((self.own, self.fields))
        proof = F.inventory(self.own, self.fields, 7)
        self.assertEqual(proof['original_instance_slots'], [1, 2, 3])
        self.assertEqual(proof['packed_instance_slots'], [1, 3, 2])
        self.assertFalse(proof['layout_or_offsets_modified'])
        self.assertEqual((self.own, self.fields), snapshot)
        self.assertTrue(F.matches(self.own, self.fields, 7))

    def test_empty_and_static_only_classes(self):
        self.assertTrue(F.matches([], [], 7))
        self.assertTrue(F.matches([], [self.fields[0]], 7))

    def test_rejects_missing_duplicated_static_or_foreign_field(self):
        for own in (self.own[:-1], self.own + [self.own[0]],
                    self.own + [dict(owner=7, index=0, **self.fields[0])],
                    [dict(row, owner=8) for row in self.own]):
            with self.subTest(own=own), self.assertRaises(ValueError):
                F.inventory(own, self.fields, 7)

    def test_rejects_changed_slot_name_descriptor_or_access(self):
        for key, value in (('index', 2), ('index', True), ('name', 'other'),
                           ('descriptor', 'J'), ('access', 2), ('owner', True)):
            own = copy.deepcopy(self.own)
            own[0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.inventory(own, self.fields, 7)

    def test_rejects_incomplete_inputs(self):
        for own, fields, cid in (([{}], self.fields, 7), (self.own, [{}], 7),
                                  (self.own, self.fields, True), (None, self.fields, 7)):
            with self.subTest(own=own), self.assertRaises(ValueError):
                F.inventory(own, fields, cid)

    def test_both_qualifiers_have_exact_source_inverses(self):
        for name in ('bootstrap-original-class-source', 'runtime-module-definition-source'):
            original = load('field_layout_' + name, ROOT / 'scripts' / (name + '.py'))
            projected, inverse = F.project(original.qualify)
            self.assertEqual(projected.__name__, 'qualify')
            self.assertTrue(inverse)
            self.assertEqual(projected.__globals__['original_own_fields_match'], F.matches)

    def test_rejects_unrelated_projector(self):
        with self.assertRaises(ValueError):
            F.project(F.matches)


if __name__ == '__main__':
    unittest.main()
