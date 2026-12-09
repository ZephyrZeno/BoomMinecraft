"""Named-Class export-budget tests; not original game execution evidence."""
from pathlib import Path
import copy
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'named_code_exports_tests', ROOT / 'scripts/named-generated-code-pe-exports-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def fixture():
    hidden = dict(type_id=3, methods=[dict(id=10)], static_field=dict(id=20))
    named = dict(type_id=4, class_id=4, definition_profile=M.N.PROFILE,
                 hidden=False, class_data_present=False,
                 methods=[dict(id=11+i, class_id=4, ordinal=i) for i in range(2)],
                 fields=[dict(id=21)])
    namespace = dict(slots=[hidden], all_slots=[hidden], all_normal_additions=[],
                     templates=[dict(index=0)], definition_capacity=1,
                     definition_type_base=3, type_capacity=5, method_capacity=13,
                     field_capacity=22, old_type_capacity=4, old_method_capacity=11,
                     old_field_capacity=21, named_additions=[named],
                     all_named_additions=[named], new_HCD_slots=0, new_HCD_templates=0)
    unit = dict(exports=['boom_m11', 'boom_m11_body', 'boom_m12', 'boom_m12_body'])
    return namespace, unit


class NamedCodeExportTests(unittest.TestCase):
    def test_complete_named_code_stays_link_visible_without_extra_exports(self):
        ns, unit = fixture()
        before = copy.deepcopy(ns)
        lines = ['/EXPORT:entry', '"all-code.obj"']
        out, proof = M.project(lines, ns, unit)
        self.assertEqual(out, lines)
        self.assertEqual(ns, before)
        self.assertEqual(proof['link_public_only_Code_symbols'], sorted(unit['exports']))
        self.assertEqual(proof['ordinary_Class_ID'], 4)
        self.assertFalse(proof['runtime_admission_granted'])

    def test_required_observer_uses_only_its_explicit_export(self):
        ns, unit = fixture()
        out, proof = M.project(['/EXPORT:entry'], ns, unit, required=['observer'])
        self.assertEqual(out, ['/EXPORT:entry', '/EXPORT:observer'])
        self.assertEqual(proof['added_exports'], ['observer'])
        self.assertEqual(proof['new_hidden_slots'], 0)

    def test_ordinal_capacity_is_preserved_for_named_classes_too(self):
        ns, unit = fixture()
        lines = ['/EXPORT:e'+str(i) for i in range(M.P.MAX_EXPORTS)]
        self.assertEqual(M.project(lines, ns, unit)[0], lines)
        with self.assertRaises(ValueError):
            M.project(lines, ns, unit, required=['observer'])

    def test_hidden_or_non_tail_records_are_rejected(self):
        for key, value in [('hidden', True), ('class_data_present', True),
                           ('definition_profile', 'hidden'), ('class_id', 3)]:
            ns, unit = fixture()
            ns['named_additions'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.project([], ns, unit)
        ns, unit = fixture()
        ns['new_HCD_templates'] = 1
        with self.assertRaises(ValueError):
            M.project([], ns, unit)

    def test_wrong_method_or_field_reservations_are_rejected(self):
        for key, value in [('old_method_capacity', 10), ('old_field_capacity', 20)]:
            ns, unit = fixture()
            ns[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.project([], ns, unit)
        ns, unit = fixture()
        ns['named_additions'][0]['methods'][1]['ordinal'] = 0
        with self.assertRaises(ValueError):
            M.project([], ns, unit)

    def test_missing_duplicate_and_foreign_code_symbols_are_rejected(self):
        ns, unit = fixture()
        for exports in [unit['exports'][:-1], unit['exports']+[unit['exports'][0]],
                        unit['exports'][:-1]+['foreign']]:
            with self.subTest(exports=exports), self.assertRaises(ValueError):
                M.project([], ns, dict(exports=exports))


if __name__ == '__main__':
    unittest.main()
