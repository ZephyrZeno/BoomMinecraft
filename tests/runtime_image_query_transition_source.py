"""A namespace transition must not retain self-consistent stale query guards."""
from pathlib import Path
import copy
import importlib.util
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'query_transition_tests', ROOT / 'scripts/runtime-image-query-transition-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class TransitionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.old_tables, self.new_tables = {}, {}
        for key, raw, suffix in (
                ('type_rows', bytes(64), bytes(16)),
                ('name_rows', bytes(32), bytes(16)),
                ('name_units', b'A\0B\0', b'C\0')):
            self.old_tables[key] = self.write('old-' + key, raw)
            self.new_tables[key] = self.write('new-' + key, raw + suffix)
        self.previous = dict(
            verified=True, Source_only=True,
            profile='original_platform_runtime_image_loaded_query_v1',
            Source_epoch=100, type_capacity=4, name_capacity=2,
            loader_count=3, module_count=2, source_id='jdk:example',
            service_name='example/Service', service_class_id=1,
            candidate_class_ids=[2], excluded=[],
            rows=[dict(loader=1, name_id=1, class_id=2, module=1, flags=1,
                       name='example/Provider', methods=[])],
            original_Class_literals={'2': dict(type_id=2)},
            inputs=list(self.old_tables.values()))
        self.current = copy.deepcopy(self.previous)
        self.current.update(Source_epoch=101, type_capacity=5, name_capacity=3,
                            inputs=list(self.new_tables.values()))
        self.before = M.S.data_assembly(self.previous)
        self.pin = self.write('source', b'locked original source')

    def write(self, name, raw):
        path = self.folder / name
        path.write_bytes(raw)
        return M.S.P.artifact(path)

    def project(self, current=None, **changes):
        args = dict(previous_type_capacity=4, type_capacity=5, name_capacity=3,
                    Source_epoch=101, previous_tables=self.old_tables,
                    catalogue_ref=self.pin, selection_ref=self.pin,
                    original_reader=lambda _: b'', table_refs=self.new_tables,
                    jcls_ref=self.pin, literal_ref=self.pin)
        args.update(changes)
        with patch.object(M.S, 'qualify_family', return_value=(
                self.current if current is None else current)):
            return M.project(self.previous, self.before, **args)

    def test_actual_transition_requalifies_originals_and_checks_selected_guards(self):
        model, assembly, proof = self.project()
        self.assertEqual(model['rows'], self.previous['rows'])
        self.assertIn(' DWORD 5,3,3,2\n', assembly)
        self.assertTrue(proof['complete_original_Class_Code_and_JCLS_qualification_replayed'])
        self.assertTrue(proof['original_qualification_not_bypassed'])
        self.assertEqual(proof['selected_registry_guards']['guard_dimensions'],
                         dict(type_capacity=5, name_capacity=3, Source_epoch=101))
        self.assertFalse(proof['definition_admitted'])

    def test_self_consistent_old_query_is_not_current(self):
        with self.assertRaisesRegex(ValueError, 'selected registry generation'):
            M.require_current(self.previous, self.before,
                              type_capacity=5, name_capacity=3, Source_epoch=101)

    def test_wrong_selected_type_capacity_rejected(self):
        with self.assertRaises(ValueError):
            self.project(type_capacity=6)

    def test_wrong_selected_name_capacity_rejected(self):
        with self.assertRaises(ValueError):
            self.project(name_capacity=4)

    def test_qualifier_returning_wrong_epoch_rejected(self):
        with self.assertRaises(ValueError):
            self.project(current=dict(self.current, Source_epoch=102))

    def test_parent_namespace_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            self.project(previous_type_capacity=3)

    def test_type_contraction_rejected(self):
        with self.assertRaises(ValueError):
            self.project(type_capacity=3)

    def test_stale_epoch_still_rejected_by_original_qualifier(self):
        with self.assertRaises(ValueError):
            self.project(Source_epoch=100)

    def test_invalid_selected_guards_rejected(self):
        for key, values in dict(type_capacity=(0, True, 1 << 32),
                                name_capacity=(-1, False, 1 << 32),
                                Source_epoch=(0, True, 1 << 64)).items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.project(**{key: value})

    def test_whole_source_data_required(self):
        after = M.S.data_assembly(self.current)
        with self.assertRaises(ValueError):
            M.require_current(self.current, after + '; changed\n',
                              type_capacity=5, name_capacity=3, Source_epoch=101)

    def test_unqualified_model_rejected(self):
        for key in ('verified', 'Source_only'):
            bad = dict(self.current, **{key: False})
            with self.assertRaises(ValueError):
                M.require_current(bad, M.S.data_assembly(self.current),
                                  type_capacity=5, name_capacity=3, Source_epoch=101)

    def test_unrelated_profile_rejected(self):
        bad = dict(self.current, profile='unqualified-wider-family')
        with self.assertRaises(ValueError):
            M.require_current(bad, M.S.data_assembly(self.current),
                              type_capacity=5, name_capacity=3, Source_epoch=101)

    def test_changed_original_table_prefix_still_rejected(self):
        self.new_tables['type_rows'] = self.write('bad-types', b'\1' + bytes(79))
        with self.assertRaises(ValueError):
            self.project()

    def test_finite_query_coverage_cannot_expand(self):
        bad = copy.deepcopy(self.current)
        bad['rows'].append(dict(bad['rows'][0], class_id=3))
        with self.assertRaises(ValueError):
            self.project(current=bad)

    def test_original_method_facts_cannot_change(self):
        bad = copy.deepcopy(self.current)
        bad['rows'][0]['methods'] = [dict(uid=99)]
        with self.assertRaises(ValueError):
            self.project(current=bad)


if __name__ == '__main__':
    unittest.main()
