"""Offline context compaction must preserve every game-facing artifact field."""
from pathlib import Path
import copy
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'assembly_context_view', ROOT/'scripts/assembly-build-context-view.py')
M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)


def component():
    return dict(role='dispatch', object=dict(path='actual.obj', digest=dict(
        size=16, sha256='a'*64)), previous=dict(path='previous.obj'),
        assembly=dict(path='actual.asm'), canonical_object=dict(path='canonical.obj'),
        imports=['external_method'], exports=['actual_method'],
        layout=dict(ClassID=116391, offsets=[8, 16, 24]),
        complete_COFF_equal=True)


class ViewTests(unittest.TestCase):
    def test_symbol_queries_restore_exact_original_lists_once(self):
        original = component(); calls = []
        def resolve():
            calls.append('read'); return original
        unit = M.SymbolUnit(M.unit_view(original), resolve)
        self.assertEqual(unit.get('unknown', 'default'), 'default')
        self.assertEqual(unit['layout'], original['layout'])
        self.assertEqual(calls, [])
        self.assertIn('exports', unit)
        self.assertEqual(unit.get('imports', []), original['imports'])
        self.assertEqual(unit['exports'], original['exports'])
        self.assertEqual(calls, ['read'])

    def test_symbol_fallback_rejects_another_object_identity(self):
        original = component(); wrong = copy.deepcopy(original)
        wrong['object']['digest']['sha256'] = 'b'*64
        unit = M.SymbolUnit(M.unit_view(original), lambda: wrong)
        with self.assertRaises(ValueError):
            unit.get('exports', [])

    def test_absent_original_symbol_list_preserves_default_behavior(self):
        original = component(); original.pop('exports')
        unit = M.SymbolUnit(M.unit_view(original), lambda: original)
        self.assertNotIn('exports', unit)
        self.assertEqual(unit.get('exports', ['fallback']), ['fallback'])
        with self.assertRaises(KeyError):
            unit['exports']

    def test_runtime_layout_and_artifact_fields_cannot_be_dropped(self):
        source = component(); before = copy.deepcopy(source)
        result = M.unit_view(source)
        self.assertNotIn('imports', result); self.assertNotIn('exports', result)
        self.assertEqual(result, {k: v for k, v in source.items()
                                  if k not in ('imports', 'exports')})
        self.assertEqual(source, before)
        result['layout']['offsets'].append(32)
        self.assertEqual(source['layout']['offsets'], [8, 16, 24])

    def test_new_code_keeps_exports_needed_by_link_policy(self):
        source = component(); source.pop('previous')
        self.assertEqual(M.unit_view(source, retain_new_symbols=True), source)
        replaced = component()
        self.assertNotIn('exports', M.unit_view(replaced, retain_new_symbols=True))

    def test_object_order_and_duplicate_component_views_remain_exact(self):
        source = dict(verified=True, objects=['first.obj', 'second.obj'],
                      units=[component()], new_units=[component()],
                      changed_units=[component()], Source_epoch=123)
        result = M.document_view(source)
        self.assertEqual(result['objects'], source['objects'])
        self.assertEqual(result['Source_epoch'], 123)
        for key in ('units', 'new_units', 'changed_units'):
            self.assertEqual(result[key][0]['object'], source[key][0]['object'])

    def test_named_owner_map_keeps_all_owner_identities(self):
        source = dict(verified=True, units={'dispatch': component()},
                      actual_build=dict(path='build.json'))
        result = M.document_view(source)
        self.assertEqual(set(result['units']), {'dispatch'})
        self.assertEqual(result['actual_build'], source['actual_build'])
        self.assertEqual(result['units']['dispatch']['canonical_object'],
                         source['units']['dispatch']['canonical_object'])

    def test_unverified_or_malformed_inputs_fail_before_compaction(self):
        for source in ({}, dict(verified=False), dict(verified=True, units=1),
                       dict(verified=True, units=[dict(role='missing-object')])):
            with self.subTest(source=source), self.assertRaises(ValueError):
                M.document_view(source)

    def test_loader_rejects_unknown_or_unverified_schema_without_io(self):
        class IO:
            @staticmethod
            def read(ref):
                return dict(verified=True, schema='unknown')
            @staticmethod
            def checked(ref):
                raise AssertionError('Unknown schema reached input access')
        with self.assertRaises(ValueError):
            M.load_context(IO, {})


if __name__ == '__main__':
    unittest.main()
