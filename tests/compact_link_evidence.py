"""Compact link evidence must preserve all producer and address checks."""
from copy import deepcopy
import unittest

from management_library import load


K = load('compact-link-evidence')


class DeferredReferences(unittest.TestCase):
    def setUp(self):
        self.known = {'entry': 101, 'data': 404}
        self.pending = [('entry', 101, 'code'), ('data', 404, 'code'), ('entry', 101, 'anchors')]
        self.spans = [('code', 2), ('storage', 0), ('anchors', 1)]

    def check(self):
        return K.resolve(self.known, self.pending, self.spans)

    def test_references_are_checked_in_order_without_retaining_the_lists(self):
        first = self.check()
        self.assertEqual([r['count'] for r in first.values()], [2, 0, 1])
        self.pending[:2] = reversed(self.pending[:2])
        second = self.check()
        self.assertNotEqual(first['code'], second['code'])
        self.assertEqual(first['anchors'], second['anchors'])
        self.assertEqual(set(second['code']), {'count', 'sha256'})

    def test_wrong_address_at_a_repeat_or_missing_target(self):
        self.pending[-1] = ('entry', 404, 'anchors')
        self.assertRaises(ValueError, self.check)
        self.pending[-1] = ('absent', 101, 'anchors')
        self.assertRaises(ValueError, self.check)

    def test_outside_declared_span_or_wrong_owner(self):
        for spans in [[('code', 2)], [('code', 3)], [('code', 4)], [('code', -1)],
                      [('code', 2), ('code', 0), ('anchors', 1)]]:
            with self.subTest(spans=spans):
                self.assertRaises(ValueError, K.resolve, self.known, self.pending, spans)

    def test_invalid_relative_address(self):
        for value in (None, -1, False, 0, 1 << 32):
            with self.subTest(value=value):
                self.assertRaises(ValueError, K.resolve, {'entry': value},
                                  [('entry', value, 'code')], [('code', 1)])


class Reports(unittest.TestCase):
    def setUp(self):
        self.row = dict(verified=True, role='entry', runtime_function_count=1,
                        runtime_functions=[(11, 19, 99)], external_symbols=['target'],
                        sections=[dict(relocations=2, all_bytes_and_named_targets_exact=True)],
                        relocation_count=2,
                        all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True)

    def test_digests_change_with_the_original_tables(self):
        before = deepcopy(self.row)
        a = K.summarize(self.row)
        self.assertEqual(before, self.row)
        self.assertNotIn('external_symbols', a)
        self.assertNotIn('runtime_functions', a)
        self.assertEqual(a['external_symbol_count'], 1)
        self.row.update(runtime_functions=[(11, 20, 99)], external_symbols=['alternative'])
        b = K.summarize(self.row)
        self.assertNotEqual(a['runtime_functions_sha256'], b['runtime_functions_sha256'])
        self.assertNotEqual(a['external_symbols_sha256'], b['external_symbols_sha256'])

    def test_report_requires_complete_materialization(self):
        for change in (dict(verified=False), dict(relocation_count=1), dict(runtime_function_count=0)):
            self.assertRaises(ValueError, K.summarize, dict(self.row, **change))
        self.row['sections'][0]['all_bytes_and_named_targets_exact'] = False
        self.assertRaises(ValueError, K.summarize, self.row)

    def test_bss_has_separate_file_and_loader_zero_ranges(self):
        sizes = dict(bytes=48, file_backed_zero_bytes=16, loader_zero_fill_bytes=32)
        section = dict(section='.bss', initial_BSS=sizes)
        self.row['sections'].append(section)
        self.assertEqual(K.summarize(self.row)['relocation_count'], 2)
        sizes['loader_zero_fill_bytes'] = 31
        self.assertRaises(ValueError, K.summarize, self.row)
        sizes['loader_zero_fill_bytes'] = 32
        section['relocations'] = 1
        self.assertRaises(ValueError, K.summarize, self.row)


class ComponentIdentities(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c = [dict(path=name + '.obj', digest=name) for name in 'abc']
        self.old = {'iterator': self.a, 'table': self.b}
        self.add = dict(role='iterator', object=self.c, previous=None)
        self.alias = {'iterator': 'map-iterator'}

    def test_explicit_addition_preserves_both_objects(self):
        current = [self.a, self.b, self.c]
        self.assertRaises(ValueError, K.components, [self.add], self.old, current)
        rows = K.components([self.add], self.old, current, additions=self.alias)
        self.assertEqual(rows['iterator']['object'], self.a)
        self.assertEqual(rows['map-iterator']['object'], self.c)
        self.assertEqual(rows['map-iterator']['source_role'], 'iterator')
        self.assertEqual(self.add['role'], 'iterator')

    def test_replacements_must_name_the_exact_predecessor(self):
        replace = dict(self.add, previous=self.a)
        self.assertEqual(K.components([replace], self.old, [self.b, self.c])['iterator'], replace)
        self.assertRaises(ValueError, K.components, [replace], self.old, [self.b, self.c], additions=self.alias)
        self.assertRaises(ValueError, K.components, [dict(replace, previous=self.b)], self.old, [self.b, self.c])
        self.assertRaises(ValueError, K.components, [replace], self.old, [self.a, self.b, self.c])

    def test_missing_duplicate_or_aliased_objects(self):
        for current in ([self.b, self.c], [self.a, self.b, self.c, self.c]):
            self.assertRaises(ValueError, K.components, [self.add], self.old, current, additions=self.alias)
        self.assertRaises(ValueError, K.components, [self.add], self.old, [self.a, self.b, self.c],
                          additions={'iterator': 'table'})
