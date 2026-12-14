"""Batch interface directory tests with shared dependencies and shared JARs."""
import copy
import importlib.util
from pathlib import Path
import unittest

import named_annotation_archive_source as fixtures


spec = importlib.util.spec_from_file_location(
    'interface_archive', Path(__file__).resolve().parents[1] / 'scripts/generated-interface-archive-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class InterfaceArchive(unittest.TestCase):
    def setUp(self):
        original = fixtures.AnnotationArchive()
        original.setUp()
        self.f = original
        self.origins = [*original.archive['origins'], original.origin]
        self.entries = []
        for uid, sid, dependencies in [(3, 'first.jar', [7]), (6, 'new.jar', [7, 3]),
                                       (1, 'new.jar', [7, 6, 3])]:
            raw = bytes([uid]) * (12 + 4 * uid)
            name = f'p/Interface{uid}'
            digest = F.A.digest(raw)
            row = dict(original.new, class_id=uid, name=name, name_id=uid,
                       original_Class_SHA256=digest, dependencies=dependencies,
                       dependency_count=len(dependencies))
            catalogue = dict(id=uid, name=name, origin=dict(source_id=sid, sha256=digest))
            self.entries.append((row, raw, catalogue))

    def extend(self):
        f = self.f
        return F.extend(f.definition, f.book, f.packed, f.blob, f.archive, f.names,
                        self.entries, self.origins, 12)

    def test_independent_class_matcher_and_archive_orderings(self):
        f = self.f
        prior = copy.deepcopy((f.definition, f.book, f.archive))
        dm, book, packed, blob, archive, names = self.extend()
        self.assertEqual(prior, (f.definition, f.book, f.archive))
        self.assertEqual([r['class_id'] for r in dm['rows']], [1, 3, 6, 7])
        self.assertEqual([r['class_id'] for r in book['classes']], [1, 3, 7, 6])
        self.assertEqual([r['class_id'] for r in archive['rows']], [1, 3, 7, 6])
        self.assertEqual([r['origin_index'] for r in archive['rows']], [1, 0, 0, 1])
        self.assertEqual(archive['local_manifest_pools'], ['new_pool'])
        self.assertEqual(dm['dependencies'], [7, 7, 3, 7, 6, 3])
        self.assertEqual(archive['dependencies'], dm['dependencies'])
        self.assertTrue(blob.startswith(f.blob) and names.startswith(f.names))
        F.L.validate_definition(dm, book, F.L.validate_matcher(book, packed, blob))
        for row in archive['rows']:
            self.assertEqual(dm['rows'][row['definition_index']]['class_id'], row['class_id'])
            self.assertEqual(book['classes'][row['matcher_index']]['class_id'], row['class_id'])
        self.assertTrue(all(r['definition_state_initialized'] is False for r in dm['rows']))

    def test_requires_parents_before_children(self):
        self.entries.reverse()
        with self.assertRaisesRegex(ValueError, 'out-of-order'):
            self.extend()

    def test_rejects_preinitialized_or_substituted_entry(self):
        row = self.entries[-1][0]
        for key, value in [('definition_state_initialized', True), ('original_Class_SHA256', 'a'*64),
                           ('defining_loader', 0), ('dependency_count', 0), ('parent', 7)]:
            with self.subTest(key=key):
                old, row[key] = row[key], value
                with self.assertRaises(ValueError):
                    self.extend()
                row[key] = old

    def test_rejects_missing_origin_and_corrupted_old_span(self):
        self.origins.pop()
        with self.assertRaises(ValueError):
            self.extend()
        self.origins.append(self.f.origin)
        self.f.archive['rows'][0]['byte_length'] -= 1
        with self.assertRaisesRegex(ValueError, 'byte range'):
            self.extend()

    def test_diamond_keeps_each_ancestor_once(self):
        rows = [dict(uid=1, interfaces=[2, 3]), dict(uid=2, interfaces=[4]),
                dict(uid=3, interfaces=[4]), dict(uid=4, interfaces=[])]
        ordered, holders = F.inheritance(rows, 1)
        self.assertEqual([r['uid'] for r in ordered], [4, 2, 3, 1])
        self.assertEqual(holders[1], [2, 4, 3])
        self.assertEqual(rows[0]['interfaces'], [2, 3])

    def test_duplicate_cycle_missing_and_unreachable_are_rejected(self):
        for edges in [[[1]], [[2]], [[2, 2], []], [[2], [1]], [[], []]]:
            with self.subTest(edges=edges), self.assertRaises(ValueError):
                F.inheritance([dict(uid=i + 1, interfaces=v) for i, v in enumerate(edges)], 1)


if __name__ == '__main__':
    unittest.main()
