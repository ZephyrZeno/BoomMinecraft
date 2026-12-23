"""Distinguish propagated superclass initialization failures from ambiguous sites."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load

M = load('original-entry-constructor-factory')


class ConstructorFactory(unittest.TestCase):
    def setUp(self):
        self.context = dict(depth=0)
        parents = {'Leaf': 'Middle', 'Base': 'Object', 'Middle': 'Base', 'Object': None}
        classes = [dict(id=i, name=name, origin=dict(loader='app')) for i, name in enumerate(parents)]
        names = {c['name']: c for c in classes}
        self.sources = SimpleNamespace(classes=classes, lookup=lambda _, name: names.get(name),
                                       raw=lambda c: SimpleNamespace(name=c['name'], parent=parents[c['name']]))
        self.parents = parents
        self.rows = [dict(class_id=i, kind=0xb001, depth=4, UID=72, PC=0) for i in (0, 1, 2)]
        self.rows.append(dict(class_id=3, kind=0xb001, depth=2, UID=53, PC=10))

    def chain(self, rows, owner=1):
        return M.initializer_chain(self.sources, rows, owner, self.context)

    def test_chain_uses_direct_superclasses_instead_of_id_order(self):
        for rows in (self.rows, self.rows[::-1]):
            self.assertEqual(self.chain(rows), (self.rows[1], [1, 2, 0]))
        self.assertEqual(self.chain(self.rows[1:2]), (self.rows[1], [1]))

    def test_conflicting_rows(self):
        for change in (dict(PC=1), dict(UID=73), dict(kind=0), dict(class_id=1),
                       dict(class_id=-1), dict(class_id=4), dict(depth=5)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.chain([dict(self.rows[0], **change), *self.rows[1:]])
        for owner in (0, 2, 3):
            self.assertRaises(ValueError, self.chain, self.rows, owner)
        self.context['depth'] = 4
        self.assertRaises(ValueError, self.chain, self.rows)

    def test_disconnected_siblings_cycles_and_loader_changes(self):
        self.assertRaises(ValueError, self.chain, self.rows[:2])
        for name, parent in [('Leaf', 'Base'), ('Leaf', 'Other'), ('Base', 'Leaf'), ('Middle', 'Leaf')]:
            with self.subTest(parent=parent), patch.dict(self.parents, {name: parent}):
                self.assertRaises(ValueError, self.chain, self.rows)
        for change in (dict(loader='other'), dict(generated=True)):
            with patch.dict(self.sources.classes[2]['origin'], change):
                self.assertRaises(ValueError, self.chain, self.rows)

    def test_identical_entry_reports_required(self):
        fields = dict(context=self.context, main=17, distinct=False)
        obs = dict(actual_build='build', actual_PE='image', first_diagnostic_row=17, main_source_row=17,
                   original_Context=self.context, class_failures=dict(failed=len(self.rows), rows=self.rows))
        other = dict(obs)
        reports = [('a', 'first', obs, b''), ('b', 'second', other, b'')]
        with patch.object(M.ENTRY, '_entries', return_value=reports), \
                patch.object(M.ENTRY.DIAG.ROUTE, 'rows', return_value=fields):
            stop = M._reports(self.sources, {}, 1, 1)
            self.assertEqual(stop['initializer_chain'], [1, 2, 0])
            self.assertEqual(stop['corroboration'], {'a': 'first', 'b': 'second'})
            self.assertFalse(stop['implementation_observed'])
            for change in (dict(actual_PE='new'), dict(first_diagnostic_row=10), dict(actual_build='new'),
                           dict(class_failures=dict(failed=1, rows=[self.rows[1]]))):
                with patch.dict(other, change):
                    self.assertRaises(ValueError, M._reports, self.sources, {}, 1, 1)


if __name__ == '__main__':
    unittest.main()
