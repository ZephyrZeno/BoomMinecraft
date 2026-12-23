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


class InitializerCallback(unittest.TestCase):
    def setUp(self):
        self.source = M.CAPTURED.CTOR.F.BASE.C
        self.host = dict(id=3, origin=dict(sha256='original'))
        self.caller = dict(UID=5, name='a', descriptor='(I)V', access=0x100a, Code_SHA256='body')
        method = dict(method=5, class_id=3, class_sha256='original', name='a',
                      descriptor='(I)V', access=0x100a, code_sha256='body')
        self.label = 'boom_batch_call_3_7_186'
        self.contract = dict(rule=self.source.RULE, host=dict(class_id=3), constant=7,
                             binding_label=self.label, captures=[], implementation_member=method,
                             implementation=dict(reference_kind=6),
                             source_instruction=dict(method=6, name='<clinit>', descriptor='()V',
                                                     pc=0, code_sha256='init'))
        self.record = dict(type_id=8, contract=self.contract)
        self.namespace = dict(all_normal_additions=[self.record])
        self.initializer = dict(class_id=3, name='<clinit>', descriptor='()V',
                                source_sha256='original', code_sha256='init')
        self.selection = dict(selected_methods={'6': self.initializer}, unprovided_diagnostic_symbols=[self.label])

    def check(self, assembly='', replay=None):
        with patch.object(self.source, 'site', return_value=replay or self.contract) as site:
            result = M._initializer_callback(None, self.selection, self.namespace,
                                             self.host, self.caller, assembly)
            site.assert_called_once_with(None, self.host, 7)
            return result

    def test_retained_callback_can_replace_original_stop(self):
        proof = self.check('PUBLIC boom_batch_call_3_77_186\n')
        self.assertEqual((proof['type_id'], proof['implementation'], proof['label']), (8, 5, self.label))
        self.assertFalse(proof['execution_inferred'])

    def test_retained_diagnostic_is_rejected(self):
        self.assertRaisesRegex(ValueError, 'diagnostic', self.check, 'PUBLIC ' + self.label + '\n')

    def test_namespace_must_identify_only_one_factory(self):
        for records in ([], [self.record, dict(self.record, type_id=9)]):
            with self.subTest(count=len(records)), patch.dict(self.namespace, all_normal_additions=records):
                self.assertRaisesRegex(ValueError, 'ambiguous', self.check)

    def test_static_synthetic_is_required(self):
        for bit in (2, 8, 0x1000):
            with patch.dict(self.caller, access=self.caller['access'] ^ bit):
                self.assertRaisesRegex(ValueError, 'synthetic', self.check)

    def test_changed_implementation(self):
        for change in (dict(name='b'), dict(Code_SHA256='other'), dict(descriptor='()V')):
            with patch.dict(self.caller, change):
                self.assertRaisesRegex(ValueError, 'original method', self.check)

    def test_changed_initializer(self):
        for change in (dict(code_sha256='other'), dict(source_sha256='other'), dict(class_id=4)):
            with patch.dict(self.initializer, change):
                self.assertRaisesRegex(ValueError, 'selected initializer', self.check)

    def test_changed_bootstrap(self):
        self.assertRaisesRegex(ValueError, 'bootstrap', self.check, replay=dict(self.contract, constant=8))
        with patch.dict(self.contract, captures=['I']):
            self.assertRaisesRegex(ValueError, 'bootstrap', self.check)


if __name__ == '__main__':
    unittest.main()
