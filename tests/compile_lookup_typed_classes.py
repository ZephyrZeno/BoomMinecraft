"""Typed startup compilation must keep the caller, original class and template together."""
from contextlib import contextmanager
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'compile-lookup-typed-classes.py'
spec = importlib.util.spec_from_file_location('compile_typed_tests', path)
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


class TypedCompilation(unittest.TestCase):
    def setUp(self):
        self.context = dict(actual_parent_ref='server', current_PE='image', current_compiler='tool',
                            namespace_ref='old', namespace=dict(templates=[dict(index=0)], all_slots=[1, 2]))
        self.refs = dict(namespace='new', preparation='prep')
        self.definition = dict(verified=True, capture='capture', class_file='original')
        self.pre = dict(verified=True, family='long', selected_target='server', selected_PE='image',
                        proof=self.definition.copy())
        self.prep = dict(verified=True, actual_parent='server', compiler_receipt='tool', compiler='compiler',
                         capture='capture', namespace='new', definition_source='proof')
        self.emission = dict(verified=True, family='long', actual_parent='server', compiler_receipt='tool',
                             compiler='compiler', source_preparation='prep', namespace='new')
        self.local = dict(source_families=['long'], definition_source='proof', old_namespace='old',
                          class_file='original', templates=[dict(index=0), dict(index=1)],
                          slots=[3, 4], all_slots=[1, 2, 3, 4], new_failure_root_spans=['root'])

    def check(self):
        return C.check_definition(self.context, self.refs, self.pre, self.prep, self.emission,
                                  self.local, self.definition)

    def test_emitted_families_use_their_own_route(self):
        for family in C.GEN.EMIT.RESERVE:
            with self.subTest(family=family):
                self.pre['family'] = self.emission['family'] = family
                self.local['source_families'] = [family]
                self.assertEqual(self.check(), family)

    def test_rejects_foreign_image_or_compiler(self):
        for record, key in ((self.pre, 'selected_PE'), (self.prep, 'actual_parent'),
                            (self.emission, 'compiler_receipt'), (self.prep, 'compiler')):
            original = record[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                record[key] = 'stale'
                self.check()
            record[key] = original

    def test_rejects_new_family_for_a_different_carrier(self):
        self.emission['family'] = 'bound_long'
        with self.assertRaises(ValueError):
            self.check()

    def test_rejects_other_request_from_same_server(self):
        self.prep['capture'] = 'other'
        with self.assertRaises(ValueError):
            self.check()

    def test_rejects_changed_class_or_template(self):
        for key, value in (('class_file', 'foreign'), ('old_namespace', 'other'),
                           ('templates', [dict(index=0), dict(index=2)]),
                           ('templates', [dict(index=1), dict(index=1)]),
                           ('all_slots', [2, 1, 3, 4]), ('slots', []), ('new_failure_root_spans', [])):
            old = self.local[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.local[key] = value
                self.check()
            self.local[key] = old

    def test_supplied_source_is_reused_inside_provider_scope(self):
        sources = object()
        adapter = SimpleNamespace(assembly=lambda src, arg: (src, arg))
        self.assertEqual(C.ASM.render_support(adapter, {}, sources, 'input'), (sources, 'input'))

    def test_batch_without_sources_opens_and_closes_one_scope(self):
        events = []

        @contextmanager
        def scope(batch, plan):
            events.append((batch, plan))
            try:
                yield
            finally:
                events.append('close')

        def render(sources, arg):
            events.append((sources, arg))
            raise ValueError('invalid definition')

        provider = SimpleNamespace(S=SimpleNamespace(base_scope=scope), Sources=lambda *args: 'loaded')
        support = SimpleNamespace(F=SimpleNamespace(C=provider), assembly=render)
        context = dict(prefix=dict(base=dict(batch='batch', plan='plan')))
        with self.assertRaisesRegex(ValueError, 'invalid definition'):
            C.ASM.render_support(support, context, None, 'call')
        self.assertEqual(events, [(Path('batch'), Path('plan')), ('loaded', 'call'), 'close'])


if __name__ == '__main__':
    unittest.main()
