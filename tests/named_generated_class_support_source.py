"""Ordinary Class support source contracts, separate from runtime execution."""
import copy
import importlib.util
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

Fixture = load('named_support_fixture', HERE / 'named_generated_class_namespace_source.py')
API = load('named_support_test_api', HERE.parent / 'scripts/named-generated-class-support-source.py')


class NamedSupportTests(unittest.TestCase):
    def setUp(self):
        Fixture.NamedNamespaceTests.setUp(self)
        # This renderer's initial storage profile accepts reference statics.
        # Build an exact one-reference fixture instead of weakening that rule.
        old_ref = self.args[1]['input']['class_file']
        path = Path(old_ref['path'])
        blob = Fixture.class_bytes('p/Generated', 'p/Base', 0x31,
            [('m0', 'Ljava/lang/reflect/Method;', 0x1a)],
            [('<init>', 1), ('run', 1), ('<clinit>', 8)], ['p/I'])
        path.write_bytes(blob)
        old_ref['digest'] = dict(size=len(blob), sha256=Fixture.hashlib.sha256(blob).hexdigest())
        self.args[1]['fields'] = self.args[1]['fields'][:1]
        self.args[2]['definition']['fields'] = [21]
        self.args[2]['bindings'] = [dict(kind='OwnStaticField', constant=1, declared_slot=0, field_id=21),
            dict(kind='ClassLiteral', constant=2, class_type=4484, represented_type=4, label='fixture_literal_self'),
            dict(kind='ClassLiteral', constant=3, class_type=4484, represented_type=1, label='fixture_literal_parent')]

    def reserve(self):
        return Fixture.NamedNamespaceTests.reserve(self)

    def render(self):
        return API.render(self.reserve(), self.args[2], root_symbol='fixture_roots')

    def test_source_bound_support_has_real_parent_clinit_and_literals(self):
        text, model = self.render()
        self.assertEqual(model['root_cells'], 2)
        self.assertEqual(model['superclass_and_default_interface_initialization'], [1])
        self.assertEqual(model['initializer_body'], 'boom_m13_body')
        self.assertIn('call boom_m13_body', text)
        self.assertIn('lea rcx,boom_class1', text)
        self.assertIn('DWORD 1,1', text)
        self.assertIn('mov r8d,4', text)
        self.assertIn('mov r8d,1', text)
        self.assertNotIn('hidden', text.lower())
        self.assertNotIn('boom_m12 PROC', text)

    def test_missing_and_wrong_static_binding_rejected(self):
        saved = copy.deepcopy(self.args[2]['bindings'])
        self.args[2]['bindings'] = saved[1:]
        with self.assertRaises(ValueError): self.render()
        self.args[2]['bindings'] = saved
        self.args[2]['bindings'][0]['field_id'] += 1
        with self.assertRaises(ValueError): self.render()

    def test_ordinary_visible_frame_contract_rechecked(self):
        ns = self.reserve()
        ns['named_additions'][0]['methods'][1]['frame_flags'] = 20
        with self.assertRaises(ValueError): API.render(ns, self.args[2], root_symbol='fixture_roots')

    def test_constructor_and_code_identity_rechecked(self):
        ns = self.reserve()
        self.args[2]['methods'][0]['method_uid'] += 1
        with self.assertRaises(ValueError): API.render(ns, self.args[2], root_symbol='fixture_roots')

    def test_class_literal_symbol_collision_and_wrong_type_rejected(self):
        saved = copy.deepcopy(self.args[2]['bindings'])
        self.args[2]['bindings'][2]['label'] = saved[1]['label']
        with self.assertRaises(ValueError): self.render()
        self.args[2]['bindings'] = saved
        self.args[2]['bindings'][1]['represented_type'] = 999
        with self.assertRaises(ValueError): self.render()

    def test_initialization_interface_must_belong_to_original_hierarchy(self):
        ns = self.reserve()
        ns['named_additions'][0]['initialization_interfaces'] = [999]
        with self.assertRaises(ValueError): API.render(ns, self.args[2], root_symbol='fixture_roots')

    def test_root_symbol_rejects_injection_and_collision(self):
        ns = self.reserve()
        for label in ('fixture_roots\nEND', 'boom_s4_0', 'boom_java_class_pool'):
            with self.assertRaises(ValueError): API.render(ns, self.args[2], root_symbol=label)

    def test_external_storage_preserves_initializer_but_requires_separate_cells(self):
        ns=self.reserve()
        text,model=API.render(ns,self.args[2],root_symbol='fixture_roots',external_storage=True)
        self.assertTrue(model['external_static_storage'])
        self.assertIn('EXTERN boom_s4_0:BYTE',text)
        self.assertNotIn('boom_s4_0 QWORD ?',text)
        self.assertNotIn('fixture_roots LABEL',text)
        self.assertNotIn('boom_s4_0',model['exports'])
        self.assertIn('call boom_m13_body',text)


if __name__ == '__main__':
    unittest.main()
