"""Typed emission must stay attached to the class request and the selected server."""
import copy
import unittest

from lookup_field_flow_linked import load
from lookup_typed_invoke_plan import program


API = load('emit-lookup-typed-classes')


class TypedEmission(unittest.TestCase):
    def setUp(self):
        self.context = dict(actual_parent_ref='server', current_compiler='compiler',
                            namespace_ref='old', namespace=dict(all_slots=[0, 1]))
        self.prep = dict(verified=True, source_only=True, actual_parent='server', compiler_receipt='compiler',
                         definition_source='source', capture='capture')
        self.ns = dict(parent='server', old_namespace='old', class_file='class', source_families=['reference_double'],
                       all_slots=[0, 1, 2], slots=[2])
        member = dict(class_id=4972, method=47111, code_sha256='initializer')
        self.fields = [dict(constant=16, holder=42, declared_slot=2, field_id=71, offset=40, storage_bytes=8)]
        self.proof = dict(program(), capture='capture', raw_class_name='example', class_file='class',
                          classdata_member=member, classdata_constant=38, self_class_constant=1,
                          static_field_constant=2, field_bindings=copy.deepcopy(self.fields))
        self.template = dict(name='example', input=dict(capture='capture', class_file='class'),
                             provenance=dict(hidden=True, class_data_present=True, definition_flags=10,
                                             loader='bootstrap', module='java.base'))
        self.originals = dict(verified=True, definition_source='source', field_bindings='layout',
                              classdata_source='original')
        self.normal = dict(original_member=member, actual_parent='server', normal_entry_provided=True,
                           normal_body_provided=True, method_uid=47111, code_sha256='initializer')

    def check(self, family='reference_double'):
        API._check_inputs(self.context, family, self.prep, self.ns, self.proof, self.template,
                          self.originals, self.fields, self.normal)

    def test_both_families_preserve_all_prior_slots(self):
        self.check()
        self.ns['source_families'] = ['bound_double']
        self.check('bound_double')
        self.ns['all_slots'][0] = 1
        with self.assertRaises(ValueError):
            self.check('bound_double')

    def test_wrong_family(self):
        for name in ('special', 'bound_double', 'field'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.check(name)

    def test_different_compiler(self):
        self.prep['compiler_receipt'] = 'other'
        with self.assertRaises(ValueError):
            self.check()

    def test_mismatched_template(self):
        self.template['input']['capture'] = 'unrelated'
        with self.assertRaises(ValueError):
            self.check()

    def test_unsupported_definition(self):
        for key, value in [('hidden', False), ('definition_flags', 4), ('module', 'example'),
                           ('loader', 'application'), ('class_data_present', False)]:
            origin = self.template['provenance']
            old = origin[key]
            origin[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()
            origin[key] = old

    def test_different_layout(self):
        self.fields[0]['offset'] = 32
        with self.assertRaises(ValueError):
            self.check()

    def test_stale_initializer_or_parent(self):
        for key in ('code_sha256', 'actual_parent', 'method_uid', 'normal_entry_provided', 'normal_body_provided'):
            old = self.normal[key]
            self.normal[key] = None
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()
            self.normal[key] = old

    def test_bound_calls_and_original_fields(self):
        from pathlib import Path
        from unittest.mock import Mock

        io = Mock()
        io.save.side_effect = lambda path, witness: path.name
        row = dict(type_id=500, static_field=dict(id=70))
        bindings, sites = API._bindings(io, Path('unused'), 4, row, self.prep, self.proof,
                                        self.originals, self.fields, self.normal)
        self.assertEqual([b['kind'] for b in bindings], ['ClassLiteral', 'OwnStaticField', 'NormalStatic',
                                                        'SignaturePolymorphic', 'SignaturePolymorphic', 'InstanceField'])
        self.assertEqual([b['source_proof'] for b in bindings[3:5]], ['site-4-22.json', 'site-4-28.json'])
        self.assertEqual(bindings[-1]['metadata_pointer'], '/rows/0')
        self.assertEqual(bindings[-1]['offset'], 40)
        self.assertEqual(sites[1]['raw_parameter_type_ids'], [4941, 4591, 109943])


if __name__ == '__main__':
    unittest.main()
