"""Generation must retain the active server's classData method and lookup provenance."""
import copy
import unittest

from lookup_field_flow_linked import load


API = load('generate-lookup-typed-classes')


class OriginalInputs(unittest.TestCase):
    def setUp(self):
        self.member = dict(method=47111, class_id=4972, name='classData', descriptor='(Ljava/lang/Class;)Ljava/lang/Object;',
                           class_sha256='original', code_sha256='body')
        method = dict(class_id=4972, name='classData', descriptor=self.member['descriptor'],
                      source_sha256='original', code_sha256='body')
        self.selection = dict(selected_methods={'47111': method},
                              selected_function_sha256={'boom_m47111': 'entry', 'boom_m47111_body': 'body'})
        self.parent = dict(digest=dict(sha256='parent'))
        self.capture = dict(digest=dict(sha256='capture'))
        self.request = dict(classfile=dict(digest=dict(sha256='new-class')))
        source = dict(hidden=True, class_data_present=True, definition_flags=10, loader='bootstrap',
                      module='java.base', lookup_host_name='java/lang/invoke/LambdaForm',
                      generator_name='java/lang/invoke/InvokerBytecodeGenerator', parent_epoch='epoch',
                      class_file_sha256='old-class')
        self.template = dict(parent=dict(source_epoch='epoch', namespace='earlier'),
                             input=dict(class_file=dict(digest=dict(sha256='old-class'))), provenance=source)

    def origin(self):
        return API._origin(self.template, self.parent, self.request, self.capture)

    def test_original_classdata_must_have_both_entry_and_body(self):
        receipt = API._classdata(self.member, self.selection)
        self.assertEqual(receipt['compiled_original_functions'], self.selection['selected_function_sha256'])
        del self.selection['selected_function_sha256']['boom_m47111_body']
        with self.assertRaises(ValueError):
            API._classdata(self.member, self.selection)

    def test_changed_classdata_code(self):
        self.selection['selected_methods']['47111']['code_sha256'] = 'replacement'
        with self.assertRaises(ValueError):
            API._classdata(self.member, self.selection)

    def test_current_parent_and_exact_request_replace_prior_provenance(self):
        original = copy.deepcopy(self.template)
        parent, origin = self.origin()
        self.assertEqual(self.template, original)
        self.assertEqual(parent['source_seal'], self.parent)
        self.assertEqual(parent['namespace'], origin['namespace'])
        self.assertEqual(origin['parent_seal_sha256'], 'parent')
        self.assertEqual(origin['capture_sha256'], 'capture')
        self.assertEqual(origin['class_file_sha256'], 'new-class')
        self.assertEqual(origin['parent_epoch'], 'epoch')

    def test_foreign_template(self):
        for key in ('lookup_host_name', 'generator_name', 'parent_epoch', 'class_file_sha256'):
            with self.subTest(key=key):
                template = copy.deepcopy(self.template)
                template['provenance'][key] = 'other'
                with self.assertRaises(ValueError):
                    API._origin(template, self.parent, self.request, self.capture)


class InstalledOwners(unittest.TestCase):
    def setUp(self):
        self.units = {
            'runtime-globals': dict(role='runtime-globals', object=dict(path='globals.obj')),
            'Unsafe-field-pool': dict(role='Unsafe-field-pool', object=dict(path='fields.obj')),
            'original-code': dict(role='guard-0311', object=dict(path='guard.obj')),
        }
        self.context = dict(units=self.units, build=dict(objects=[u['object'] for u in self.units.values()]))

    def test_guarded_entry_keeps_its_physical_owner(self):
        original = copy.deepcopy(self.context)
        rows = API._owners(self.context)
        self.assertEqual(rows[-1], self.units['original-code'])
        self.assertEqual(self.context, original)

    def test_role_collision(self):
        self.units['other-code'] = self.units['original-code']
        with self.assertRaises(ValueError):
            API._owners(self.context)

    def test_owner_not_installed(self):
        self.context['build']['objects'].pop()
        with self.assertRaises(ValueError):
            API._owners(self.context)


if __name__ == '__main__':
    unittest.main()
