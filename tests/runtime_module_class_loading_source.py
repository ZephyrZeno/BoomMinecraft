"""Reversible ASM binding and immutable JRT directory tests, not game tests."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value

A = load('runtime_module_loading_Source_API', ROOT / 'scripts/runtime-module-class-loading-source.py')
F = load('runtime_module_loading_Source_fixture', ROOT / 'tests/runtime_module_definition_source.py')


class RuntimeModuleLoadingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = F.RuntimeModuleTests('test_complete_platform_profile_keeps_definition_and_execution_distinct')
        self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        values = self.fixture.directories()
        self.definition, self.book, self.matcher_rows, self.matcher_blob = A.Q.append_definitions(*values, epoch=11)
        self.records = values[4]
        helpers = ['cdb_pool_valid','cdbmeta_pool_valid','cdbmeta_known_loader','cdb_row_lookup',
            'cdb_bind_loader_module','cdb_dependencies_and_module','cdb_define_transaction',
            'boom_class_define_bootstrap_acquire']
        self.before = 'OPTION CASEMAP:NONE\n.code\n' + ''.join(name + ' PROC\n ret\n' + name + ' ENDP\n'
            for name in helpers) + 'END\n'
        self.archive = (ROOT / 'native/providers/class_shared_archive.asm.inc').read_text('utf8')
        self.archive = 'OPTION CASEMAP:NONE\n' + self.archive.rstrip() + '\nEND\n'

    def model(self):
        return A.data_model(self.definition, self.records, matcher_book=self.book,
            matcher_rows=self.matcher_rows, matcher_blob=self.matcher_blob)

    def test_whole_current_definition_inverse_and_no_native_policy_change(self):
        text, proof = A.project_definition(self.before)
        self.assertEqual(A.restore(text, proof), self.before)
        self.assertEqual(proof['original_PROCs_preserved'], 8)
        self.assertEqual(proof['policy_grants'], 0)
        self.assertEqual(proof['new_oop_roots'], 0)
        self.assertTrue(proof['original_native_byte_array_validation_unchanged'])

    def test_missing_helper_duplicate_procedure_or_reapplication_is_rejected(self):
        for text in [self.before.replace('cdb_pool_valid', 'other_validator'),
            self.before.replace('END\n','cdb_pool_valid PROC\n ret\ncdb_pool_valid ENDP\nEND\n')]:
            with self.assertRaises(ValueError): A.project_definition(text)
        text, _ = A.project_definition(self.before)
        with self.assertRaises(ValueError): A.project_definition(text)

    def test_inverse_rejects_changes_outside_projection(self):
        for text, proof in [A.project_definition(self.before), A.project_archive(self.archive)]:
            with self.assertRaises(ValueError): A.restore(text.replace('OPTION CASEMAP:NONE', 'OPTION CASEMAP:ALL'), proof)

    def test_JAR_miss_fallback_is_before_lock_and_preserves_other_procedures(self):
        text, proof = A.project_archive(self.archive)
        self.assertEqual(A.restore(text, proof), self.archive)
        before, after = A.procedures(self.archive), A.procedures(text)
        changed = [name for name in before if before[name] != after[name]]
        self.assertEqual(changed, ['boom_class_shared_archive_find'])
        self.assertTrue(proof['before_owner_lock'])
        self.assertEqual(after['csar_acquire_row'], before['csar_acquire_row'])
        self.assertIn('mov rdx,r12\n mov r8d,DWORD PTR [rsp+32]\n mov r9d,DWORD PTR [rsp+36]', text)

    def test_changed_archive_miss_or_reapplication_is_rejected(self):
        with self.assertRaises(ValueError): A.project_archive(self.archive.replace('jz csar_find_gap\n mov r13,rax', 'jz another\n mov r13,rax'))
        text, _ = A.project_archive(self.archive)
        with self.assertRaises(ValueError): A.project_archive(text)

    def test_model_joins_full_qualified_definition_and_existing_PD_slot(self):
        before = copy.deepcopy((self.definition, self.records)); model = self.model()
        self.assertEqual((self.definition, self.records), before)
        self.assertEqual(model['rows'], [dict(class_id=1,name_id=1,loader=1,module=3,definition_index=1,PD_root_index=16)])
        text = A.data_assembly(model)
        self.assertIn('QWORD OFFSET boom_class_define_builtin_rows+64', text)
        self.assertIn('DWORD 046444D52h,1,80,1,2,17', text)
        self.assertNotIn('.data?', text)
        self.assertEqual(model['policy_grants'], 0)

    def test_changed_definition_policy_module_matcher_or_PD_recipe_is_rejected(self):
        original = copy.deepcopy(self.definition)
        for key, value in [('policy',0),('module',0),('PD_alias_owner',0),('runtime_package',99),('name_id',0),('matcher_index',0)]:
            self.definition['rows'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.model()
            self.definition = copy.deepcopy(original)
        self.records[0]['current_PD']['required_nonnull_factory_root'] = 0
        with self.assertRaises(ValueError): self.model()

    def test_duplicate_name_or_missing_bootstrap_qualification_is_rejected(self):
        self.records.append(copy.deepcopy(self.records[0]))
        with self.assertRaises(ValueError): self.model()
        self.records.pop(); self.definition['rows'][0]['policy'] = 4
        with self.assertRaises(ValueError): self.model()

    def test_source_root_bank_extents_are_not_created_or_extended(self):
        for key, value in [('registered_PD_root_cells',0),('PD_root_index',17),('PD_root_index',-1)]:
            origin = self.records[0]['runtime_module_origin']; saved = origin[key]; origin[key] = value
            if key == 'PD_root_index': self.records[0]['current_PD']['required_nonnull_factory_root'] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.model()
            origin[key] = saved
            self.records[0]['current_PD']['required_nonnull_factory_root'] = origin['PD_root_index']

    def test_data_emission_rejects_invalid_native_dimensions_and_row_fields(self):
        good = self.model()
        for key, value in [('Source_epoch',0),('pool_bytes',64),('new_oop_roots',1),('PD_root_cells',0)]:
            model = copy.deepcopy(good); model[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): A.data_assembly(model)
        for key, value in [('loader',0),('module',128),('class_id',2),('definition_index',1048576),('PD_root_index',17)]:
            model = copy.deepcopy(good); model['rows'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): A.data_assembly(model)

    def test_native_code_has_no_fixed_class_shortcut_or_new_Java_callback(self):
        kernel = A.KERNEL.read_text('utf8')
        for text in ['21291','53232','boom_m','call boom_java_class_load','mov QWORD PTR [rbx+16],0']:
            self.assertNotIn(text, kernel)
        for text in ['call cdbmeta_known_loader','call boom_class_define_bootstrap_acquire',
            'call cdb_dependencies_and_module','call cdb_define_transaction','call boom_class_loading_probe',
            'call boom_class_protection_domain_service','rmd_bytes:','cmp rax,QWORD PTR [r14+16]']:
            self.assertIn(text, kernel)
        self.assertIn('cmp DWORD PTR [rbx],0\n jne rmd_zero\n cmp QWORD PTR [rbx+16],0', kernel)


if __name__ == '__main__': unittest.main()
