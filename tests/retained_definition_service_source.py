"""Source ancestry tests; these are not native or game startup tests."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    'retained_definition_contract', ROOT / 'scripts/retained-definition-service-source.py')
A = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(A)


class RetainedDefinitionTests(unittest.TestCase):
    def setUp(self):
        names = ['cdb_pool_valid', 'cdbmeta_pool_valid', 'cdbmeta_known_loader',
            'cdb_row_lookup', 'cdb_bind_loader_module', 'cdb_dependencies_and_module',
            'cdb_define_transaction', 'boom_class_define_bootstrap_acquire']
        self.before = 'OPTION CASEMAP:NONE\n.code\n' + ''.join(
            name + ' PROC\n ret\n' + name + ' ENDP\n' for name in names) + 'END\n'
        self.after, self.proof = A.S.project_definition(self.before)

    def test_exact_extension_is_source_only_and_does_not_mutate_inputs(self):
        saved = copy.deepcopy(self.proof)
        result = A.qualify_extension(self.before, self.after, self.proof)
        self.assertEqual(result['original_PROCs_preserved'], 8)
        self.assertEqual(result['added_PROCs'], [A.S.ENTRY])
        self.assertEqual(result['policy_grants'], 0)
        self.assertEqual(result['new_oop_roots'], 0)
        self.assertTrue(result['whole_TU_inverse'])
        self.assertFalse(result['actual_graph_installed'])
        self.assertFalse(result['Class_defined'])
        self.assertEqual(self.proof, saved)

    def test_changed_old_procedure_is_rejected(self):
        with self.assertRaises(ValueError):
            A.qualify_extension(self.before, self.after.replace(' ret\n', ' nop\n ret\n', 1), self.proof)

    def test_changed_JRT_kernel_is_rejected_even_with_self_consistent_inverse(self):
        proof = copy.deepcopy(self.proof)
        proof['addition'] = proof['addition'].replace('rmd_zero:', 'rmd_zero:\n nop')
        changed = self.before.removesuffix('END\n') + proof['addition'] + 'END\n'
        self.assertEqual(A.S.restore(changed, proof), self.before)
        with self.assertRaises(ValueError): A.qualify_extension(self.before, changed, proof)

    def test_extra_procedure_is_rejected(self):
        changed = self.after.removesuffix('END\n') + 'extra PROC\n ret\nextra ENDP\nEND\n'
        with self.assertRaises(ValueError): A.qualify_extension(self.before, changed, self.proof)

    def test_metadata_claims_cannot_be_forged(self):
        for key, value in [('policy_grants', 1), ('new_oop_roots', 1),
            ('original_PROCs_preserved', 7), ('verified', False), ('kind', 'archive-fallback')]:
            proof = copy.deepcopy(self.proof); proof[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                A.qualify_extension(self.before, self.after, proof)

    def test_whole_translation_unit_changes_are_rejected(self):
        with self.assertRaises(ValueError):
            A.qualify_extension(self.before, self.after.replace('OPTION CASEMAP:NONE', 'OPTION CASEMAP:ALL'), self.proof)

    def test_missing_old_helper_is_rejected(self):
        with self.assertRaises(ValueError):
            A.qualify_extension(self.before.replace('cdb_pool_valid', 'different'), self.after, self.proof)

    def test_unextended_or_duplicate_extended_service_is_rejected(self):
        with self.assertRaises(ValueError): A.qualify_extension(self.before, self.before, self.proof)
        with self.assertRaises(ValueError): A.qualify_extension(self.after, self.after, self.proof)

    def test_incomplete_input_types_are_rejected(self):
        for before, after, proof in [(None, self.after, self.proof),
            (self.before, b'END\n', self.proof), (self.before, self.after, None)]:
            with self.assertRaises(ValueError): A.qualify_extension(before, after, proof)


if __name__ == '__main__': unittest.main()
