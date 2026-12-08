"""Unqualified bridge generation and shared original use-site regressions."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


API = load('bridge_bindings_test_API', ROOT / 'scripts/class-resolution-replay-bindings-source.py')
F = load('bridge_bindings_test_fixture', ROOT / 'tests/original_method_replay_source.py')


class BindingTests(unittest.TestCase):
    def setUp(self):
        fixture = F.ReplaySourceTests()
        fixture.setUp()
        self.qualified = fixture.qualify()
        self.classes = fixture.classes
        self.classes[0]['origin']['loader'] = 'vanilla-application'
    def project(self): return API.project(self.qualified, self.classes)

    def test_tail_shim_preserves_context_and_remains_unqualified(self):
        before = copy.deepcopy(self.qualified)
        plan, asm = self.project()
        self.assertEqual(self.qualified, before)
        self.assertEqual(plan['rows48'][0]['internal_name'], 'p/Missing')
        self.assertEqual(plan['rows48'][0]['binary_name'], 'p.Missing')
        self.assertEqual(plan['rows48'][0]['initiating_loader_key'], 2)
        self.assertEqual(plan['closed_source_profile_qualified'], 0)
        self.assertFalse(plan['pool_data_ASM_generated'])
        self.assertIn(' jmp boom_class_resolution_missing\n', asm)
        self.assertNotIn('[rcx', asm)

    def test_shared_cp_label_keeps_each_original_method_pc(self):
        method = copy.deepcopy(self.qualified['original_methods'][0])
        method['UID'] = 1
        self.qualified['original_methods'].append(method)
        self.classes[0]['method_ids'].append(1)
        site = copy.deepcopy(self.qualified['missing_class_call_sites'][0])
        site['UID'] = 1
        site['binding']['caller_method'] = 1
        self.qualified['missing_class_call_sites'].append(site)
        plan, asm = self.project()
        self.assertEqual(plan['actual_original_call_sites'], 2)
        self.assertEqual(len(plan['shims']), 1)
        self.assertEqual([r['UID'] for r in plan['shims'][0]['original_sites']], [0, 1])
        self.assertEqual(asm.count(' PROC\n'), 1)

    def test_duplicate_site_and_conflicting_shared_target_fail(self):
        self.qualified['missing_class_call_sites'].append(copy.deepcopy(self.qualified['missing_class_call_sites'][0]))
        with self.assertRaises(ValueError): self.project()
        self.qualified['missing_class_call_sites'][-1]['binding']['descriptor'] = '(I)V'
        with self.assertRaises(ValueError): self.project()

    def test_unemitted_or_wrong_pc_does_not_become_a_shim(self):
        self.qualified['missing_class_call_sites'][0]['PC'] = 3
        with self.assertRaises(ValueError): self.project()
        self.qualified['missing_class_call_sites'][0]['PC'] = 0
        self.qualified['original_methods'][0]['emitted_PCs'] = [3]
        with self.assertRaises(ValueError): self.project()

    def test_unknown_loader_and_forged_source_digest_fail(self):
        self.classes[0]['origin']['loader'] = 'custom'
        with self.assertRaises(ValueError): self.project()
        self.classes[0]['origin']['loader'] = 'bootstrap'
        self.classes[0]['origin']['sha256'] = '0' * 64
        with self.assertRaises(ValueError): self.project()

    def test_self_asserted_machine_or_negative_qualification_fails(self):
        for key in ['complete_classpath_negative_proven', 'method_machine_admitted', 'actual_graph_installed', 'full_game_ready']:
            self.qualified[key] = True
            with self.assertRaises(ValueError): self.project()
            self.qualified[key] = False

    def test_empty_call_list_and_invented_implementation_fail(self):
        saved = self.qualified['missing_class_call_sites']
        self.qualified['missing_class_call_sites'] = []
        with self.assertRaises(ValueError): self.project()
        self.qualified['missing_class_call_sites'] = saved
        saved[0]['binding']['implemented'] = True
        with self.assertRaises(ValueError): self.project()


if __name__ == '__main__': unittest.main()
