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


class ReplaySelectionTests(unittest.TestCase):
    def setUp(self):
        fixture = F.ReplaySourceTests()
        fixture.setUp()
        self.classes = fixture.classes
        self.classes[0]['origin']['loader'] = 'vanilla-application'
        self.qualified = fixture.qualify()
        self.assembly = fixture.asm.encode()
        method = self.qualified['original_methods'][0]
        self.site = self.qualified['missing_class_call_sites'][0]
        self.unit = dict(UID=0, complete_COFF_equal=True, exports=['boom_m0', 'boom_m0_body'],
                         assembly=dict(digest=dict(sha256=method['assembly_SHA256'])),
                         imports=[self.site['label']])
        self.machine = dict(verified=True, complete_COFF_equal=True, linked=False, executed=False,
                            actual_graph_installed=False, units=[self.unit])
        self.cached = dict(id=0, stage='operand_verification', assembly_emitted=False, assembly_unit=None,
                           code_sha256=method['Code_SHA256'], name='run', descriptor='()V')
        rejected = dict(kind='method', symbol='boom_m0', method=self.cached,
                        class_id=0, source_sha256=method['Class_SHA256'])
        self.selection = dict(frontiers=[dict(kind='method', symbol='boom_m7'), rejected],
                              selected_methods={}, selected_classes={}, functions={})

    def select(self):
        return API.select_replays(self.selection, self.qualified, self.machine, self.classes,
                                  {'boom_trace_pool'}, lambda _: self.assembly)

    def test_replaces_only_original_rejection_and_keeps_unresolved_call(self):
        before = copy.deepcopy(self.selection)
        result = self.select()
        self.assertEqual(self.selection, before)
        self.assertEqual(result['frontiers'][0], before['frontiers'][0])
        self.assertEqual(result['selected_methods'][0]['code_sha256'], self.cached['code_sha256'])
        self.assertIn('call ' + self.site['label'], result['functions']['boom_m0_body'])
        edge = result['frontiers'][1]
        self.assertEqual((edge['kind'], edge['symbol'], edge['UID'], edge['PC']),
                         ('missing_class_resolution', self.site['label'], 0, 0))
        self.assertFalse(edge['negative_proof_qualified'])

    def test_only_selected_storage_and_existing_providers_are_allowed(self):
        self.unit['imports'].extend(['boom_s0_3', 'boom_trace_pool'])
        with self.assertRaises(ValueError): self.select()
        self.selection['selected_classes'][0] = dict(fields=[dict(index=3)])
        self.select()
        self.unit['imports'].append('boom_m8')
        with self.assertRaises(ValueError): self.select()

    def test_initializer_body_and_entry_only_replay_once(self):
        method = self.qualified['original_methods'][0]
        self.cached['name'] = method['name'] = '<clinit>'
        entry = self.selection['frontiers'][-1]
        body = copy.deepcopy(entry)
        body['symbol'] += '_body'
        for rows in ([body], [entry, body], [body, entry]):
            self.selection['frontiers'] = list(rows)
            result = self.select()
            self.assertEqual(len(result['frontiers']), 1)
            self.assertEqual(set(result['functions']), {'boom_m0', 'boom_m0_body'})
        body['method']['code_sha256'] = 'b' * 64
        self.assertRaises(ValueError, self.select)

    def test_ordinary_method_body_cannot_replace_an_entry_rejection(self):
        self.selection['frontiers'][-1]['symbol'] += '_body'
        self.assertRaises(ValueError, self.select)

    def test_changed_rejection_or_duplicate_must_fail(self):
        for key, value in [('id', 1), ('name', 'other'), ('stage', 'native'),
                           ('code_sha256', '0' * 64), ('assembly_emitted', True)]:
            with self.subTest(key=key):
                old, self.cached[key] = self.cached[key], value
                with self.assertRaises(ValueError): self.select()
                self.cached[key] = old
        self.selection['frontiers'].append(self.selection['frontiers'][-1])
        with self.assertRaises(ValueError): self.select()
        self.selection['frontiers'].clear()
        with self.assertRaises(ValueError): self.select()

    def test_missing_or_different_machine_evidence_fails(self):
        for key, value in [('imports', []), ('exports', ['boom_m0']), ('complete_COFF_equal', False)]:
            old, self.unit[key] = self.unit[key], value
            with self.assertRaises(ValueError): self.select()
            self.unit[key] = old
        self.assembly += b'\n'
        with self.assertRaises(ValueError): self.select()

    def test_changed_body_or_unmatched_binding_fails(self):
        m = self.qualified['original_methods'][0]
        m['bindings'] = []
        with self.assertRaises(ValueError): self.select()
        m['bindings'] = [self.site['binding']]
        m['Code_hex'] += 'b1'
        with self.assertRaises(ValueError): self.select()


if __name__ == '__main__': unittest.main()
