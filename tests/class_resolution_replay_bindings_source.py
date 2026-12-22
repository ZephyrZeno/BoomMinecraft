"""Unqualified bridge generation and shared original use-site regressions."""
import copy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


API = load('bridge_bindings_test_API', ROOT / 'scripts/class-resolution-replay-bindings-source.py')
COFF = load('bridge_bindings_test_COFF', ROOT / 'scripts/class-resolution-replay-coff.py')
F = load('bridge_bindings_test_fixture', ROOT / 'tests/original_method_replay_source.py')


class BindingTests(unittest.TestCase):
    def setUp(self):
        fixture = F.ReplaySourceTests()
        fixture.setUp()
        self.qualified = fixture.qualify()
        self.classes = fixture.classes
        self.classes[0]['origin']['loader'] = 'vanilla-application'
    def project(self): return API.project(self.qualified, self.classes)

    def test_missing_interface_uses_the_final_defining_loader(self):
        fixture = F.ReplaySourceTests()
        fixture.setUp()
        fixture.indirect(187)
        self.qualified, self.classes = fixture.checked_indirect(), fixture.classes
        plan, asm = self.project()
        target = plan['shims'][0]['target']
        self.assertEqual(target['descriptor'], 'p/Missing')
        self.assertEqual(target['internal_name'], 'q/Unavailable')
        self.assertEqual(target['initiating_loader_key'], 1)
        self.assertEqual([r['class_id'] for r in target['definition_path']], [1, 2])
        self.assertIn('mov r9d,1', asm)
        self.assertFalse(plan['negative_proof_qualified'])
        self.classes[2]['origin']['loader'] = 'vanilla-application'
        self.assertRaises(ValueError, self.project)

    def test_projection_rejects_a_changed_or_ambiguous_definition_path(self):
        fixture = F.ReplaySourceTests()
        fixture.setUp()
        fixture.indirect()
        self.qualified, self.classes = fixture.checked_indirect(), fixture.classes
        site, = self.qualified['missing_class_call_sites']
        evidence = site.pop('definition_path')
        self.assertRaises(ValueError, self.project)
        site['definition_path'] = evidence
        self.classes[2]['interfaces'].append('q/Another')
        self.assertRaises(ValueError, self.project)
        self.classes[2]['interfaces'].pop()
        self.classes[2]['superclass'] = 'p/Missing'
        self.assertRaises(ValueError, self.project)

    def test_present_owner_cannot_turn_into_a_direct_absence(self):
        fixture = F.ReplaySourceTests()
        fixture.setUp()
        fixture.indirect()
        self.qualified, self.classes = fixture.checked_indirect(), fixture.classes
        site, = self.qualified['missing_class_call_sites']
        del site['definition_path']
        del site['binding']['resolution_path']
        site['binding']['protocol'] = site['binding']['descriptor']
        self.assertRaises(ValueError, self.project)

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

    def forwarder(self):
        row, = self.qualified['original_methods']
        owner, = self.classes
        code = bytes.fromhex('2ab60003b0')
        descriptor = '()Lp/Absent;'
        row.update(access=1, Code_hex=code.hex(), Code_SHA256=API.REPLAY.sha(code), descriptor=descriptor,
                   bindings=[], emitted_PCs=[0, 1, 4], reference_maps=[dict(pc=i) for i in (0, 1, 4)],
                   deferred_types=[dict(initiating_loader='vanilla-application', descriptor='Lp/Absent;')])
        self.qualified['missing_class_call_sites'] = []
        self.cached.update(descriptor=descriptor, code_sha256=row['Code_SHA256'])
        self.assembly = (b'boom_m0 PROC\n    jmp boom_m0_body\nboom_m0 ENDP\n'
                         b'boom_m0_body PROC FRAME\nboom_m0_body_L0:\nboom_m0_body_L1:\n'
                         b'    call boom_m1\nboom_m0_body_L4:\n    ret\nboom_m0_body ENDP\n')
        row['assembly_SHA256'] = self.unit['assembly']['digest']['sha256'] = API.REPLAY.sha(self.assembly)
        self.unit['imports'] = ['boom_m1']
        owner['method_ids'] = [0, 1]
        self.selection['selected_classes'][0] = dict(class_id=0, source_sha256=row['Class_SHA256'])
        self.selection['selected_methods'][1] = dict(class_id=0, name='target', descriptor=descriptor,
                                                     source_sha256=row['Class_SHA256'])
        self.raw = SimpleNamespace(name=owner['name'], access=49,
            methods=[row, dict(access=1, name='target', descriptor=descriptor)],
            code=lambda _: dict(bytes=code, handlers=[]),
            member=lambda _: dict(owner=owner['name'], name='target', descriptor=descriptor, interface=False))
        self.sources = SimpleNamespace(raw=lambda _: self.raw,
            lookup=lambda loader, name: owner if name == owner['name'] else None)
        return row

    def forward(self, ids=(0,)):
        return API.select_replays(self.selection, self.qualified, self.machine, self.classes,
                                  set(), lambda _: self.assembly, sources=self.sources, reference_forwarders=ids)

    def test_reference_forwarding_does_not_create_a_resolution_call(self):
        self.forwarder()
        before = copy.deepcopy(self.selection)
        result = self.forward()
        self.assertEqual(self.selection, before)
        self.assertEqual(result['frontiers'], [before['frontiers'][0]])
        self.assertEqual(result['reference_forwarders'][0]['calls'], [dict(PC=1, target=1)])
        self.assertEqual(result['reference_forwarders'][0]['descriptors'], ['Lp/Absent;'])
        self.assertRaises(ValueError, API.project, self.qualified, self.classes)

    def test_direct_replay_needs_unique_forwarder_and_class(self):
        self.forwarder()
        self.assertRaises(ValueError, self.forward, ())
        self.assertRaises(ValueError, self.forward, (0, 0))
        self.selection['selected_classes'].clear()
        self.assertRaises(ValueError, self.forward)

    def test_forwarder_requires_exact_loader_and_absent_descriptor(self):
        method = self.forwarder()
        method['deferred_types'][0]['initiating_loader'] = 'bootstrap'
        self.assertRaises(ValueError, self.forward)
        method['deferred_types'][0].update(initiating_loader='vanilla-application', descriptor='Lp/Other;')
        self.assertRaises(ValueError, self.forward)
        method['deferred_types'][0]['descriptor'] = 'Lp/Absent;'
        self.sources.lookup = lambda *_: self.classes[0]
        self.assertRaises(ValueError, self.forward)

    def test_direct_virtual_dispatch_requires_a_final_target(self):
        self.forwarder()
        self.raw.access &= ~16
        self.assertRaises(ValueError, self.forward)
        self.raw.methods[1]['access'] |= 16
        self.forward()
        self.selection['selected_methods'].clear()
        self.assertRaises(ValueError, self.forward)

    def test_forwarder_rejects_changed_target_or_call_pc(self):
        row = self.forwarder()
        self.unit['imports'] = ['boom_m2']
        self.assertRaises(ValueError, self.forward)
        self.unit['imports'] = ['boom_m1']
        self.assembly = self.assembly.replace(b'boom_m0_body_L1:\n    call boom_m1', b'    call boom_m1\nboom_m0_body_L1:')
        row['assembly_SHA256'] = self.unit['assembly']['digest']['sha256'] = API.REPLAY.sha(self.assembly)
        self.assertRaises(ValueError, self.forward)

    def test_forwarder_never_hides_an_actual_resolution_site(self):
        self.sources = SimpleNamespace()
        self.assertRaises(ValueError, self.forward)

    def batch(self, *pairs):
        return API.select_batches(self.selection, pairs, self.classes, set(), lambda _: self.assembly,
                                  sources=self.sources)

    def test_batches_discover_unselected_reference_dependencies(self):
        self.forwarder()
        self.assertEqual(self.forward(), self.batch((self.qualified, self.machine)))
        self.selection['frontiers'] = []
        self.assertRaises(ValueError, self.batch, (self.qualified, self.machine))

    def projection(self):
        return API.project_batches([(self.qualified, self.machine)], self.classes, lambda _: self.assembly)

    def test_project_uses_actual_emitted_calls_only(self):
        self.assertEqual(self.projection(), API.project(self.qualified, self.classes))
        self.unit['imports'].clear()
        self.assertRaises(ValueError, self.projection)

    def test_project_requires_matching_machine_source(self):
        self.unit['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.projection)
        self.unit['complete_COFF_equal'] = True
        self.assembly += b'    ret\n'
        self.assertRaises(ValueError, self.projection)

    def test_direct_forwarder_has_no_pool_registration(self):
        self.forwarder()
        self.assertRaises(ValueError, self.projection)

    def shim(self):
        plan, _ = self.projection()
        name = self.site['label']
        code = bytes.fromhex('488d1500000000 41b800000000 41b902000000 e900000000')
        text = dict(size=24, raw=code, flags=0x60500020, reloc=[(3, 0, 4), (20, 1, 4)])
        imports = [dict(name=ref, storage=2, section=0, value=0) for ref in (plan['pool_symbol'], plan['service'])]
        symbols = {s['name']: s for s in imports}
        symbols[name] = dict(name=name, storage=2)
        return SimpleNamespace(text=text, ordered=[name], symbols=symbols, functions={name: (0, 24)},
                               sections={'.text$mn': text}, index=imports), plan

    def test_leaf_shim_preserves_context_and_never_grants_runtime_qualification(self):
        obj, plan = self.shim()
        obj.sections['.debug$S'] = dict(name='.debug$S', size=96, flags=0x42100040)
        self.assertEqual(COFF.verify(obj, plan), dict(procedures=1, sites=1, rows=1, relocations=2,
                                                     linked=False, executed=False, negative_proof_qualified=False))
        obj.sections['.debug$S']['flags'] |= 0x20000000
        self.assertRaises(ValueError, COFF.verify, obj, plan)

    def test_leaf_shim_rejects_wrong_register_index_loader_addend_or_jump(self):
        obj, plan = self.shim()
        original = obj.text['raw']
        for pos in (2, 3, 9, 15, 19, 20):
            obj.text['raw'] = original[:pos] + bytes([original[pos] ^ 1]) + original[pos+1:]
            self.assertRaises(ValueError, COFF.verify, obj, plan)

    def test_leaf_shim_checks_every_relocation(self):
        obj, plan = self.shim()
        for bad in ([], [(3, 0, 4)], [(3, 0, 4), (20, 0, 4)], [(3, 0, 4), (21, 1, 4)],
                    [(3, 0, 1), (20, 1, 4)]):
            obj.text['reloc'] = bad
            self.assertRaises(ValueError, COFF.verify, obj, plan)

    def test_leaf_shim_cannot_claim_unrelated_sites_or_qualified_profile(self):
        obj, plan = self.shim()
        plan['negative_proof_qualified'] = True
        self.assertRaises(ValueError, COFF.verify, obj, plan)
        plan['negative_proof_qualified'] = False
        plan['shims'][0]['original_sites'] *= 2
        self.assertRaises(ValueError, COFF.verify, obj, plan)

    def test_overlapping_batches_fail_before_selection(self):
        self.forwarder()
        pair = self.qualified, self.machine
        before = copy.deepcopy(self.selection)
        self.assertRaises(ValueError, self.batch, pair, pair)
        self.assertEqual(self.selection, before)

    def test_batches_reject_unsupported_or_stale_machine_evidence(self):
        self.forwarder()
        self.assertRaises(ValueError, self.batch)
        self.machine['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.batch, (self.qualified, self.machine))
        self.machine['complete_COFF_equal'] = True
        self.selection['selected_classes'][0]['source_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.batch, (self.qualified, self.machine))

    def test_getfield_requires_own_declared_reference(self):
        row = self.forwarder()
        self.raw.fields = [dict(name='value', descriptor='Lp/Absent;', access=18)]
        self.raw.member = lambda _: dict(owner=self.raw.name, name='value', descriptor='Lp/Absent;')
        code = bytes.fromhex('2ab40003b0')
        self.raw.code = lambda _: dict(bytes=code, handlers=[])
        row['Code_hex'] = code.hex()
        row['Code_SHA256'] = self.cached['code_sha256'] = API.REPLAY.sha(code)
        self.assembly = self.assembly.replace(b'call boom_m1', b'call boom_field_map3')
        row['assembly_SHA256'] = self.unit['assembly']['digest']['sha256'] = API.REPLAY.sha(self.assembly)
        self.unit['imports'] = ['boom_field_map3']
        def replay():
            return API.select_batches(self.selection, [(self.qualified, self.machine)], self.classes,
                                       {'boom_field_map3'}, lambda _: self.assembly, sources=self.sources)
        self.assertEqual([], replay()['reference_forwarders'][0]['calls'])
        self.raw.fields[0]['access'] |= 8
        self.assertRaises(ValueError, replay)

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
