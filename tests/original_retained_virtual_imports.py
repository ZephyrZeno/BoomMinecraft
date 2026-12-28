"""Regression tests for unresolved virtual adapters in replayed original methods."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'retained_imports', Path(__file__).resolve().parents[1] / 'scripts/original-retained-virtual-imports.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
impl_spec = importlib.util.spec_from_file_location(
    'retained_lambda_impl', Path(__file__).resolve().parents[1] / 'scripts/original-static-lambda-implementation-linked.py')
L = importlib.util.module_from_spec(impl_spec)
impl_spec.loader.exec_module(L)


class VirtualFixture:
    def setUp(self):
        self.label = 'boom_batch_call_12_7_182'
        self.dispatch = dict(symbolic_owner=12, resolved_owner=6, resolved_index=4,
                             receiver_constraint=12, interface=False)
        binding = dict(kind='virtual_dispatch', opcode=182, constant=7, label=self.label, caller_class=12,
                       caller_method=80, descriptor='()V', dispatch=self.dispatch, resolved_method=85)
        code = bytes.fromhex('2ab600072ab60007b1')
        digest = sha256(code).hexdigest()
        self.method = dict(UID=80, Class=12, Class_SHA256='a' * 64, Code_SHA256=digest, Code_hex=code.hex(),
                           emitted_PCs=[0, 1, 4, 5, 8], bindings=[binding, deepcopy(binding)], assembly_SHA256='b' * 64)
        root = dict(UID=80, ClassID=12, origin=dict(sha256='a' * 64), Code_SHA256=digest)
        self.table = dict(id=11, interface=False, diagnostic=None, resolved_method=85, array_target=None,
                          array_error=13, rows=[dict(receiver=12, target=85, error=0),
                                                dict(receiver=15, target=87, error=0),
                                                dict(receiver=17, target=None, error=13)])
        self.selection = dict(dispatch_rows_pruned=False, selected_dispatch_tables={'11': self.table},
                              selected_dispatch_sites={}, selected_methods={'85': {}, '87': {}})
        self.batch = dict(verified=True, original_method_roots=[root], virtual_sites=[], dispatch_sources=[],
                          deferred_UIDs=[], dispatch_rows_pruned=False)
        for pc in (1, 5):
            site = dict(caller=80, PC=pc, table=11, site=self.label, table_selected=True, site_selected=False,
                        member=dict(name='read', descriptor='()V', owner='Child', interface=False),
                        inherited=dict(symbolic_owner=12, resolved_owner=6, resolved_index=4, resolved_method=85),
                        error_rows=[dict(receiver=17, target=None, error=13)])
            self.batch['virtual_sites'].append(site)
            for uid, receiver in [(85, 12), (87, 15)]:
                self.batch['dispatch_sources'].append(dict(caller=80, PC=pc, table=11, site=self.label,
                    UID=uid, receivers=[receiver], status='selected'))
        unit = dict(UID=80, imports=[self.label, 'other'], complete_COFF_equal=True,
                    assembly=dict(digest=dict(sha256='b' * 64)))
        self.machine = dict(verified=True, complete_COFF_equal=True, linked=False, executed=False, units=[unit],
                            absent_imports=[self.label, 'other'], available_imports=[], diagnostic_imports=[])

    def plan(self):
        return V.plan(self.batch, [self.method], self.selection, self.machine)


class VirtualImports(VirtualFixture, unittest.TestCase):
    def test_repeat_needs_one_adapter_and_preserves_errors(self):
        original = deepcopy(self.table)
        result = self.plan()
        self.assertEqual([r['PC'] for r in result['calls']], [1, 5])
        self.assertEqual([r['label'] for r in result['adapters']], [self.label])
        self.assertEqual(result['tables'], {'11': original})
        self.assertEqual(result['other_missing'], ['other'])
        self.assertFalse(result['linked'] or result['execution_inferred'])

    def test_reuse_installed_adapter(self):
        self.selection['selected_dispatch_sites'][self.label] = dict(table=11, dispatch=self.dispatch,
                                                                     caller_methods=[80])
        for site in self.batch['virtual_sites']:
            site['site_selected'] = True
        self.machine.update(absent_imports=['other'], available_imports=[self.label])
        self.assertEqual(self.plan()['adapters'], [])
        self.selection['selected_dispatch_sites'][self.label]['caller_methods'] = [75]
        with self.assertRaises(ValueError):
            self.plan()

    def test_missing_override(self):
        self.batch['dispatch_sources'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_receiver_or_error_row(self):
        self.batch['dispatch_sources'][1]['receivers'] = [16]
        with self.assertRaises(ValueError):
            self.plan()
        self.batch['dispatch_sources'][1]['receivers'] = [15]
        self.table['rows'][-1]['error'] = 2
        with self.assertRaises(ValueError):
            self.plan()

    def test_unresolved_target_and_inherited_owner(self):
        self.batch['dispatch_sources'][1]['status'] = 'retained'
        with self.assertRaises(ValueError):
            self.plan()
        self.batch['dispatch_sources'][1]['status'] = 'selected'
        self.batch['virtual_sites'][0]['inherited']['resolved_owner'] = 12
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_position_or_reused_binding(self):
        self.batch['virtual_sites'][1]['PC'] = 1
        with self.assertRaises(ValueError):
            self.plan()
        self.batch['virtual_sites'][1]['PC'] = 5
        self.method['bindings'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_caller_and_machine_must_match(self):
        self.machine['units'][0]['assembly']['digest']['sha256'] = 'd' * 64
        with self.assertRaises(ValueError):
            self.plan()
        self.machine['units'][0]['assembly']['digest']['sha256'] = 'b' * 64
        self.machine['units'][0]['imports'].remove(self.label)
        with self.assertRaises(ValueError):
            self.plan()

    def test_other_table_kinds_need_their_own_plans(self):
        self.table['array_target'] = 85
        with self.assertRaises(ValueError):
            self.plan()
        self.table.update(array_target=None, interface=True)
        with self.assertRaises(ValueError):
            self.plan()

    def test_conflicting_imports(self):
        self.machine['available_imports'].append(self.label)
        with self.assertRaises(ValueError):
            self.plan()
        self.machine.update(available_imports=[], diagnostic_imports=['placeholder'])
        with self.assertRaises(ValueError):
            self.plan()

    def group(self):
        self.machine['absent_imports'] = [self.label]
        self.machine['units'][0]['imports'] = [self.label]
        request = self.plan()
        site = dict(label=self.label, opcode=182, caller_methods=[80], table=11,
                    descriptor='()V', dispatch=self.dispatch)
        path = dict(execution_inferred=False, calls=[dict(c, outgoing=True) for c in request['calls']],
                    sites={self.label: site}, tables=deepcopy(request['tables']))
        record = 'boom_batch_vconstraints_' + self.label
        methods = dict(complete_COFF_equal=True, imports=['boom_batch_virtual_invoke', 'boom_batch_vtable11', record],
                       exports=['boom_m80', self.label])
        data = dict(complete_COFF_equal=True, exports=[record])
        return request, path, methods, data

    def callback(self):
        _, path, code, constraints = self.group()
        self.method.update(access=0x100a, name='callback', descriptor='(LChild;)V')
        previous = self.selection
        current = deepcopy(previous)
        current['selected_methods']['80'] = dict(class_id=12, name='callback', descriptor='(LChild;)V',
            source_sha256=self.method['Class_SHA256'], code_sha256=self.method['Code_SHA256'])
        site = path['sites'][self.label]
        site.update(caller_class=12, constant=7, resolved_method=85, diagnostic=None,
                    class_sha256=self.method['Class_SHA256'])
        current['selected_dispatch_sites'][self.label] = site
        calls = [dict(caller=80, PC=pc, opcode=182, constant=7, target=85, kind='virtual-dispatch',
                      member=self.batch['virtual_sites'][0]['member']) for pc in (1, 5)]
        request = dict(self.batch, implementation_ids=[80], calls=calls, inherited_final_calls=[])
        factory = dict(receivers=[18], edges=[(100, 2), (101, 100), (102, 80)])
        code['exports'].append('boom_m80_body')
        constraints['imports'] = ['boom_t12']
        return dict(methods=[self.method], previous=previous, selection=current, request=request,
                    factory=factory, machine=self.machine, code=code, constraints=constraints)

    def test_static_callback_keeps_every_instruction_and_one_adapter(self):
        args = self.callback()
        before = deepcopy(args)
        plan = L.project_retained(**args)
        self.assertEqual(args, before)
        self.assertEqual([r['PC'] for r in plan['steps']], [1, 5])
        self.assertEqual(plan['retained_group']['emitted'], [self.label])
        self.assertEqual(plan['dispatch']['tables']['11']['rows'], self.table['rows'])
        self.assertFalse(plan['retained_group']['linked'])

    def test_callback_requires_same_receiver_methods_and_table(self):
        args = self.callback()
        args['selection']['selected_methods']['87']['name'] = 'replacement'
        self.assertRaises(ValueError, L.project_retained, **args)
        args = self.callback()
        args['selection']['selected_dispatch_tables']['11']['rows'][1]['target'] = 85
        self.assertRaises(ValueError, L.project_retained, **args)

    def test_callback_rejects_changed_machine_dependencies(self):
        for key, name in [('code', 'exports'), ('code', 'imports'), ('constraints', 'imports')]:
            with self.subTest(key=key, name=name):
                args = self.callback()
                args[key][name].append('boom_unrelated')
                self.assertRaises(ValueError, L.project_retained, **args)

    def test_callback_requires_both_original_call_sites_and_their_factory(self):
        args = self.callback()
        args['request']['calls'].pop()
        self.assertRaises(ValueError, L.project_retained, **args)
        args = self.callback()
        args['factory']['edges'][-1] = (102, 87)
        self.assertRaises(ValueError, L.project_retained, **args)

    def test_one_group_definition_for_repeated_pcs(self):
        result = V.verify_group(*self.group())
        self.assertEqual(result['calls'], 2)
        self.assertEqual(result['emitted'], [self.label])
        self.assertEqual(result['reused'], [])
        self.assertFalse(result['linked'] or result['execution_inferred'])

    def test_reused_and_new_calls_in_one_group(self):
        request, path, methods, data = self.group()
        other = 'boom_batch_call_12_9_182'
        call = dict(caller=80, PC=9, end_PC=12, label=other, table=11)
        request['calls'].append(call)
        path['calls'].append(dict(call, outgoing=True))
        path['calls'].append(dict(call, caller=72, outgoing=False))
        path['sites'][other] = dict(path['sites'][self.label], label=other, caller_methods=[72, 80])
        methods['imports'].append(other)
        result = V.verify_group(request, path, methods, data)
        self.assertEqual(result['reused'], [other])
        self.assertEqual(result['emitted'], [self.label])
        self.assertEqual(result['calls'], 3)
        methods['exports'].append(other)
        with self.assertRaises(ValueError):
            V.verify_group(request, path, methods, data)

    def test_group_cannot_drop_or_move_calls_and_receivers(self):
        for edit in ('drop', 'repeat', 'table', 'override', 'owner'):
            request, path, methods, data = self.group()
            if edit == 'drop':
                path['calls'].pop()
            elif edit == 'repeat':
                path['calls'][1] = path['calls'][0]
            elif edit == 'table':
                path['sites'][self.label]['table'] = 13
            elif edit == 'override':
                path['tables']['11']['rows'][1]['target'] = 85
            else:
                path['sites'][self.label]['dispatch'] = dict(self.dispatch, resolved_owner=3)
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                V.verify_group(request, path, methods, data)

    def test_missing_coff_dependency_or_unresolved_import(self):
        for edit in ('record', 'table', 'invoke', 'export', 'data', 'machine', 'missing'):
            request, path, methods, data = self.group()
            if edit in ('record', 'table', 'invoke'):
                methods['imports'].pop({'record': 2, 'table': 1, 'invoke': 0}[edit])
            elif edit == 'export':
                methods['exports'].remove(self.label)
            elif edit == 'data':
                data['exports'].clear()
            elif edit == 'machine':
                methods['complete_COFF_equal'] = False
            else:
                request['other_missing'].append('absent')
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                V.verify_group(request, path, methods, data)


class StagedVirtuals(VirtualFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.machine.update(available_imports=['other'], absent_imports=[self.label],
                            diagnostic_replacements_required=['boom_m80'], actual_graph_installed=False)
        self.request = self.plan()
        self.constraint = 'boom_batch_vconstraints_' + self.label
        self.provided = {'other', 'boom_m85', 'boom_m87', 'boom_batch_vtable11',
                         'boom_batch_virtual_invoke', 'boom_t12'}
        unit = dict(exports=[self.label], imports=[self.constraint, 'boom_batch_vtable11',
                                                  'boom_batch_virtual_invoke'])
        data = dict(exports=[self.constraint], imports=['boom_t12'], writable_data=False, receiver_pruning=False)
        self.generated = dict(calls=deepcopy(self.request['calls']), tables=deepcopy(self.request['tables']),
                              adapters=dict(unit=unit, ready=dict(dispatch_data=data)))

    def providers(self, names):
        return V._check_providers(self.request, self.machine, [self.method], names)

    def test_repeat_uses_one_new_adapter_with_all_overrides(self):
        self.assertEqual(self.providers(self.provided), ['boom_m80'])
        V._check_adapters(self.request, self.generated, self.provided)

    def test_no_missing_target_or_import(self):
        for name in ('other', 'boom_m85', 'boom_m87'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.providers(self.provided - {name})

    def test_no_entry_body_or_adapter_collision(self):
        for name in ('boom_m80', 'boom_m80_body', self.label):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.providers(self.provided | {name})

    def test_only_requested_diagnostics_can_retire(self):
        for replacements in ([], ['boom_m85'], ['boom_m80', 'boom_m80']):
            self.machine['diagnostic_replacements_required'] = replacements
            with self.subTest(replacements=replacements), self.assertRaises(ValueError):
                self.providers(self.provided)

    def test_require_runtime_symbols_and_fresh_constraints(self):
        for name in ('boom_batch_vtable11', 'boom_batch_virtual_invoke', 'boom_t12', self.constraint):
            with self.subTest(name=name), self.assertRaises(ValueError):
                V._check_adapters(self.request, self.generated, self.provided ^ {name})

    def test_all_pcs_and_error_rows_survive(self):
        for key in ('calls', 'tables'):
            generated = deepcopy(self.generated)
            if key == 'calls':
                generated['calls'].pop()
            else:
                generated['tables']['11']['rows'][-1]['error'] = 2
            with self.subTest(key=key), self.assertRaises(ValueError):
                V._check_adapters(self.request, generated, self.provided)

    def test_no_extra_code_or_mutable_constraints(self):
        for key in ('exports', 'writable_data', 'receiver_pruning'):
            generated = deepcopy(self.generated)
            if key == 'exports':
                generated['adapters']['unit']['exports'].append('extra')
            else:
                generated['adapters']['ready']['dispatch_data'][key] = True
            with self.subTest(key=key), self.assertRaises(ValueError):
                V._check_adapters(self.request, generated, self.provided)

    def test_installed_sites_require_no_new_dispatch(self):
        self.selection['selected_dispatch_sites'][self.label] = dict(table=11, dispatch=self.dispatch,
                                                                     caller_methods=[80])
        for site in self.batch['virtual_sites']:
            site['site_selected'] = True
        self.machine.update(absent_imports=[], available_imports=['other', self.label])
        self.request = self.plan()
        provided = self.provided | {self.label}
        self.assertEqual(self.providers(provided), ['boom_m80'])
        with self.assertRaises(ValueError):
            V._check_adapters(self.request, self.generated, provided)
        del self.generated['adapters']
        V._check_adapters(self.request, self.generated, provided)


class ReplayedAdapters(VirtualFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.machine.update(available_imports=['other'], absent_imports=[self.label],
                            diagnostic_replacements_required=[], actual_graph_installed=False)
        self.selection['selected_methods']['85'] = dict(class_id=6, code_sha256='c' * 64)
        self.method.update(name='callback', descriptor='(LChild;)V', access=0x100a, declared_slot=0)
        self.member = deepcopy(self.batch['virtual_sites'][0]['member'])
        self.original = bytes.fromhex('2ab600072ab60007b1')
        self.batch['calls'] = [dict(caller=80, PC=pc, opcode=182, constant=7, target=85,
                                    kind='virtual-dispatch', member=deepcopy(self.member)) for pc in (1, 5)]
        self.constraint = 'boom_batch_vconstraints_' + self.label
        self.provided = {'other', 'boom_m85', 'boom_m87', 'boom_batch_vtable11',
                         'boom_batch_virtual_invoke', 'boom_t12'}
        self.data = dict(exports=[self.constraint], imports=['boom_t12'], writable_data=False,
                         receiver_pruning=False)
        self.positions = [dict(caller=80, PC=pc, end_PC=pc+3, opcode=182, label=self.label) for pc in (1, 5)]

    def stage(self, diagnostics=frozenset()):
        # Substitute only the assembly emitter. The caller and binding checks
        # read the original instructions and both occurrences of the Methodref.
        for site in self.batch['virtual_sites']:
            site.pop('inherited', None)
        self.dispatch.update(resolved_owner=12)
        for binding in self.method['bindings']:
            binding['dispatch'] = self.dispatch
        cls = dict(id=12, name='Child', origin=dict(sha256='a' * 64), method_ids=[80])
        raw = SimpleNamespace(name='Child', methods=[dict(name='callback', descriptor='(LChild;)V',
                              access=0x100a)], code=lambda _: dict(bytes=self.original),
                              member=lambda cp: self.member if cp in (7, 8) else None)
        sources = SimpleNamespace(classes={12: cls}, raw=lambda _: raw)

        def emit(_, current, methods, units, names, opcode):
            self.assertEqual((names, opcode), ({self.label}, 182))
            self.assertIn('80', current['selected_methods'])
            site = dict(self.method['bindings'][0], caller_methods=[80], table=11,
                        diagnostic=None, class_sha256='a' * 64)
            current['selected_dispatch_sites'] = {**current['selected_dispatch_sites'], self.label: site}
            unit = dict(exports=[self.label], positions=self.positions, imports=[
                self.constraint, 'boom_batch_vtable11', 'boom_batch_virtual_invoke'])
            return dict(unit=unit, ready=dict(dispatch_data=self.data))

        load = V._load
        direct = SimpleNamespace(_add_dispatch=emit)
        with patch.object(V, '_load', lambda name: direct if name == 'original-direct-selection' else load(name)):
            return V.prepare_adapters(self.batch, [self.method], self.selection, self.machine,
                                      sources=sources, provided=self.provided, retained_diagnostics=diagnostics)

    def mixed_sites(self):
        # PC 1 needs a new adapter. PC 5 uses an existing adapter with one
        # diagnostic receiver, one compiled receiver and an error row.
        label = 'boom_batch_call_12_8_182'
        self.dispatch.update(resolved_owner=12)
        self.original = bytes.fromhex('2ab600072ab60008b1')
        self.method['Code_hex'] = self.original.hex()
        digest = sha256(self.original).hexdigest()
        self.method['Code_SHA256'] = self.batch['original_method_roots'][0]['Code_SHA256'] = digest
        binding = self.method['bindings'][1]
        binding.update(label=label, constant=8, dispatch=self.dispatch)
        self.batch['calls'][1]['constant'] = 8
        self.batch['virtual_sites'][1].update(site=label, table=12, site_selected=True)
        for group in self.batch['dispatch_sources'][2:]:
            group.update(site=label, table=12)
        self.batch['dispatch_sources'][-1].update(UID=90, status='retained')
        table = deepcopy(self.table)
        table['id'] = 12
        table['rows'][1]['target'] = 90
        self.selection['selected_dispatch_tables']['12'] = table
        self.selection['unprovided_diagnostic_symbols'] = ['boom_m90']
        self.selection['selected_dispatch_sites'][label] = dict(
            binding, caller_methods=[80], table=12, diagnostic=None, class_sha256='a' * 64)
        self.provided.update({label, 'boom_batch_vtable12'})
        self.machine['available_imports'].append(label)
        self.machine['units'][0]['imports'].append(label)
        self.positions.pop()
        return {'boom_m90'}

    def test_mixed_preserves_pending_and_error_rows(self):
        diagnostics = self.mixed_sites()
        before = deepcopy(self.selection)
        result = self.stage(diagnostics)
        self.assertEqual(self.selection, before)
        self.assertEqual(result['retained_diagnostics'], ['boom_m90'])
        self.assertEqual(result['tables'], before['selected_dispatch_tables'])
        self.assertEqual([r['PC'] for r in result['calls']], [1, 5])
        self.assertEqual(result['adapters']['unit']['exports'], [self.label])
        self.assertFalse(result['link_ready'] or result['linked'] or result['executed'])

    def test_mixed_requires_both_diagnostic_sources(self):
        diagnostics = self.mixed_sites()
        with self.assertRaisesRegex(ValueError, 'diagnostic evidence'):
            self.stage()
        self.selection['unprovided_diagnostic_symbols'].clear()
        with self.assertRaisesRegex(ValueError, 'diagnostic evidence'):
            self.stage(diagnostics)

    def test_mixed_rejects_pending_target_as_provider(self):
        diagnostics = self.mixed_sites()
        self.provided.update(diagnostics)
        with self.assertRaisesRegex(ValueError, 'receiver implementation'):
            self.stage(diagnostics)

    def test_mixed_rejects_diagnostic_on_new_adapter(self):
        diagnostics = self.mixed_sites()
        self.table['rows'][1]['target'] = 90
        self.batch['dispatch_sources'][1].update(UID=90, status='retained')
        with self.assertRaisesRegex(ValueError, 'receiver group'):
            self.stage(diagnostics)

    def test_mixed_rejects_missing_table_or_changed_receiver(self):
        diagnostics = self.mixed_sites()
        self.provided.remove('boom_batch_vtable12')
        with self.assertRaisesRegex(ValueError, 'installed dispatch table'):
            self.stage(diagnostics)
        self.provided.add('boom_batch_vtable12')
        self.batch['dispatch_sources'][-1]['receivers'] = [14]
        with self.assertRaisesRegex(ValueError, 'receiver group'):
            self.stage(diagnostics)

    def test_fresh_callback_with_repeated_calls_keeps_parent(self):
        before = deepcopy(self.selection)
        result = self.stage()
        self.assertEqual(self.selection, before)
        self.assertEqual([c['PC'] for c in result['calls']], [1, 5])
        self.assertEqual(result['adapters']['unit']['exports'], [self.label])
        self.assertEqual(result['tables'], {'11': self.table})
        self.assertFalse(result['linked'] or result['executed'] or result['execution_inferred'])

    def test_replay_binds_inherited_declaration_to_both_pcs(self):
        proposal = V._replayed_imports(self.batch, [self.method], self.selection, self.machine)
        expected = dict(owner=6, method=85, Code_SHA256='c' * 64, selected=True)
        self.assertEqual([row['inherited'] for row in proposal['calls']], [expected, expected])
        plain = self.plan()
        self.assertTrue(all('inherited' not in row for row in plain['calls']))
        changed = deepcopy(proposal)
        changed['calls'][1]['inherited']['Code_SHA256'] = 'd' * 64
        with self.assertRaisesRegex(ValueError, 'Different planned calls'):
            V._check_adapters(proposal, changed, self.provided)

    def test_mismatched_inherited_owner(self):
        self.selection['selected_methods']['85']['class_id'] = 12
        with self.assertRaisesRegex(ValueError, 'declaration owner'):
            V._replayed_imports(self.batch, [self.method], self.selection, self.machine)

    def test_missing_instruction_in_shared_adapter(self):
        self.positions.pop()
        with self.assertRaisesRegex(ValueError, 'adapter call positions'):
            self.stage()

    def test_selected_but_unprovided_receiver(self):
        self.provided.remove('boom_m87')
        with self.assertRaisesRegex(ValueError, 'receiver implementation'):
            self.stage()

    def test_other_type_cannot_replace_receiver_constraint(self):
        self.provided.add('boom_t6')
        self.data['imports'] = ['boom_t6']
        with self.assertRaisesRegex(ValueError, 'runtime dependency'):
            self.stage()

    def test_changed_original_member(self):
        self.batch['calls'][1]['member']['name'] = 'different'
        with self.assertRaisesRegex(ValueError, 'original constant pool'):
            self.stage()

    def test_receiver_override_cannot_replace_declared_target(self):
        self.batch['calls'][0]['target'] = 87
        with self.assertRaisesRegex(ValueError, 'declared virtual target'):
            self.stage()


if __name__ == '__main__':
    unittest.main()
