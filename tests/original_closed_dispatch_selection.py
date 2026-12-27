"""New receiver tables must be complete, reachable and backed by concrete code."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load
import original_direct_selection as direct


C = load('original-closed-dispatch-selection')


class DirectGroup(unittest.TestCase):
    def setUp(self):
        direct.DirectSelection.setUp(self)
        self.parent.update(selected_dispatch_sites={}, selected_dispatch_tables={}, dispatch_rows_pruned=False)
        self.methods[1].update(name='delegate', descriptor='()LExample;')
        self.roots[1].update(name='delegate', descriptor='()LExample;')
        self.methods[0].update(Code_hex='2ab60001b0', emitted_PCs=[0, 1, 4], assembly_SHA256='one')
        self.methods[1].update(Code_hex='01b0', emitted_PCs=[0, 1], assembly_SHA256='two')
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=deepcopy(self.roots[0]),
                         actual_build='build', actual_PE='PE', actual_observation='entry')
        self.edge = dict(PC=1, opcode=182, constant=1, kind='original-code', final_receiver=4,
                         defining_class=4, target=2, member=dict(name='delegate', descriptor='()LExample;',
                                                                owner='Example', interface=False))
        self.request.update(actual_build='build', actual_PE='PE', entry='entry', execution_inferred=False,
                            calls=[dict(self.edge, caller=1)], pending_interface_targets=[],
                            virtual_sites=[], verified_interface_calls=[], dispatch_sources=[], additional_virtual_ids=[])
        self.units = [dict(UID=i, exports=list(self.blocks[i]), imports=['boom_m2'] if i == 1 else [],
                           complete_COFF_equal=True, assembly=dict(digest=dict(sha256=m['assembly_SHA256'])))
                      for i, m in enumerate(self.methods, 1)]
        self.diagnostics = {'boom_m1', 'boom_m9'}
        self.provided = set()

    def create(self):
        host = dict(id=4, name='Example', method_ids=[1, 2], origin=self.roots[0]['origin'])
        sources = SimpleNamespace(classes={4: host})

        def method(sources, cls, slot, selected):
            return self.roots[slot], None, dict(bytes=bytes.fromhex(self.methods[slot]['Code_hex']))

        with patch.object(C.MIXED.LINK.BATCH, '_method', method), \
                patch.object(C.MIXED.LINK.BATCH, '_resolve', return_value=(self.edge, (host, 1))):
            return C.create_direct('base', self.request, self.methods, self.blocks, stop=self.stop, seed={},
                                   sources=sources, units=self.units, provided=self.provided,
                                   diagnostics=self.diagnostics, ordinary=self.ordinary,
                                   read=lambda ref: self.parent)

    def test_local_body_without_a_prior_stop(self):
        before = deepcopy(self.parent)
        result = self.create()
        self.assertEqual(result['new_direct_targets'], [2])
        self.assertEqual(result['selection']['retired'], ['boom_m1'])
        self.assertEqual(result['dispatch']['calls'], [dict(caller=1, PC=1, end_PC=4, label='boom_m2')])
        self.assertFalse(result['linked'] or result['executed'] or result['dispatch']['execution_inferred'])
        self.assertEqual(self.parent, before)

    def test_previously_pending_dependency_also_requires_retirement(self):
        self.parent['unprovided_diagnostic_symbols'].insert(1, 'boom_m2')
        self.diagnostics.add('boom_m2')
        self.assertRaisesRegex(ValueError, 'incomplete replacements', self.create)
        self.ordinary['retired'].append(dict(symbol='boom_m2', ordinary_factory=False))
        self.assertEqual(self.create()['new_direct_targets'], [])

    def test_observation_identity(self):
        for key in ('actual_build', 'actual_PE', 'entry'):
            with self.subTest(key=key), patch.dict(self.request, {key: 'changed'}):
                self.assertRaisesRegex(ValueError, 'observed original', self.create)

    def test_changed_incoming_method(self):
        self.stop['target']['UID'] = 2
        self.assertRaisesRegex(ValueError, 'observed original', self.create)

    def test_no_unrelated_helpers(self):
        self.methods[0].update(Code_hex='01b0', emitted_PCs=[0, 1])
        self.request['calls'].clear()
        self.units[0]['imports'].clear()
        self.assertRaisesRegex(ValueError, 'Unreachable', self.create)

    def test_missing_local_import(self):
        self.units[0]['imports'].clear()
        self.assertRaisesRegex(ValueError, 'missing direct import', self.create)

    def test_failed_assembly_comparison(self):
        self.units[1]['complete_COFF_equal'] = False
        self.assertRaisesRegex(ValueError, 'original body', self.create)

    def test_original_target_cannot_be_redirected(self):
        self.request['calls'][0]['target'] = 1
        self.assertRaisesRegex(ValueError, 'original resolution', self.create)

    def test_no_other_diagnostic_as_provider(self):
        self.units[1]['imports'].append('boom_m9')
        self.assertRaisesRegex(ValueError, 'unresolved direct import', self.create)

    def test_existing_definition_cannot_be_replaced(self):
        for name in ('boom_m2', 'boom_m2_body'):
            self.provided = {name}
            self.assertRaisesRegex(ValueError, 'Existing provider', self.create)

    def test_missing_entry_diagnostic(self):
        self.diagnostics.remove('boom_m1')
        self.assertRaisesRegex(ValueError, 'entry diagnostic', self.create)

    def test_sibling_replay_is_required(self):
        self.request['super_predicates'] = dict(methods=[2])
        with patch.object(C, '_load') as loader:
            loader.return_value._super_predicates.return_value = None
            self.assertRaisesRegex(ValueError, 'observed receiver', self.create)
            loader.return_value._super_predicates.return_value = dict(super_predicates=dict(methods=[3]))
            self.assertRaisesRegex(ValueError, 'observed receiver', self.create)


class ClosedDispatch(unittest.TestCase):
    def setUp(self):
        direct.RetainedVirtualEntries.setUp(self)
        self.parent['selected_dispatch_tables'] = {}
        self.request['virtual_sites'][0]['table_selected'] = False
        self.request['dispatch_sources'][0].update(site=self.label, table=8)
        self.request['original_method_roots'][0]['Code_length'] = len(bytes.fromhex(self.methods[0]['Code_hex']))
        self.table.update(array_target=None, array_error=13)
        self.units[0]['exports'] = ['boom_m1', 'boom_m1_body']
        self.diagnostics = {'boom_m1', 'boom_m9'}
        self.provided.update({'boom_m22', 'boom_t5', 'boom_batch_virtual_invoke'})
        self.proposal['retained_tables'] = []
        self.proposal['additions']['selected_dispatch_tables'] = {'8': self.table}
        self.proposal['additions']['selected_dispatch_data_sha256']['boom_batch_vtable8'] = 'd' * 64
        self.data = self.proposal['dispatch_data']
        self.data['exports'].append('boom_batch_vtable8')
        self.data.update(tables=['8'], imports=['boom_m22', 'boom_t5'], writable_data=False,
                         Code_emitted=False, target_Code_selection=[dict(UID=22, original_Code_selected=True)])

    def create(self, root=1):
        with patch.object(C.READY.ADAPTERS, 'select', return_value=self.proposal):
            return C.create('base', self.request, self.methods, self.blocks, root=root,
                            ordinary=self.ordinary, sources=self.sources, units=self.units,
                            provided=self.provided, diagnostics=self.diagnostics, read=lambda _: self.parent)

    def fresh_virtual(self):
        self.request.update(direct_method_ids=[1], additional_virtual_ids=[2])
        self.request['dispatch_sources'][0].update(UID=2, status='request', receivers=[7])
        return C._override_roots(self.sources, self.parent, self.request, 1, None)

    def test_fresh_virtual_dependency_uses_new_table(self):
        self.assertEqual(self.fresh_virtual(), ((), {2}))

    def test_fresh_virtual_cannot_use_retained_table(self):
        self.request['virtual_sites'][0]['table_selected'] = True
        self.assertRaisesRegex(ValueError, 'new virtual dependency', self.fresh_virtual)

    def test_fresh_virtual_requires_the_same_call_position(self):
        self.request['dispatch_sources'][0]['PC'] += 1
        self.assertRaisesRegex(ValueError, 'new virtual dependency', self.fresh_virtual)

    def test_fresh_virtual_cannot_replace_root(self):
        self.fresh_virtual()
        self.request['additional_virtual_ids'] = [1]
        self.parent['unprovided_diagnostic_symbols'].remove('boom_m1')
        self.request['dispatch_sources'][0]['UID'] = 1
        self.assertRaisesRegex(ValueError, 'new virtual dependency',
                               C._override_roots, self.sources, self.parent, self.request, 1, None)

    def test_fresh_virtual_requires_a_concrete_receiver(self):
        self.fresh_virtual()
        self.request['dispatch_sources'][0]['receivers'] = []
        self.assertRaisesRegex(ValueError, 'new virtual dependency',
                               C._override_roots, self.sources, self.parent, self.request, 1, None)

    def test_complete_new_table(self):
        prior = deepcopy(self.parent)
        result = self.create()
        self.assertEqual(self.parent, prior)
        selected = C.DIRECT.PATCH.restore(result['selection'], read=lambda _: self.parent)
        self.assertEqual(selected['selected_dispatch_tables'], {'8': self.table})
        self.assertEqual(selected['unprovided_diagnostic_symbols'], ['boom_m9'])
        self.assertEqual([(r['PC'], r['label']) for r in result['dispatch']['calls']],
                         [(1, self.label), (4, 'boom_m23')])
        self.assertEqual(result['replay']['procedures'], 3)
        self.assertFalse(result['linked'] or result['executed'])

    def test_provider_cannot_be_diagnostic(self):
        self.diagnostics.add('boom_m22')
        self.assertRaisesRegex(ValueError, 'provider', self.create)

    def test_method_requires_its_own_stop(self):
        self.diagnostics.remove('boom_m1')
        self.assertRaisesRegex(ValueError, 'diagnostic', self.create)

    def test_wrong_root(self):
        self.assertRaisesRegex(ValueError, 'observed root', self.create, 7)

    def test_missing_receiver_implementation(self):
        self.provided.remove('boom_m22')
        self.assertRaisesRegex(ValueError, 'dispatch import', self.create)

    def test_undeclared_target_reference(self):
        self.data['imports'].remove('boom_m22')
        self.assertRaisesRegex(ValueError, 'dispatch import', self.create)

    def test_existing_table_cannot_be_replaced(self):
        self.parent['selected_dispatch_tables']['8'] = self.table
        self.assertRaisesRegex(ValueError, 'new dispatch', self.create)

    def test_no_array_fallback_pruning(self):
        self.table.update(array_target=9, array_error=0)
        self.data['unselected_target_UIDs'] = [9]
        self.assertRaisesRegex(ValueError, 'still needs receiver', self.create)

    def test_missing_caller_body(self):
        self.units[0]['exports'].pop()
        self.assertRaisesRegex(ValueError, 'Missing Java body', self.create)

    def test_undeclared_caller_import(self):
        self.units[0]['imports'].append('boom_m9')
        self.assertRaisesRegex(ValueError, 'method import', self.create)

    def test_writable_dispatch_data_rejected(self):
        self.data['writable_data'] = True
        self.assertRaisesRegex(ValueError, 'mutable receiver data', self.create)

    def test_missing_concrete_target(self):
        self.data['target_Code_selection'].clear()
        self.assertRaisesRegex(ValueError, 'target selection', self.create)

    def test_reachability_includes_fallback_and_direct_cycle(self):
        calls = [dict(caller=1, table=8), dict(caller=3, label='boom_m4'), dict(caller=4, label='boom_m1')]
        tables = {'8': dict(rows=[dict(target=2), dict(target=None)], array_target=3)}
        C._reachable(1, calls, tables, {1, 2, 3, 4})
        self.assertRaisesRegex(ValueError, 'Unreachable', C._reachable, 1, calls, tables, {1, 2, 3, 4, 5})

    def test_registration_roots_can_reach_a_new_virtual_target(self):
        calls = [dict(caller=3, table=8)]
        tables = {'8': dict(rows=[dict(target=4)], array_target=None)}
        C._reachable(1, calls, tables, {1, 3, 4}, peers=[3])
        with self.assertRaisesRegex(ValueError, 'Unreachable'):
            C._reachable(1, calls, tables, {1, 3, 4, 5}, peers=[3])
        for peers in [[1], [3, 3], [9]]:
            with self.assertRaisesRegex(ValueError, 'override roots'):
                C._reachable(1, calls, tables, {1, 3, 4}, peers=peers)

    def override_route(self):
        group = dict(method_ids=[1, 9], dependency_ids=[22], execution_inferred=False)
        request = dict(registration_overrides=group, additional_virtual_ids=[22],
                       original_method_roots=[dict(UID=i) for i in (1, 9, 22)])
        return dict(kind='bytecode', expansion='registration-overrides', stop=dict(target=dict(UID=1)),
                    initial_request=dict(direct_method_ids=[1]), request=request)

    def test_registration_replay_separates_new_and_pending_targets(self):
        route = self.override_route()
        with patch.object(C, '_load') as load_batch:
            load_batch.return_value.expand_overrides.return_value = deepcopy(route['request'])
            args = self.sources, self.parent, route['request'], 1, route
            self.assertEqual(C._override_roots(*args), ([9], {22}))
            self.parent['unprovided_diagnostic_symbols'].append('boom_m22')
            self.assertEqual(C._override_roots(*args), ([9], set()))

    def test_registration_cannot_invent_roots_or_dependencies(self):
        route = self.override_route()
        request = deepcopy(route['request'])
        for key, value in [('method_ids', [1, 8]), ('dependency_ids', [22, 23])]:
            mutated = deepcopy(request)
            mutated['registration_overrides'][key] = value
            with patch.object(C, '_load') as load_batch:
                load_batch.return_value.expand_overrides.return_value = request
                with self.assertRaisesRegex(ValueError, 'differ'):
                    C._override_roots(self.sources, self.parent, mutated, 1, route)
        for root, source in [(9, route), (1, None)]:
            with self.assertRaisesRegex(ValueError, 'observed registration'):
                C._override_roots(self.sources, self.parent, request, root, source)

    def test_registration_new_target_cannot_replace_a_diagnostic(self):
        empty = dict(verified=True, retired=[])
        args = self.parent, 'base', self.request, self.methods, self.blocks, empty, empty, {1}, set()
        with self.assertRaisesRegex(ValueError, 'Retired diagnostics'):
            C.DIRECT._selection(*args, new_virtual_targets={1})
        self.parent['unprovided_diagnostic_symbols'].remove('boom_m1')
        current, _ = C.DIRECT._selection(*args, new_virtual_targets={1})
        self.assertEqual(current['unprovided_diagnostic_symbols'], ['boom_m9'])
        self.assertIn('1', current['selected_methods'])

    def test_registration_dependency_needs_a_concrete_row(self):
        self.diagnostics.remove('boom_m1')
        unit = C.READY.adapter_assembly(self.proposal, self.methods, self.units)
        adapters = dict(ready=self.proposal, unit=unit)
        with self.assertRaisesRegex(ValueError, 'concrete receiver'):
            C._check_providers(self.methods, self.units, self.parent['selected_methods'], adapters,
                               self.provided, self.diagnostics, fresh={1})
        self.table['array_target'] = 1
        with self.assertRaisesRegex(ValueError, 'concrete receiver'):
            C._check_providers(self.methods, self.units, self.parent['selected_methods'], adapters,
                               self.provided, self.diagnostics, fresh={1})

    def mixed_dependencies(self, **changes):
        edge = dict(caller=2, PC=2, opcode=183, target=3, kind='original-code')
        edge.update(changes)
        request = dict(calls=[edge], additional_virtual_ids=[2])
        return C._new_direct_dependencies(self.parent, request, {1, 2, 3}, {1}, {2})

    def test_mixed_dependency_keeps_virtual_and_direct_targets_distinct(self):
        self.assertEqual(self.mixed_dependencies(), {3})
        self.parent['unprovided_diagnostic_symbols'].append('boom_m3')
        self.assertEqual(self.mixed_dependencies(), set())

    def test_mixed_dependency_needs_an_incoming_original_call(self):
        for change in [dict(caller=3), dict(caller=4), dict(target=2), dict(opcode=185),
                       dict(kind='selected'), dict(kind='virtual-dispatch')]:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'direct dependency'):
                self.mixed_dependencies(**change)

    def test_mixed_dependency_cannot_replace_an_entry_or_virtual_target(self):
        edge = dict(caller=2, PC=2, opcode=183, target=3, kind='original-code')
        for entries, virtual in [({1, 3}, [2]), ({1}, [2, 3])]:
            request = dict(calls=[edge], additional_virtual_ids=virtual)
            with self.assertRaisesRegex(ValueError, 'direct dependency'):
                C._new_direct_dependencies(self.parent, request, {1, 2, 3}, entries, {2})

    def test_mixed_dependency_cannot_use_a_table_row_as_a_direct_provider(self):
        self.diagnostics.remove('boom_m1')
        self.table['rows'].append(dict(receiver=4, target=1, error=0))
        adapters = dict(ready=self.proposal, unit=C.READY.adapter_assembly(self.proposal, self.methods, self.units))
        with self.assertRaisesRegex(ValueError, 'unverified receiver'):
            C._check_providers(self.methods, self.units, self.parent['selected_methods'], adapters,
                               self.provided, self.diagnostics, direct={1})
