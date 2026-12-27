"""New receiver tables must be complete, reachable and backed by concrete code."""
from copy import deepcopy
import unittest
from unittest.mock import patch

from management_library import load
import original_direct_selection as direct


C = load('original-closed-dispatch-selection')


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
