"""Mixed current/retained dispatch tables and final-receiver local calls."""
import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import patch

from management_library import load


M = load('original-mixed-invocation-plan')


class DirectOnly(unittest.TestCase):
    def setUp(self):
        self.previous = dict(selected_dispatch_tables={'8': 'table'}, selected_dispatch_sites={'entry': 8})
        self.current = deepcopy(self.previous)
        self.request = dict(virtual_sites=[], verified_interface_calls=[], dispatch_sources=[],
                            required_interface_sites=[], required_interface_tables=[], additional_virtual_ids=[],
                            calls=[dict(kind='original-code'), dict(kind='selected')])
        self.methods = [dict(bindings=[])]

    def check(self):
        M._direct_only(self.previous, self.current, self.request, self.methods)

    def test_retained_tables_are_unchanged(self):
        self.check()
        for key in self.current:
            with self.subTest(key=key), patch.dict(self.current, {key: {}}):
                self.assertRaisesRegex(ValueError, 'Unexpected dispatch', self.check)

    def test_dispatch_work_cannot_be_hidden(self):
        for key in self.request.keys() - {'calls'}:
            with self.subTest(key=key), patch.dict(self.request, {key: ['site']}):
                self.assertRaisesRegex(ValueError, 'Unexpected dispatch', self.check)

    def test_native_and_adapter_calls_do_not_qualify(self):
        for kind in ('native', 'interface-dispatch', 'virtual-dispatch'):
            with self.subTest(kind=kind), patch.dict(self.request['calls'][0], kind=kind):
                self.assertRaisesRegex(ValueError, 'Unexpected dispatch', self.check)

    def test_hidden_binding(self):
        self.methods[0]['bindings'].append(dict(kind='virtual_dispatch'))
        self.assertRaisesRegex(ValueError, 'Unexpected dispatch', self.check)


class MixedCalls(unittest.TestCase):
    def setUp(self):
        self.method = dict(Class=4, declared_slot=1, Class_SHA256='class', access=4,
                           name='check', descriptor='(I)V')
        self.owner = dict(id=4, method_ids=[10, 11], origin=dict(sha256='class'))
        self.edge = dict(caller=12, PC=2, opcode=182, final_receiver=5, defining_class=4, target=11,
                         member=dict(name='check', descriptor='(I)V', interface=False))
        self.previous = dict(selected_dispatch_tables={}, selected_dispatch_sites={})
        self.current = dict(selected_dispatch_tables={}, selected_dispatch_sites={}, selected_methods={})
        self.request = dict(calls=[], dispatch_sources=[], virtual_sites=[], verified_interface_calls=[])
        self.calls = []
        for i, interface in enumerate([False, True]):
            member = dict(name='read', descriptor='()D', interface=interface)
            rows = [dict(receiver=7, target=14, error=0), dict(receiver=8, target=None, error=2)]
            table = dict(id=i, rows=rows, interface=interface, diagnostic=None,
                         resolved_method=10, array_target=None)
            binding = dict(label=f'site{i}', opcode=185 if interface else 182, diagnostic=None, table=i,
                           resolved_method=10, dispatch=dict(symbolic_owner=2, resolved_owner=4, resolved_index=0))
            self.current['selected_dispatch_sites'][binding['label']] = binding
            self.current['selected_dispatch_tables'][str(i)] = table
            position = dict(caller=12, PC=5 + i * 3)
            self.calls.append(dict(position, label=binding['label'], table=i))
            self.request['calls'].append(dict(position, member=member))
            site = dict(position, site=binding['label'], member=member, table=i, site_selected=False,
                        table_selected=interface, error_rows=[rows[1].copy()])
            if interface:
                site['groups'] = {'14': [7]}
                self.previous['selected_dispatch_tables'][str(i)] = table.copy()
                self.request['verified_interface_calls'].append(site)
            else:
                self.request['virtual_sites'].append(site)
                self.request['dispatch_sources'].append(dict(position, site=site['site'], table=i,
                                                             UID=14, receivers=[7]))

    def local(self, imports=('boom_m11',)):
        return M._local(self.edge, (self.owner, 1), {11: self.method}, imports)

    def tables(self):
        return M._tables(self.previous, self.current, self.request, self.calls)

    def abstract(self):
        self.calls[0]['inherited'] = dict(owner=4, method=10, selected=False, abstract=True, Code_SHA256=None)
        self.request['virtual_sites'][0]['inherited'] = dict(symbolic_owner=2, resolved_owner=4,
                                                             resolved_index=0, resolved_method=10)

    def test_local_parent(self):
        self.assertEqual(self.local(), dict(caller=12, PC=2, end_PC=5, label='boom_m11'))

    def ancestor(self, parent='p/Base', **changes):
        self.owner['name'] = 'p/Ancestor'
        edge = dict(self.edge, opcode=183, direct_superclass=5, superclass_chain=[5, 4],
                    member=dict(self.edge['member'], owner='p/Base'))
        del edge['final_receiver']
        edge.update(changes)
        return M._local(edge, (self.owner, 1), {11: self.method}, ['boom_m11'], symbolic_parent=parent)

    def test_local_ancestor_binds_the_declaring_method(self):
        for flags in (1, 4):
            self.method['access'] = flags
            self.assertEqual(self.ancestor(superclass_chain=[5, 6, 4]),
                             dict(caller=12, PC=2, end_PC=5, label='boom_m11'))

    def test_local_ancestor_requires_replayed_parent_and_path(self):
        for path in ([], [4], [5], [6, 4], [5, 7], [5, 6, 5, 4]):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'direct superclass'):
                self.ancestor(superclass_chain=path)
        for parent in (None, 'p/Ancestor', 'q/Base'):
            with self.assertRaisesRegex(ValueError, 'direct superclass'):
                self.ancestor(parent)

    def test_local_ancestor_rejects_other_invocation_modes(self):
        for change in [dict(opcode=182), dict(opcode=184), dict(final_receiver=4), dict(direct_superclass=4)]:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'direct superclass'):
                self.ancestor(**change)

    def test_local_ancestor_requires_accessible_instance_code(self):
        for access in [0, 2, 9, 0x21, 0x101, 0x401]:
            self.method['access'] = access
            with self.subTest(access=access), self.assertRaisesRegex(ValueError, 'local implementation'):
                self.ancestor()

    def test_super_call_to_a_local_parent_implementation(self):
        self.owner['name'] = self.edge['member']['owner'] = 'p/Base'
        self.edge.pop('final_receiver')
        self.edge.update(opcode=183, direct_superclass=4)
        self.assertEqual(self.local(), dict(caller=12, PC=2, end_PC=5, label='boom_m11'))
        self.assertRaisesRegex(ValueError, 'missing direct import', self.local, ())

    def test_super_call_rejects_unproven_owners(self):
        self.owner['name'] = self.edge['member']['owner'] = 'p/Base'
        self.edge.pop('final_receiver')
        self.edge.update(opcode=183, direct_superclass=4)
        edge = self.edge
        for change in [dict(opcode=184), dict(final_receiver=4), dict(direct_superclass=5),
                       dict(superclass_chain=[4]), dict(member=dict(edge['member'], owner='p/Other')),
                       dict(member=dict(edge['member'], interface=True))]:
            self.edge = dict(edge, **change)
            with self.assertRaisesRegex(ValueError, 'direct superclass'):
                self.local()

    def test_missing_final_resolution(self):
        self.edge.pop('final_receiver')
        self.assertRaisesRegex(ValueError, 'final receiver', self.local)

    def test_missing_local_import(self):
        self.assertRaisesRegex(ValueError, 'direct import', self.local, ('boom_m12',))

    def test_wrong_declaring_slot(self):
        self.method['declared_slot'] = 0
        self.assertRaisesRegex(ValueError, 'implementation', self.local)

    def test_abstract_local_body(self):
        self.method['access'] |= 0x400
        self.assertRaisesRegex(ValueError, 'implementation', self.local)

    def test_mixed_tables(self):
        self.abstract()
        sites, tables = self.tables()
        self.assertEqual(set(sites), {'site0', 'site1'})
        self.assertEqual(set(tables), {'0', '1'})

    def test_inherited_abstract_not_callable(self):
        self.abstract()
        self.current['selected_dispatch_tables']['0']['array_target'] = 10
        self.assertRaisesRegex(ValueError, 'Abstract declaration', self.tables)

    def test_inherited_abstract_not_selected(self):
        self.abstract()
        self.current['selected_methods']['10'] = {}
        self.assertRaisesRegex(ValueError, 'Abstract declaration', self.tables)

    def test_retained_table_cannot_change(self):
        self.previous['selected_dispatch_tables']['1']['rows'] = []
        self.assertRaisesRegex(ValueError, 'Existing dispatch', self.tables)

    def test_new_table_must_keep_error_rows(self):
        self.current['selected_dispatch_tables']['0']['rows'].pop()
        self.assertRaisesRegex(ValueError, 'receiver groups', self.tables)

    def test_group_cannot_move_sites(self):
        self.request['dispatch_sources'][0]['site'] = 'site1'
        self.assertRaisesRegex(ValueError, 'receiver group', self.tables)

    def test_missing_site(self):
        self.request['verified_interface_calls'].clear()
        self.assertRaisesRegex(ValueError, 'Unaccounted', self.tables)

    def test_unrelated_table(self):
        self.current['selected_dispatch_tables']['3'] = {}
        self.assertRaisesRegex(ValueError, 'Unrelated', self.tables)


class SharedInterface(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.virtual = M.LINK._load('original-direct-virtual-batch')

    def setUp(self):
        rows = [dict(receiver=7, target=14, error=0), dict(receiver=8, target=15, error=0),
                dict(receiver=9, target=16, error=0), dict(receiver=11, target=14, error=0)]
        original = dict(id=0, interface=False, resolved_method=10, array_target=None,
                        rows=rows, diagnostic=None)
        mirror = dict(original, id=1, interface=True)
        self.cached = deepcopy([original, mirror])
        self.previous = dict(selected_methods={'16': {}}, selected_dispatch_tables={'1': mirror},
                             unprovided_diagnostic_symbols=['boom_m14', 'boom_m15'])
        binding = dict(dispatch=dict(symbolic_owner=2, receiver_constraint=2))
        self.current = dict(selected_methods={'14': {}, '16': {}}, unprovided_diagnostic_symbols=['boom_m15'],
                            selected_dispatch_tables={'0': original, '1': mirror},
                            selected_dispatch_sites={'site': binding})
        self.site = dict(caller=12, PC=5, site='site', table=0, table_selected=False,
                         inherited=dict(symbolic_owner=2, resolved_owner=4, resolved_method=10),
                         abstract_interface_declaration=True, shared_interface=dict(
                             table=1, receiver_constraint=2, compatible_receivers=[7, 9], retained_targets=[15]))
        self.request = dict(virtual_sites=[self.site], dispatch_sources=[
            dict(caller=12, PC=5, UID=uid, status=status)
            for uid, status in [(14, 'request'), (15, 'retained'), (16, 'selected')]])
        self.calls = [dict(caller=12, PC=5, inherited=dict(abstract=True))]
        self.sources = SimpleNamespace(classes={}, types={})
        for cid in (7, 8, 9, 11):
            name = f'pkg/C{cid}'
            self.sources.classes[cid] = dict(id=cid, name=name, origin=dict(loader=1, sha256=name))
            self.sources.types[cid] = dict(id=cid, kind=1, name=name, source_sha256=name,
                                          defining_loader=1, ancestors=[4, 2] if cid in (7, 9) else [4])

    def check(self, provided=('boom_m16',)):
        cache = SimpleNamespace(table=self.cached.__getitem__)
        with patch.object(M.LINK, '_load', return_value=self.virtual), \
                patch.object(self.virtual.V.I, '_cache', return_value=cache):
            M._check_shared(self.sources, self.previous, self.current, self.request, self.calls, provided)

    def test_preserves_all_rows_and_replays_the_original_table(self):
        before = deepcopy((self.previous, self.current, self.request))
        self.check()
        self.assertEqual(before, (self.previous, self.current, self.request))

    def test_one_compatible_receiver_requires_the_whole_implementation(self):
        self.request['dispatch_sources'][0]['status'] = 'retained'
        self.assertRaisesRegex(ValueError, 'Admitted receiver', self.check)

    def test_omitted_proof(self):
        self.site.pop('shared_interface')
        self.assertRaisesRegex(ValueError, 'constrained virtual', self.check)

    def test_receiver_set_cannot_shrink(self):
        self.site['shared_interface']['compatible_receivers'].remove(7)
        self.assertRaisesRegex(ValueError, 'Changed shared', self.check)

    def test_changed_original_table(self):
        self.cached[0]['rows'][0]['target'] = 15
        self.assertRaisesRegex(ValueError, 'Virtual receiver table', self.check)

    def test_changed_binding_constraint(self):
        self.current['selected_dispatch_sites']['site']['dispatch']['receiver_constraint'] = 4
        self.assertRaisesRegex(ValueError, 'constrained virtual', self.check)

    def test_missing_existing_provider(self):
        self.assertRaisesRegex(ValueError, 'Missing implementation', self.check, ())

    def test_unimplemented_target_must_still_have_a_stop(self):
        self.current['unprovided_diagnostic_symbols'].clear()
        self.assertRaisesRegex(ValueError, 'lost its diagnostic', self.check)

    def test_changed_source_loader(self):
        self.sources.types[8]['defining_loader'] = 2
        self.assertRaisesRegex(ValueError, 'original receiver type', self.check)

    def test_rejects_ambiguous_interface_table(self):
        tables = self.previous['selected_dispatch_tables']
        tables['3'] = dict(tables['1'], id=3)
        self.assertRaisesRegex(ValueError, 'Ambiguous retained', self.check)
