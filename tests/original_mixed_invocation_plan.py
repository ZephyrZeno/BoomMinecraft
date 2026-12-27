"""Mixed current/retained dispatch tables and final-receiver local calls."""
import unittest

from management_library import load


M = load('original-mixed-invocation-plan')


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
