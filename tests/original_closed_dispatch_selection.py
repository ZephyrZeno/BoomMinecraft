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
