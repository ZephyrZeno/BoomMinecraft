"""Batch related implementations without collapsing receiver tables or inventing calls."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


spec = spec_from_file_location('interface_provider', Path(__file__).resolve().parents[1] /
                               'scripts' / 'original-interface-provider-batch.py')
BATCH = module_from_spec(spec)
spec.loader.exec_module(BATCH)


class InterfaceProvider(unittest.TestCase):
    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def raw(self, cls):
        return self.files[cls['name']]

    def setUp(self):
        host = ClassFile('Host', 1, [(10, 'read', '(LI;)J', 9, '2a b900010100 ad'),
                                     (11, 'other', '(LI;)J', 9, '2a b900020100 ad')])
        api = ClassFile('I', 2, [(20, 'a', '()J', 1025, None), (21, 'b', '()J', 1025, None)])
        api.access = api.cls['access'] = 0x601
        impl = ClassFile('Impl', 3, [(30, 'a', '()J', 1, 'b80003 ad'),
                                     (31, 'b', '()J', 1, 'b80003 ad'),
                                     (32, 'shared', '()J', 10, '09 ad'),
                                     (33, 'unused', '()J', 1, '0a ad')])
        impl.refs[3] = dict(owner='Impl', name='shared', descriptor='()J', interface=False)
        self.files = {c.name: c for c in (host, api, impl)}
        selected = {'10': host.selection(0), '11': host.selection(1)}
        self.sites, self.tables = {}, {}
        for i, name in enumerate(('a', 'b')):
            host.refs[i+1] = dict(owner='I', name=name, descriptor='()J', interface=True)
            label = f'boom_batch_call_1_{i+1}_185'
            self.sites[label] = dict(label=label, caller_class=1, caller_methods=[10+i], constant=i+1,
                                     class_sha256=host.cls['origin']['sha256'], opcode=185, diagnostic=None,
                                     table=80+i, resolved_method=20+i, descriptor='()J',
                                     dispatch=dict(interface=True, symbolic_owner=2, resolved_owner=2,
                                                   receiver_constraint=2, resolved_index=i))
            self.tables[80+i] = dict(id=80+i, interface=True, diagnostic=None, resolved_method=20+i,
                                     array_target=None, rows=[dict(receiver=3, target=30+i, error=0),
                                                              dict(receiver=4, target=40+i, error=0),
                                                              dict(receiver=5, target=None, error=13)])
        self.selection = dict(selected_methods=selected, dispatch_rows_pruned=False,
                              selected_dispatch_sites=deepcopy(self.sites),
                              selected_dispatch_tables={str(i): deepcopy(t) for i, t in self.tables.items()})
        self.cache = SimpleNamespace(site=self.sites.__getitem__, table=self.tables.__getitem__)
        caller, _, code = BATCH.CALLS._method(self, host.cls, 0, selected)
        actual = BATCH.CALLS._method(self, impl.cls, 0, selected)[0]
        op = next(op for op in BATCH.CALLS.IR.stream(code['bytes']) if op['pc'] == 1)
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=actual,
                         original_Context=dict(UID=10, PC=1), diagnostic=dict(canonical_symbol='boom_m30'),
                         context_location=dict(original=caller, operation=op, member=host.refs[1]),
                         actual_build='build', actual_PE='image', actual_observation='run')

    def prepare(self, limit=512):
        with patch.object(BATCH.INTERFACE.V.I, '_cache', return_value=self.cache):
            return BATCH.prepare(self, self.selection, self.stop, max_methods=limit)

    def test_shared_dependency_scheduled_once(self):
        before = deepcopy(self.selection)
        result = self.prepare()
        self.assertEqual(result['provider_method_ids'], [30, 31])
        self.assertEqual([m['method_id'] for m in result['compiler_requests']], [30, 31, 32])
        self.assertEqual([r['caller'] for r in result['provider_sites']], [10, 11])
        self.assertEqual(self.selection, before)
        self.assertFalse(result['execution_inferred'] or result['link_ready'])

    def test_skip_selected_peer(self):
        self.selection['selected_methods']['31'] = self.files['Impl'].selection(1)
        self.assertEqual(self.prepare()['direct_method_ids'], [30, 32])

    def test_skip_unselected_caller(self):
        del self.selection['selected_methods']['11']
        self.assertEqual(self.prepare()['provider_method_ids'], [30])

    def test_limit_covers_shared_dependency(self):
        with self.assertRaises(ValueError):
            self.prepare(2)

    def test_other_provider_cannot_replace_target(self):
        self.tables[80]['rows'][0]['target'] = 40
        self.selection['selected_dispatch_tables']['80'] = deepcopy(self.tables[80])
        with self.assertRaises(ValueError):
            self.prepare()

    def test_ambiguous_receiver(self):
        self.tables[81]['rows'].append(dict(receiver=3, target=31, error=0))
        self.selection['selected_dispatch_tables']['81'] = deepcopy(self.tables[81])
        with self.assertRaises(ValueError):
            self.prepare()

    def test_reject_changed_peer_method(self):
        self.tables[81]['rows'][0]['target'] = 33
        self.selection['selected_dispatch_tables']['81'] = deepcopy(self.tables[81])
        with self.assertRaises(ValueError):
            self.prepare()

    def test_reject_changed_error_row(self):
        self.selection['selected_dispatch_tables']['81']['rows'].pop()
        with self.assertRaises(ValueError):
            self.prepare()

    def test_missing_peer_site(self):
        del self.selection['selected_dispatch_sites']['boom_batch_call_1_2_185']
        with self.assertRaises(ValueError):
            self.prepare()

    def test_changed_observed_pc(self):
        self.stop['original_Context']['PC'] = 2
        with self.assertRaises(ValueError):
            self.prepare()

    def test_unselected_method_without_a_call_is_not_scheduled(self):
        self.tables[81]['rows'][0] = dict(receiver=3, target=None, error=13)
        self.selection['selected_dispatch_tables']['81'] = deepcopy(self.tables[81])
        self.assertEqual(self.prepare()['direct_method_ids'], [30, 32])

    def test_no_pruning(self):
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.prepare()


if __name__ == '__main__':
    unittest.main()
