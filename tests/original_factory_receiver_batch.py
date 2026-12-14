"""Factory results can suggest work without changing Java receiver selection."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


spec = importlib.util.spec_from_file_location(
    'factory_batch', Path(__file__).resolve().parents[1] / 'scripts' / 'original-factory-receiver-batch.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class FactoryReceiverTests(unittest.TestCase):
    def setUp(self):
        factory = ClassFile('Factory', 1, [(10, 'make', '()LApi;', 9, 'bb0001 59 b70002 b0')])
        caller = ClassFile('App', 2, [(20, 'use', '(LApi;)V', 9, '2a b900030100 2a b900030100 b1')])
        api = ClassFile('Api', 3, [(30, 'run', '()V', 1025, None)])
        api.cls['access'] = api.access = 0x601
        impl = ClassFile('Impl', 4, [(40, '<init>', '()V', 1, 'b1'),
                                     (41, 'run', '()V', 1, '2a b60004 b1'),
                                     (42, 'step', '()V', 1, 'b80005 b1'),
                                     (43, 'work', '()V', 10, 'b1')])
        factory.class_name = {1: 'Impl'}.__getitem__
        factory.refs[2] = dict(owner='Impl', name='<init>', descriptor='()V', interface=False)
        caller.refs[3] = dict(owner='Api', name='run', descriptor='()V', interface=True)
        impl.refs[4] = dict(owner='Impl', name='step', descriptor='()V', interface=False)
        impl.refs[5] = dict(owner='Impl', name='work', descriptor='()V', interface=False)
        self.files = {f.name: f for f in (factory, caller, api, impl)}
        self.classes = [f.cls for f in self.files.values()]
        self.sites, self.tables = {}, {}
        for host, cp, op, owner, slot, target in ((caller, 3, 185, api, 0, 41), (impl, 4, 182, impl, 2, 42)):
            label = f"boom_batch_call_{host.cls['id']}_{cp}_{op}"
            owner_id, resolved = owner.cls['id'], owner.cls['method_ids'][slot]
            self.sites[label] = dict(label=label, caller_class=host.cls['id'], constant=cp, opcode=op,
                class_sha256=host.cls['origin']['sha256'], caller_methods=[20 if op == 185 else 41],
                descriptor='()V', resolved_method=resolved, diagnostic=None, table=cp,
                dispatch=dict(symbolic_owner=owner_id, resolved_owner=owner_id, resolved_index=slot,
                              interface=op == 185))
            self.tables[cp] = dict(id=cp, resolved_method=resolved, diagnostic=None, interface=op == 185,
                                   array_target=None, rows=[dict(receiver=4, target=target, error=0),
                                                            dict(receiver=7, target=None, error=13)])
        self.first, self.inner = self.sites
        self.selection = dict(selected_methods={'20': caller.selection(0)}, dispatch_rows_pruned=False,
                              selected_dispatch_sites={self.first: deepcopy(self.sites[self.first])},
                              selected_dispatch_tables={'3': deepcopy(self.tables[3])})
        self.cache = SimpleNamespace(site=self.sites.__getitem__, table=self.tables.__getitem__)
        self.observe()

    def observe(self):
        target = F.C._method(self, self.files['Factory'].cls, 0, self.selection['selected_methods'])[0]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                         diagnostic=dict(canonical_symbol='boom_m10'))

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def raw(self, cls):
        return self.files[cls['name']]

    def scan(self, callers=(20,), limit=10):
        with patch.object(F.J.V.I, '_cache', return_value=self.cache):
            return F.discover(self, self.selection, self.stop, callers, max_methods=limit)

    def test_expand_deduplicates_and_retains_calls(self):
        before = deepcopy(self.selection)
        result = self.scan()
        self.assertEqual(result['direct_method_ids'], [10, 40])
        self.assertEqual(result['additional_virtual_ids'], [41, 42])
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [10, 41, 42, 40, 43])
        self.assertEqual([(r['PC'], r['target']) for r in result['dispatch_sources']], [(1, 41), (7, 41), (1, 42)])
        self.assertFalse(result['dispatch_rows_pruned'] or result['direct_call_substitution']
                         or result['execution_inferred'] or result['executed'])
        self.assertEqual(self.selection, before)

    def test_other_receiver_is_never_guessed(self):
        self.tables[3]['rows'][0]['receiver'] = 5
        self.selection['selected_dispatch_tables']['3'] = deepcopy(self.tables[3])
        self.assertEqual(self.scan()['additional_virtual_ids'], [])

    def test_no_eligible_caller(self):
        self.assertEqual(self.scan(())['additional_virtual_ids'], [])

    def test_duplicate_or_unselected_callers(self):
        for callers in [(20, 20), (41,), (False,)]:
            with self.subTest(callers=callers), self.assertRaises(ValueError):
                self.scan(callers)

    def test_constructor_must_match_new(self):
        self.files['Factory'].class_name = lambda _: 'App'
        with self.assertRaisesRegex(ValueError, 'Constructor'):
            self.scan()

    def test_no_new_in_factory(self):
        self.files['Factory'].bodies[0] = bytes.fromhex('01 b0')
        self.observe()
        self.assertEqual(self.scan()['allocations'], [])

    def test_changed_caller_bytes(self):
        self.files['App'].bodies[0] = b'\xb1'
        with self.assertRaisesRegex(ValueError, 'selection'):
            self.scan()

    def test_retained_table_changed(self):
        self.selection['selected_dispatch_tables']['3']['rows'].pop()
        with self.assertRaisesRegex(ValueError, 'dispatch differs'):
            self.scan()

    def test_receiver_method_must_match_signature(self):
        self.files['Impl'].methods[1]['name'] = 'other'
        with self.assertRaisesRegex(ValueError, 'signature'):
            self.scan()

    def test_native_implementation_is_not_queued(self):
        impl = self.files['Impl']
        impl.methods[1]['access'] |= 0x100
        impl.bodies[1] = None
        result = self.scan()
        self.assertEqual(result['additional_virtual_ids'], [])
        self.assertEqual([r['state'] for r in result['dispatch_sources']], ['native', 'native'])

    def test_selected_implementation_is_not_queued(self):
        self.selection['selected_methods']['41'] = self.files['Impl'].selection(1)
        self.assertEqual(self.scan()['additional_virtual_ids'], [])

    def test_batch_limit_applies_to_combined_closure(self):
        for limit in (0, True, 1, 4):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.scan(limit=limit)

    def test_pruned_dispatch_is_not_evidence(self):
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaisesRegex(ValueError, 'Unpruned'):
            self.scan()


if __name__ == '__main__':
    unittest.main()
