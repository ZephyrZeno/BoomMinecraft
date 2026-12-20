"""Inherited invokevirtual discovery with retained and newly requested receiver tables."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-retained-interface-batch.py'
spec = importlib.util.spec_from_file_location('inherited_batch', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InheritedBatch(unittest.TestCase):
    def setUp(self):
        self.base = ClassFile('api/Base', 0, [(11, 'read', '()V', 1, 'b1')])
        self.middle = ClassFile('api/Middle', 1, [])
        self.child = ClassFile('app/Child', 2, [(12, 'run', '()V', 1, '2a b60004 2a b60004 2a b70005 b1')])
        override = ClassFile('app/Override', 3, [(13, 'read', '()V', 1, 'b1')])
        existing = ClassFile('app/Existing', 4, [(14, 'read', '()V', 1, 'b1')])
        native = ClassFile('app/Native', 5, [(15, 'read', '()V', 257, None)])
        raw = [self.base, self.middle, self.child, override, existing, native]
        self.classes = [r.cls for r in raw]
        self.files = {r.name: r for r in raw}
        for cls, parent in zip(raw, [None, self.base, self.middle, self.child, self.child, self.child]):
            cls.parent = parent.name if parent else None
        self.child.refs[4] = dict(owner=self.child.name, name='read', descriptor='()V', interface=False)
        self.child.refs[5] = dict(self.child.refs[4], owner=self.middle.name)
        self.selection = dict(selected_methods={'14': existing.selection(0)}, selected_dispatch_sites={},
                              selected_dispatch_tables={}, dispatch_rows_pruned=False)
        self.site = dict(label='boom_batch_call_2_4_182', caller_class=2, caller_methods=[12],
                         class_sha256=self.child.cls['origin']['sha256'], constant=4, opcode=182,
                         descriptor='()V', resolved_method=11, diagnostic=None, table=8,
                         dispatch=dict(symbolic_owner=2, receiver_constraint=2, resolved_owner=0,
                                       resolved_index=0, interface=False))
        self.table = dict(id=8, interface=False, diagnostic=None, resolved_method=11, array_target=None,
                          array_error=13, rows=[dict(receiver=i, target=t, error=0)
                                                for i, t in [(2, 11), (3, 13), (4, 14), (5, 15)]])
        self.table['rows'].append(dict(receiver=6, target=None, error=13))
        self.cache = SimpleNamespace(site={self.site['label']: self.site}.__getitem__,
                                     table={8: self.table}.__getitem__)
        target = M.Q.B._method(self, self.child.cls, 0, self.selection['selected_methods'])[0]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         target=target, diagnostic=dict(canonical_symbol='boom_m12'))

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def plan(self, **options):
        with patch.object(M.Q.V.I, '_cache', return_value=self.cache):
            return M.partition(self, self.selection, self.stop, **options)

    def test_complete_table_and_repeated_calls(self):
        before = deepcopy((self.selection, self.site, self.table))
        plan = self.plan()
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [12, 11, 13])
        self.assertEqual([s['PC'] for s in plan['virtual_sites']], [1, 5])
        self.assertEqual([e['opcode'] for e in plan['calls']], [182, 182, 183])
        for site in plan['virtual_sites']:
            self.assertEqual(site['inherited'], dict(symbolic_owner=2, resolved_owner=0,
                                                     resolved_index=0, resolved_method=11))
            self.assertEqual(site['error_rows'], [self.table['rows'][-1]])
        self.assertEqual([e['status'] for e in plan['dispatch_sources']],
                         ['request', 'request', 'selected', 'native'] * 2)
        self.assertEqual(before, (self.selection, self.site, self.table))
        self.assertFalse(plan['execution_inferred'] or plan['link_ready'] or plan['dispatch_rows_pruned'])

    def test_protected_on_own_class(self):
        self.base.methods[0]['access'] = 4
        self.assertEqual(self.plan()['additional_virtual_ids'], [11, 13])

    def package_abstract_case(self):
        self.base = ClassFile('app/Base', 0, [(11, 'read', '()V', 0x400, None)])
        self.base.access = self.base.cls['access'] = 0x421
        self.base.parent = None
        self.middle = ClassFile('app/Middle', 1, [])
        self.middle.parent = self.base.name
        self.child.parent = self.middle.name
        self.child.bodies[0] = bytes.fromhex('2a b60004 b1')
        for cls in (self.base, self.middle):
            self.classes[cls.cls['id']] = cls.cls
            self.files[cls.name] = cls
        self.table['rows'][0].update(target=None, error=14)
        self.stop['target'] = M.Q.B._method(self, self.child.cls, 0, self.selection['selected_methods'])[0]

    def test_package_abstract_declaration_keeps_existing_receiver_errors(self):
        self.package_abstract_case()
        before = deepcopy(self.table)
        plan = self.plan(follow_final_calls=True)
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [12, 13])
        self.assertEqual(plan['virtual_sites'][0]['inherited']['resolved_method'], 11)
        self.assertEqual(plan['virtual_sites'][0]['error_rows'], [before['rows'][0], before['rows'][-1]])
        self.assertEqual(before, self.table)

    def test_package_abstract_method_is_never_callable(self):
        self.package_abstract_case()
        self.table['rows'][0].update(target=11, error=0)
        self.assertRaises(ValueError, self.plan)

    def test_package_abstract_method_requires_same_defining_loader(self):
        self.package_abstract_case()
        self.base.cls['origin']['loader'] = 'platform'
        self.assertRaises(ValueError, self.plan)

    def test_selected_inherited_final_does_not_require_a_virtual_table(self):
        self.base.methods[0]['access'] = 17
        self.selection['selected_methods']['11'] = self.base.selection(0)
        with patch.object(M.Q.V, '_site', side_effect=AssertionError('unexpected virtual lookup')):
            plan = self.plan()
        self.assertFalse(plan['virtual_sites'])
        self.assertEqual([(f['PC'], f['resolved_method']) for f in plan['inherited_final_calls']],
                         [(1, 11), (5, 11)])
        self.assertEqual([(r['target'], r['defining_class']) for r in plan['calls'] if r.get('inherited_final')],
                         [(11, 0), (11, 0)])
        self.assertNotIn('inherited_final', plan['calls'][-1])

    def test_final_target_must_be_the_selected_body(self):
        self.base.methods[0]['access'] = 17
        self.selection['selected_methods']['11'] = dict(self.base.selection(0), code_sha256='0' * 64)
        self.assertRaises(ValueError, self.plan)

    def test_unselected_final_dependency_is_requested_once_for_both_pcs(self):
        self.base.methods[0]['access'] = 17
        with patch.object(M.Q.V, '_site', side_effect=AssertionError('unexpected virtual lookup')):
            plan = self.plan(follow_final_calls=True)
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [12, 11])
        self.assertEqual([(c['PC'], c['target'], c['kind']) for c in plan['calls'] if c.get('inherited_final')],
                         [(1, 11, 'original-code'), (5, 11, 'original-code')])
        self.assertTrue(all(row['requires_code'] for row in plan['inherited_final_calls']))
        self.assertFalse(plan['virtual_sites'] or plan['dispatch_rows_pruned'] or plan['link_ready'])
        self.assertRaises(M.Q.BatchLimitExceeded, self.plan, follow_final_calls=True, max_methods=1)

    def test_new_final_method_contributes_its_direct_dependencies(self):
        self.base.methods[0]['access'] = 17
        self.base.methods.append(dict(name='helper', descriptor='()V', access=10))
        self.base.cls['method_ids'].append(17)
        self.base.bodies[:] = [bytes.fromhex('b80001 b1'), b'\xb1']
        self.base.refs[1] = dict(owner=self.base.name, name='helper', descriptor='()V', interface=False)
        plan = self.plan(follow_final_calls=True)
        self.assertEqual([r['UID'] for r in plan['original_method_roots']], [12, 11, 17])
        self.assertEqual(plan['calls'][-1]['target'], 17)
        self.assertRaises(M.Q.BatchLimitExceeded, self.plan, max_methods=2, follow_final_calls=True)

    def test_inherited_final_expansion_requires_original_java_and_hierarchy(self):
        self.assertRaises(ValueError, self.plan, follow_inherited=False, follow_final_calls=True)
        self.assertRaises(ValueError, self.plan, follow_final_calls=1)
        for access in (0x111, 0x411, 0x19, 0x12):
            self.base.methods[0]['access'] = access
            with self.subTest(access=access), self.assertRaises(ValueError):
                self.plan(follow_final_calls=True)

    def test_final_call_identity_must_survive_a_second_walk(self):
        edge = dict(caller=12, PC=1, constant=4, opcode=182, kind='inherited-or-special-resolution')
        binding = {(12, 1): dict(constant=4, resolved_method=11, resolved_owner=0)}
        for change in [dict(PC=5), dict(opcode=183), dict(constant=5), dict(kind='virtual-dispatch')]:
            self.assertRaises(ValueError, M.Q.bind_inherited_finals, [dict(edge, **change)], binding)

    def test_visibility_and_nonvirtual_methods(self):
        for access in (0, 2, 9, 17):
            with self.subTest(access=access):
                self.base.methods[0]['access'] = access
                self.assertRaises(ValueError, self.plan)

    def test_nearer_declaration_wins(self):
        self.middle.methods.append(dict(self.base.methods[0]))
        self.middle.cls['method_ids'].append(16)
        self.middle.bodies.append(bytes.fromhex('b1'))
        self.assertRaises(ValueError, self.plan)

    def test_wrong_resolution_or_receiver_constraint(self):
        for field, new in [('resolved_index', 1), ('resolved_owner', 1),
                           ('symbolic_owner', 1), ('receiver_constraint', 0)]:
            with self.subTest(field=field), patch.dict(self.site['dispatch'], {field: new}):
                self.assertRaises(ValueError, self.plan)

    def test_incomplete_or_cyclic_hierarchy(self):
        for name in ['app/Child', 'api/Missing', None]:
            with self.subTest(name=name):
                self.middle.parent = name
                self.assertRaises(ValueError, self.plan)

    def test_generated_superclass_is_not_original(self):
        self.middle.cls['origin']['generated'] = True
        self.assertRaises(ValueError, self.plan)

    def test_retained_table_and_budget(self):
        self.selection['selected_dispatch_tables']['8'] = deepcopy(self.table)
        self.assertTrue(self.plan()['virtual_sites'][0]['table_selected'])
        self.assertRaises(ValueError, self.plan, max_methods=2)
        self.selection['selected_dispatch_tables']['8']['rows'].pop()
        self.assertRaises(ValueError, self.plan)

    def test_reuse_keeps_repeated_calls_and_separate_special_invocation(self):
        self.selection['selected_dispatch_tables']['8'] = deepcopy(self.table)
        full = self.plan()
        plan = self.plan(max_methods=1, reuse_virtual_tables=True)
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [12])
        self.assertEqual(plan['calls'], full['calls'])
        self.assertEqual(plan['virtual_sites'], full['virtual_sites'])
        self.assertEqual([r['status'] for r in plan['dispatch_sources']],
                         ['retained', 'retained', 'selected', 'native'] * 2)
        self.assertFalse(plan['link_ready'])
        self.selection['selected_dispatch_tables']['8']['rows'].pop()
        self.assertRaises(ValueError, self.plan, reuse_virtual_tables=True)

    def test_explicit_direct_only_comparison(self):
        plan = self.plan(follow_inherited=False)
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [12])
        self.assertFalse(plan['virtual_sites'])
        self.assertRaises(ValueError, self.plan, follow_inherited=1)


if __name__ == '__main__':
    unittest.main()
