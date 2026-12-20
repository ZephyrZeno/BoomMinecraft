"""Exercise virtual call collection inside direct dependencies of an original stop."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

import original_virtual_receiver_batch as fixtures
import original_invocation_batch as invocation


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-direct-virtual-batch.py'
spec = importlib.util.spec_from_file_location('test_direct_virtual', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class NestedCalls(unittest.TestCase):
    def setUp(self):
        f = self.sources = fixtures.VirtualGroup()
        f.setUp()
        root = fixtures.ClassFile('Root', 6, [(8, 'enter', '(LBase;)V', 9, '2a b80001 b1')])
        helper = fixtures.ClassFile('Helper', 7, [(9, 'apply', '(LBase;)V', 9, '2a b60002 b1')])
        root.refs[1] = dict(owner='Helper', name='apply', descriptor='(LBase;)V', interface=False)
        helper.refs[2] = f.files['Impl'].refs[2]
        for cls in [root, helper]:
            f.files[cls.name] = cls
            f.classes.append(cls.cls)
        self.label = 'boom_batch_call_7_2_182'
        f.sites[self.label] = dict(f.sites[f.inner], label=self.label, caller_class=7,
                                   caller_methods=[9], class_sha256=helper.cls['origin']['sha256'])
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         diagnostic=dict(canonical_symbol='boom_m8'),
                         target=M.B._method(f, root.cls, 0, f.selection['selected_methods'])[0])

    def scan(self, limit=16, **options):
        f = self.sources
        with patch.object(M.V.I, '_cache', return_value=f.reader):
            return M.discover(f, f.selection, self.stop, max_methods=limit, **options)

    def test_reuse_first_layer_keeps_every_receiver_and_error(self):
        old = deepcopy(self.sources.selection)
        full = self.scan()
        plan = self.scan(2, reuse_virtual_tables=True, follow_new_tables=True)
        self.assertEqual(self.sources.selection, old)
        self.assertEqual([r['UID'] for r in plan['original_method_roots']], [8, 9])
        self.assertEqual(plan['additional_virtual_ids'], [])
        self.assertEqual(plan['virtual_sites'], full['virtual_sites'])
        self.assertEqual(plan['dispatch_sources'], [
            dict(r, status='retained') if r['status'] == 'request' else r
            for r in full['dispatch_sources']])
        self.assertFalse(plan['dispatch_rows_pruned'] or plan['execution_inferred'])
        self.assertEqual([r['caller'] for r in plan['calls']], [8, 9])

    def test_new_virtual_table_still_requests_all_unselected_methods(self):
        self.sources.selection['selected_dispatch_tables'].clear()
        self.sources.selection['selected_dispatch_sites'].clear()
        plan = self.scan(reuse_virtual_tables=True, follow_new_tables=True)
        self.assertCountEqual(plan['additional_virtual_ids'], [4, 5])
        self.assertTrue(all(not s['table_selected'] for s in plan['virtual_sites']))
        self.assertRaises(ValueError, self.scan, 2, reuse_virtual_tables=True)

    def mirrored_abstract_table(self):
        f = self.sources
        base = f.files['Base']
        base.cls['method_ids'].clear()
        base.methods.clear()
        base.bodies.clear()
        base.parent, base.interfaces = None, ['Measure']
        interface = fixtures.ClassFile('Measure', 8, [(3, 'read', '()V', 0x401, None)])
        interface.access = interface.cls['access'] = 0x601
        interface.interfaces = []
        f.files[interface.name] = interface
        f.classes.append(interface.cls)
        f.sites[self.label]['dispatch'] = dict(symbolic_owner=1, resolved_owner=8,
                                                resolved_index=0, receiver_constraint=1, interface=False)
        f.types = {cls['id']: dict(id=cls['id'], name=cls['name'], kind=1, defining_loader='bootstrap',
                                   source_sha256=cls['origin']['sha256'],
                                   ancestors=[1, 8] if cls['id'] == 2 else [8])
                   for cls in f.classes}
        mirror = dict(deepcopy(f.table), id=18, interface=True)
        f.reader.table = {8: f.table, 18: mirror}.__getitem__
        f.selection.update(selected_dispatch_sites={}, selected_dispatch_tables={'18': deepcopy(mirror)},
                           unprovided_diagnostic_symbols=['boom_m4', 'boom_m5'])
        return mirror

    def mirrored_scan(self):
        return self.scan(follow_inherited=True, reuse_virtual_tables=True)

    def test_new_abstract_site_reuses_only_incompatible_existing_stops(self):
        self.mirrored_abstract_table()
        before = deepcopy(self.sources.selection)
        plan = self.mirrored_scan()
        self.assertEqual(self.sources.selection, before)
        self.assertEqual(plan['additional_virtual_ids'], [4])
        site, = plan['virtual_sites']
        self.assertEqual(site['shared_interface'], dict(table=18, receiver_constraint=1,
                                                        compatible_receivers=[2], retained_targets=[5]))
        self.assertEqual(site['error_rows'], [self.sources.table['rows'][-1]])
        self.assertEqual([(r['UID'], r['status'], r['receivers']) for r in plan['dispatch_sources']],
                         [(4, 'request', [2]), (5, 'retained', [3, 6]), (6, 'native', [4]),
                          (7, 'selected', [5])])
        self.assertFalse(plan['dispatch_rows_pruned'])
        self.assertEqual(self.scan(follow_inherited=True)['additional_virtual_ids'], [4, 5])

    def test_one_compatible_receiver_requires_the_shared_method(self):
        self.mirrored_abstract_table()
        self.sources.types[6]['ancestors'].insert(0, 1)
        self.assertEqual(self.mirrored_scan()['additional_virtual_ids'], [4, 5])

    def test_missing_diagnostic_or_mirror_still_requests_the_target(self):
        self.mirrored_abstract_table()
        self.sources.selection['unprovided_diagnostic_symbols'].remove('boom_m5')
        self.assertEqual(self.mirrored_scan()['additional_virtual_ids'], [4, 5])
        self.sources.selection['unprovided_diagnostic_symbols'].append('boom_m5')
        self.sources.selection['selected_dispatch_tables'].clear()
        self.assertEqual(self.mirrored_scan()['additional_virtual_ids'], [4, 5])

    def test_changed_interface_source_or_receiver_identity_is_rejected(self):
        mirror = self.mirrored_abstract_table()
        mirror['rows'][-1]['error'] += 1
        self.assertRaises(ValueError, self.mirrored_scan)
        mirror['rows'][-1]['error'] -= 1
        self.sources.types[3]['source_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.mirrored_scan)

    def test_reuse_still_checks_target_and_table_identity(self):
        self.assertRaises(ValueError, self.scan, reuse_virtual_tables=1)
        self.sources.selection['selected_dispatch_tables']['8']['rows'].pop()
        self.assertRaises(ValueError, self.scan, reuse_virtual_tables=True)

    def test_reuse_still_checks_target_signature(self):
        self.sources.files['Other'].methods[0]['name'] = 'write'
        self.assertRaises(ValueError, self.scan, reuse_virtual_tables=True)

    def test_nonroot_calls_preserve_all_choices(self):
        before = deepcopy(self.sources.selection)
        plan = self.scan()
        self.assertEqual(before, self.sources.selection)
        self.assertEqual(plan['direct_method_ids'], [8, 9])
        self.assertEqual(set(plan['additional_virtual_ids']), {4, 5})
        self.assertCountEqual([m['UID'] for m in plan['original_method_roots']], [4, 5, 8, 9])
        self.assertEqual([r['site'] for r in plan['virtual_sites']], [self.label])
        choices = {r['UID']: r for r in plan['dispatch_sources']}
        self.assertEqual(choices[5]['receivers'], [3, 6])
        self.assertEqual(choices[6]['status'], 'native')
        self.assertEqual(choices[7]['status'], 'selected')
        self.assertEqual(plan['virtual_sites'][0]['error_rows'], [dict(receiver=7, target=None, error=13)])
        self.assertFalse(plan['execution_inferred'] or plan['linked'])

    def test_calls_in_new_virtual_targets_remain_visible(self):
        calls = self.scan()['calls']
        self.assertEqual({e['caller'] for e in calls if e['kind'] == 'virtual-dispatch'}, {4, 9})

    def test_selection_limits(self):
        for limit in [False, 0, 1, 2, 3]:
            with self.subTest(limit=limit):
                self.assertRaises(ValueError, self.scan, limit)

    def test_conflicting_original_method(self):
        self.sources.files['Other'].methods[0]['name'] = 'write'
        self.assertRaises(ValueError, self.scan)

    def test_retained_table_mismatch(self):
        self.sources.selection['selected_dispatch_tables']['8']['rows'].pop()
        self.assertRaises(ValueError, self.scan)

    def test_missing_target(self):
        self.sources.classes[3] = dict(self.sources.classes[3], method_ids=[])
        self.assertRaises(ValueError, self.scan)

    def test_pruned_rows(self):
        self.sources.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.scan)

    def object_table(self, name='toString', desc='()Ljava/lang/String;', access=1, body='01 b0'):
        f = self.sources
        root = fixtures.ClassFile('java/lang/Object', 1, [(3, name, desc, access, body)])
        f.classes[1] = root.cls
        f.files[root.name] = root
        f.files['Helper'].refs[2] = dict(owner=root.name, name=name, descriptor=desc, interface=False)
        f.sites[self.label]['descriptor'] = desc
        if body is not None:
            f.selection['selected_methods']['3'] = root.selection(0)
        else:
            root.cls['origin']['source_id'] = 'jdk:java.base'
            f.selection['selected_runtime_provider_natives'] = {'3': dict(
                method=3, class_id=1, class_sha256=root.cls['origin']['sha256'], owner=root.name,
                name=name, descriptor=desc, loader='bootstrap', source_id='jdk:java.base',
                access=access, operation=0)}
        f.table.update(array_target=3, array_error=0)
        f.selection['selected_dispatch_tables']['8'] = deepcopy(f.table)

    def test_object_hash_code_uses_native_metadata(self):
        self.object_table('hashCode', '()I', 0x101, None)
        site, = self.scan()['virtual_sites']
        self.assertEqual(site['retained_object_table']['array_target'], 3)
        self.assertNotIn('3', self.sources.selection['selected_methods'])

    def test_native_hash_code_must_match_the_provider(self):
        self.object_table('hashCode', '()I', 0x101, None)
        natives = self.sources.selection['selected_runtime_provider_natives']
        for key in list(natives['3']):
            with self.subTest(field=key), patch.dict(natives['3'], {key: None}):
                self.assertRaises(ValueError, self.scan)
        natives.clear()
        self.assertRaises(ValueError, self.scan)

    def test_retained_equals_checks_selected_class(self):
        self.object_table('equals', '(Ljava/lang/Object;)Z', 1, '03 ac')
        self.assertEqual(len(self.scan()['virtual_sites']), 1)
        self.sources.selection['selected_methods']['3']['source_sha256'] = 'f' * 64
        self.assertRaises(ValueError, self.scan)

    def test_retain_full_object_table(self):
        self.object_table()
        before = deepcopy(self.sources.selection)
        result = self.scan()
        self.assertEqual(before, self.sources.selection)
        site, = result['virtual_sites']
        self.assertEqual(site['retained_object_table']['array_target'], 3)
        self.assertEqual(site['retained_object_table']['rows'], 6)
        self.assertEqual(site['retained_object_table']['unselected_targets'], [4, 5, 6])
        self.assertEqual(site['error_rows'], [dict(receiver=7, target=None, error=13)])
        self.assertEqual(result['additional_virtual_ids'], [])

    def test_missing_object_table(self):
        self.object_table()
        self.sources.selection['selected_dispatch_tables'].clear()
        self.assertRaises(ValueError, self.scan)

    def test_unselected_array_fallback(self):
        self.object_table()
        del self.sources.selection['selected_methods']['3']
        self.assertRaises(ValueError, self.scan)

    def test_foreign_array_fallback(self):
        self.object_table()
        self.sources.table['array_target'] = 7
        self.sources.selection['selected_dispatch_tables']['8']['array_target'] = 7
        self.assertRaises(ValueError, self.scan)


class InterfaceDependencies(unittest.TestCase):
    def setUp(self):
        self.sources = invocation.InvocationBatch()
        self.sources.setUp()

    def scan(self, enabled=True, limit=8, *, follow=False):
        s = self.sources
        with patch.object(M.V.I, '_cache', return_value=s.cache):
            return M.discover(s, s.selection, s.stop, max_methods=limit,
                              include_interfaces=enabled, follow_new_tables=follow)

    def test_repeated_receiver_targets_scheduled_once(self):
        before = deepcopy(self.sources.selection)
        result = self.scan()
        self.assertEqual(result['direct_method_ids'], [2])
        self.assertEqual(result['additional_virtual_ids'], [4])
        self.assertEqual([m['UID'] for m in result['original_method_roots']], [2, 4, 5])
        rows = {r['UID']: r for r in result['dispatch_sources']}
        self.assertEqual(rows[4]['receivers'], [4, 7])
        self.assertEqual(rows[6]['status'], 'native')
        self.assertEqual(rows[7]['status'], 'selected')
        self.assertEqual(result['virtual_sites'][0]['error_rows'], [dict(receiver=8, target=None, error=13)])
        self.assertEqual(before, self.sources.selection)

    def test_optional_expansion_is_explicit(self):
        self.assertEqual(self.scan(False)['additional_virtual_ids'], [])
        with self.assertRaisesRegex(ValueError, 'Boolean'):
            self.scan(1)

    def test_interface_implementation_must_be_public(self):
        self.sources.files['Recursive'].methods[0]['access'] = 0
        with self.assertRaisesRegex(ValueError, 'implementation'):
            self.scan()

    def test_new_direct_dependencies_count_toward_limit(self):
        with self.assertRaisesRegex(ValueError, 'Combined'):
            self.scan(limit=2)

    def test_interface_cache_must_agree_with_selected_rows(self):
        self.sources.selection['selected_dispatch_tables']['3']['rows'].pop()
        with self.assertRaisesRegex(ValueError, 'dispatch differs'):
            self.scan()

    def nested_virtual(self):
        s = self.sources
        impl = s.files['Recursive']
        impl.bodies[0] = bytes.fromhex('2a b900020100 b80003 2a b60004 b1')
        impl.refs[4] = dict(owner='Recursive', name='step', descriptor='()V', interface=False)
        impl.methods.append(dict(name='step', descriptor='()V', access=1))
        impl.bodies.append(bytes.fromhex('2a b60004 b1'))
        impl.cls['method_ids'].append(8)
        label = 'boom_batch_call_4_4_182'
        s.sites[label] = dict(label=label, caller_class=4, constant=4, opcode=182, caller_methods=[4, 8],
                              class_sha256=impl.cls['origin']['sha256'], descriptor='()V', resolved_method=8,
                              diagnostic=None, table=4, dispatch=dict(symbolic_owner=4, resolved_owner=4,
                                                                   resolved_index=2, interface=False))
        s.tables[4] = dict(id=4, resolved_method=8, diagnostic=None, interface=False, array_target=None,
                           rows=[dict(receiver=r, target=8, error=0) for r in (4, 7)])

    def test_new_nested_virtual_table_schedules_target_and_terminates_on_cycle(self):
        self.nested_virtual()
        before = deepcopy(self.sources.selection)
        self.assertEqual(self.scan()['additional_virtual_ids'], [4])
        result = self.scan(follow=True)
        self.assertEqual(result['additional_virtual_ids'], [4, 8])
        self.assertCountEqual([r['UID'] for r in result['original_method_roots']], [2, 4, 5, 8])
        edges = [row for row in result['dispatch_sources'] if row['table'] == 4]
        self.assertEqual([(r['caller'], r['receivers']) for r in edges], [(4, [4, 7]), (8, [4, 7])])
        self.assertEqual(before, self.sources.selection)

    def test_retained_inner_table_does_not_enqueue_all_overrides(self):
        self.nested_virtual()
        s = self.sources
        s.selection['selected_dispatch_tables']['4'] = deepcopy(s.tables[4])
        result = self.scan(follow=True)
        self.assertEqual(result['additional_virtual_ids'], [4])
        edge, = [r for r in result['dispatch_sources'] if r['table'] == 4]
        self.assertEqual((edge['UID'], edge['status']), (8, 'retained'))

    def test_nested_layer_requires_combined_budget(self):
        self.nested_virtual()
        with self.assertRaisesRegex(ValueError, 'Combined'):
            self.scan(limit=3, follow=True)

    def test_reject_wrong_nested_method(self):
        self.nested_virtual()
        self.sources.tables[4]['rows'][1]['target'] = 7
        with self.assertRaisesRegex(ValueError, 'implementation'):
            self.scan(follow=True)

    def test_nested_expansion_setting_is_boolean(self):
        with self.assertRaisesRegex(ValueError, 'Boolean'):
            self.scan(follow=1)


if __name__ == '__main__':
    unittest.main()
