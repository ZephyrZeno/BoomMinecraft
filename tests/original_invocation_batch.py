"""Exercise the compiler queue from original bytecode through cyclic receiver tables."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-invocation-batch.py'
spec = importlib.util.spec_from_file_location('nested_invocation_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InvocationBatch(unittest.TestCase):
    def setUp(self):
        host = ClassFile('Host', 0, [(0, 'run', '(LBase;)V', 9, '2a b60001 b1')])
        base = ClassFile('Base', 1, [(1, 'copy', '()V', 1025, None)])
        impl = ClassFile('Impl', 2, [(2, 'copy', '()V', 1, '2a b900020100 b1')])
        api = ClassFile('API', 3, [(3, 'invoke', '()V', 1025, None)])
        api.access = api.cls['access'] = 0x601
        api.interfaces = []
        recursive = ClassFile('Recursive', 4, [(4, 'invoke', '()V', 1, '2a b900020100 b80003 b1'),
                                                (5, 'helper', '()V', 10, 'b1')])
        native = ClassFile('Native', 5, [(6, 'invoke', '()V', 257, None)])
        done = ClassFile('Done', 6, [(7, 'invoke', '()V', 1, 'b1')])
        host.refs[1] = dict(owner='Base', name='copy', descriptor='()V', interface=False)
        impl.refs[2] = recursive.refs[2] = dict(owner='API', name='invoke', descriptor='()V', interface=True)
        recursive.refs[3] = dict(owner='Recursive', name='helper', descriptor='()V', interface=False)
        self.files = {v.name: v for v in (host, base, impl, api, recursive, native, done)}
        self.classes = [v.cls for v in self.files.values()]
        selected = {'0': host.selection(0), '7': done.selection(0)}
        self.sites = {}
        for v, cp, opcode, owner in ((host, 1, 182, 1), (impl, 2, 185, 3), (recursive, 2, 185, 3)):
            cid = v.cls['id']
            label = f'boom_batch_call_{cid}_{cp}_{opcode}'
            self.sites[label] = dict(label=label, caller_class=cid, constant=cp, opcode=opcode,
                class_sha256=v.cls['origin']['sha256'], caller_methods=[v.cls['method_ids'][0]],
                descriptor='()V', resolved_method=owner, diagnostic=None, table=owner,
                dispatch=dict(symbolic_owner=owner, resolved_owner=owner, resolved_index=0,
                              interface=opcode == 185))
        self.first, self.inner, self.cycle = self.sites
        self.tables = {}
        for owner, rows in ((1, [(2, 2)]), (3, [(4, 4), (5, 6), (6, 7), (7, 4), (8, None)])):
            self.tables[owner] = dict(id=owner, resolved_method=owner, diagnostic=None,
                interface=owner == 3, array_target=None, rows=[
                    dict(receiver=r, target=t, error=13 if t is None else 0) for r, t in rows])
        self.selection = dict(selected_methods=selected, dispatch_rows_pruned=False,
            selected_dispatch_sites={self.first: deepcopy(self.sites[self.first])},
            selected_dispatch_tables={str(k): deepcopy(t) for k, t in self.tables.items()})
        self.cache = SimpleNamespace(site=self.sites.__getitem__, table=self.tables.__getitem__)
        self.stop = self.observe(host, impl)

    def observe(self, host, target):
        selected = self.selection['selected_methods']
        caller, raw, code = M.C._method(self, host.cls, 0, selected)
        item = M.C._method(self, target.cls, 0, selected)[0]
        op = next(op for op in M.C.IR.stream(code['bytes']) if op['pc'] == 1)
        return dict(verified=True, next_is_original_Java_Code_gap=True,
                    diagnostic=dict(canonical_symbol='boom_m' + str(item['UID'])),
                    original_Context=dict(UID=caller['UID'], PC=1), target=item,
                    caller=dict(original=caller, operation=op, member=raw.member(next(iter(raw.refs)))))

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def scan(self, limit=10, **options):
        with patch.object(M.V.I, '_cache', return_value=self.cache):
            return M.discover(self, self.selection, self.stop, max_methods=limit, **options)

    def install_peer(self):
        host, base = self.files['Host'], self.files['Base']
        base.cls['method_ids'].append(8)
        base.methods.append(dict(name='step', descriptor='()V', access=1025))
        base.bodies.append(None)
        impl = ClassFile('Step', 9, [(9, 'step', '()V', 1, 'b80002 b1'),
                                     (10, 'advance', '()V', 10, 'b1')])
        impl.refs[2] = dict(owner='Step', name='advance', descriptor='()V', interface=False)
        self.classes.append(impl.cls)
        self.files[impl.name] = impl
        host.refs[4] = dict(owner='Base', name='step', descriptor='()V', interface=False)
        host.bodies[0] = bytes.fromhex('2a b60001 2a b60004 2a b60004 b1')
        self.selection['selected_methods']['0'] = host.selection(0)
        label = 'boom_batch_call_0_4_182'
        dispatch = dict(self.sites[self.first]['dispatch'], resolved_index=1)
        site = dict(self.sites[self.first], label=label, constant=4, resolved_method=8,
                    dispatch=dispatch, table=8)
        table = dict(self.tables[1], id=8, resolved_method=8, rows=[dict(receiver=9, target=9, error=0)])
        self.tables[8] = table
        self.sites[label] = site
        self.selection['selected_dispatch_sites'][label] = deepcopy(site)
        self.selection['selected_dispatch_tables']['8'] = deepcopy(table)
        self.stop = self.observe(host, self.files['Impl'])
        return label

    def test_peer_queue_expands_nested_calls_and_keeps_both_positions(self):
        label = self.install_peer()
        self.assertEqual([r['UID'] for r in self.scan()['original_method_roots']], [2, 4, 5])
        result = self.scan(include_related=True)
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [2, 9, 4, 10, 5])
        self.assertEqual([r['PC'] for r in result['sites'] if r['site'] == label], [5, 9])
        self.assertEqual([r['UID'] for r in result['dispatch_sources'] if r['site'] == label], [9, 9])
        self.assertFalse(result['deferred_UIDs'] or result['executed'])

    def test_peer_queue_has_one_limit(self):
        self.install_peer()
        result = self.scan(2, include_related=True)
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [2, 9])
        self.assertEqual(result['deferred_UIDs'], [4, 10])

    def test_peer_requires_installed_site(self):
        label = self.install_peer()
        del self.selection['selected_dispatch_sites'][label]
        with self.assertRaises(ValueError):
            self.scan(include_related=True)

    def test_peer_in_another_selected_method(self):
        label = self.install_peer()
        host = self.files['Host']
        host.cls['method_ids'].append(11)
        host.methods.append(dict(name='other', descriptor='(LBase;)V', access=9))
        host.bodies.append(bytes.fromhex('2a b60004 b1'))
        self.sites[label]['caller_methods'] = [0, 11]
        self.selection['selected_dispatch_sites'][label] = deepcopy(self.sites[label])
        self.assertEqual(sum(r['site'] == label for r in self.scan(include_related=True)['sites']), 2)
        self.selection['selected_methods']['11'] = host.selection(1)
        result = self.scan(include_related=True)
        self.assertEqual([(r['caller'], r['PC']) for r in result['sites'] if r['site'] == label],
                         [(0, 5), (0, 9), (11, 1)])

    def test_peer_scope_and_setting(self):
        self.install_peer()
        host = self.files['Host']
        host.bodies[0] = bytes.fromhex('2a b60001 2a b60005 b1')
        host.refs[5] = dict(host.refs[4], owner='Unrelated')
        self.selection['selected_methods']['0'] = host.selection(0)
        self.stop = self.observe(host, self.files['Impl'])
        self.assertEqual(self.scan(include_related=True), self.scan())
        with self.assertRaises(ValueError):
            self.scan(include_related=1)

    def test_interface_peers_validate_each_operand(self):
        impl = self.files['Impl']
        impl.bodies[0] = bytes.fromhex('2a b900020100 2a b900020100 b1')
        self.selection['selected_methods']['2'] = impl.selection(0)
        self.selection['selected_dispatch_sites'][self.inner] = deepcopy(self.sites[self.inner])
        self.stop = self.observe(impl, self.files['Recursive'])
        result = self.scan(include_related=True)
        self.assertEqual([r['PC'] for r in result['sites'] if r['caller'] == 2], [1, 7])
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [4, 5])
        impl.bodies[0] = bytes.fromhex('2a b900020100 2a b900020101 b1')
        self.selection['selected_methods']['2'] = impl.selection(0)
        self.stop = self.observe(impl, self.files['Recursive'])
        with self.assertRaises(ValueError):
            self.scan(include_related=True)

    def test_cycle_retained_table_and_direct_dependency(self):
        prior = deepcopy((self.selection, self.sites, self.tables))
        result = self.scan()
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [2, 4, 5])
        self.assertEqual([r['site'] for r in result['sites']], list(self.sites))
        self.assertEqual(result['sites'][1]['error_rows'], [self.tables[3]['rows'][-1]])
        self.assertEqual(result['dispatch_sources'][1]['receivers'], [4, 7])
        self.assertEqual([r['status'] for r in result['dispatch_sources'][1:4]],
                         ['request', 'native', 'selected'])
        self.assertFalse(result['deferred_UIDs'] or result['compiled'] or result['executed'])
        self.assertEqual((self.selection, self.sites, self.tables), prior)

    def test_interface_as_observed_entry(self):
        impl = self.files['Impl']
        self.selection['selected_methods']['2'] = impl.selection(0)
        self.selection['selected_dispatch_sites'][self.inner] = deepcopy(self.sites[self.inner])
        self.stop = self.observe(impl, self.files['Recursive'])
        self.assertEqual([r['UID'] for r in self.scan()['original_method_roots']], [4, 5])

    def test_limit_retains_work(self):
        self.assertEqual(self.scan(1)['deferred_UIDs'], [4])
        self.assertEqual(self.scan(2)['deferred_UIDs'], [5])
        for limit in (0, False, -1):
            with self.assertRaises(ValueError):
                self.scan(limit)

    def test_new_table(self):
        self.selection['selected_dispatch_tables'].pop('3')
        self.assertFalse(self.scan()['sites'][1]['table_selected'])

    def test_wide_retained_table_defers_only_unselected_bytecode(self):
        result = self.scan(max_retained_targets=2)
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [2])
        self.assertEqual(result['deferred_retained_UIDs'], [4])
        self.assertFalse(result['deferred_UIDs'])
        self.assertEqual([r['status'] for r in result['dispatch_sources'][1:]],
                         ['request', 'native', 'selected'])
        self.assertEqual(result['dispatch_sources'][1]['receivers'], [4, 7])
        self.assertEqual(result['sites'][1]['error_rows'], [self.tables[3]['rows'][-1]])
        self.assertEqual(self.scan(max_retained_targets=3), self.scan())

    def test_uninstalled_tables_always_expand(self):
        self.selection['selected_dispatch_tables'].pop('3')
        self.assertEqual(self.scan(max_retained_targets=1), self.scan())

    def test_observed_table_takes_priority(self):
        impl = self.files['Impl']
        self.selection['selected_methods']['2'] = impl.selection(0)
        self.selection['selected_dispatch_sites'][self.inner] = deepcopy(self.sites[self.inner])
        self.stop = self.observe(impl, self.files['Recursive'])
        result = self.scan(max_retained_targets=1)
        self.assertFalse(result['deferred_retained_UIDs'])
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [4, 5])

    def test_narrower_call_still_requests_deferred_target(self):
        impl = self.files['Impl']
        impl.refs[4] = impl.refs[2]
        impl.bodies[0] = bytes.fromhex('2a b900020100 2a b900040100 b1')
        self.stop = self.observe(self.files['Host'], impl)
        label = 'boom_batch_call_2_4_185'
        self.sites[label] = dict(self.sites[self.inner], label=label, constant=4, table=9)
        self.tables[9] = dict(self.tables[3], id=9, rows=[self.tables[3]['rows'][0]])
        result = self.scan(max_retained_targets=1)
        self.assertFalse(result['deferred_retained_UIDs'])
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [2, 4, 5])

    def test_wide_observed_table_keeps_actual_target_and_nested_calls(self):
        impl = self.files['Impl']
        self.selection['selected_methods']['2'] = impl.selection(0)
        del self.selection['selected_methods']['7']
        self.selection['selected_dispatch_sites'][self.inner] = deepcopy(self.sites[self.inner])
        self.stop = self.observe(impl, self.files['Recursive'])
        before = deepcopy(self.tables)
        bounded = self.scan(max_retained_targets=1)
        self.assertEqual([m['UID'] for m in bounded['original_method_roots']], [4, 5])
        self.assertEqual(bounded['deferred_retained_UIDs'], [7])
        self.assertEqual(self.tables, before)
        complete = self.scan()
        self.assertEqual({m['UID'] for m in complete['original_method_roots']}, {4, 5, 7})
        self.assertEqual(complete['dispatch_sources'], bounded['dispatch_sources'])
        self.assertEqual(complete['sites'], bounded['sites'])

    def inherited_site(self):
        for index, name, parents in ((9, 'Child', ['Middle']), (10, 'Middle', ['API'])):
            row = ClassFile(name, index, [])
            row.cls['access'] = row.access = 0x601
            row.interfaces = parents
            self.files[name] = row
            self.classes.append(row.cls)
        impl = self.files['Impl']
        impl.refs[2] = dict(impl.refs[2], owner='Child')
        d = self.sites[self.inner]['dispatch']
        d.update(symbolic_owner=9, receiver_constraint=9)
        return d

    def test_inherited_interface_keeps_symbolic_receiver(self):
        d = self.inherited_site()
        result = self.scan()
        self.assertEqual(result['sites'][1]['member']['owner'], 'Child')
        self.assertEqual(result['sites'][1]['table'], 3)
        self.assertEqual([m['UID'] for m in result['original_method_roots']], [2, 4, 5])
        for key, value in [('resolved_owner', 10), ('receiver_constraint', 3), ('symbolic_owner', 3)]:
            with self.subTest(key=key), patch.dict(d, {key: value}), self.assertRaises(ValueError):
                self.scan()

    def test_diamond_with_the_same_declaration(self):
        self.inherited_site()
        self.files['Child'].interfaces.append('API')
        self.assertEqual(self.scan()['sites'][1]['table'], 3)

    def object_site(self):
        desc = '(Ljava/lang/Object;)Z'
        root = ClassFile('java/lang/Object', 7, [(30, 'equals', desc, 1, '03 ac')])
        root.cls['origin']['source_id'] = 'jdk:java.base'
        self.files[root.name] = root
        self.classes.append(root.cls)
        api = self.files['API']
        api.parent = root.name
        impl = self.files['Impl']
        impl.refs[2] = dict(owner=api.name, name='equals', descriptor=desc, interface=True)
        impl.bodies[0] = bytes.fromhex('2a 2a b900020200 57 b1')
        self.selection['selected_methods']['30'] = root.selection(0)
        site = self.sites[self.inner]
        site.update(descriptor=desc, resolved_method=30)
        site['dispatch'].update(resolved_owner=7, receiver_constraint=3)
        self.tables[3].update(resolved_method=30, array_target=30, array_error=0,
                              rows=[dict(receiver=7, target=30, error=0),
                                    dict(receiver=8, target=31, error=0),
                                    dict(receiver=9, target=None, error=14)])
        self.selection['selected_dispatch_tables']['3'] = deepcopy(self.tables[3])
        caller = M.C._method(self, impl.cls, 0, self.selection['selected_methods'])[0]
        op = next(row for row in M.C.IR.stream(impl.bodies[0]) if row['opcode'] == 185)
        return lambda: M._interface_site(self, self.selection, self.cache, caller, impl, op)

    def test_object_declaration_preserves_interface_and_array_dispatch(self):
        check = self.object_site()
        before = deepcopy(self.selection)
        item = check()
        self.assertEqual(item['member']['owner'], 'API')
        self.assertTrue(item['table_selected'])
        self.assertFalse(item['site_selected'])
        self.assertEqual(item['groups'], {30: [7], 31: [8]})
        self.assertEqual(item['error_rows'], [self.tables[3]['rows'][-1]])
        self.assertEqual(self.selection, before)

    def test_interface_declaration_takes_priority_over_object(self):
        check = self.object_site()
        self.files['API'].methods[0].update(name='equals', descriptor='(Ljava/lang/Object;)Z')
        self.assertRaisesRegex(ValueError, 'precede Object', check)

    def test_object_dispatch_cannot_replace_or_drop_the_array_target(self):
        check = self.object_site()
        for changes in (dict(array_target=None), dict(array_target=31), dict(array_error=14)):
            with self.subTest(changes=changes), patch.dict(self.tables[3], changes), patch.dict(
                    self.selection['selected_dispatch_tables']['3'], changes):
                self.assertRaisesRegex(ValueError, 'retained Object', check)
        del self.selection['selected_dispatch_tables']['3']
        self.assertRaisesRegex(ValueError, 'retained Object', check)

    def test_object_identity_and_access_are_required(self):
        check = self.object_site()
        root = self.files['java/lang/Object']
        for changes in (dict(loader='app'), dict(source_id='another.jar'), dict(generated=True),
                        dict(transformed=True)):
            with self.subTest(changes=changes), patch.dict(root.cls['origin'], changes):
                self.assertRaises(ValueError, check)
        for access in (2, 4, 9, 0x401):
            with self.subTest(access=access), patch.dict(root.methods[0], access=access):
                self.assertRaises(ValueError, check)

    def test_object_call_requires_the_same_compiled_method(self):
        check = self.object_site()
        self.selection['selected_methods']['30']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, check)
        self.selection['selected_methods'].pop('30')
        self.assertRaises(ValueError, check)

    def overriding_site(self):
        dispatch = self.inherited_site()
        # Child extends API and Middle. API redeclares the method, while
        # Middle inherits it from the same parent without redeclaring it.
        parent = ClassFile('Parent', 11, [(8, 'invoke', '()V', 1025, None)])
        parent.cls['access'] = parent.access = 0x601
        parent.interfaces = []
        self.files[parent.name] = parent
        self.classes.append(parent.cls)
        self.files['API'].interfaces = ['Parent']
        self.files['Middle'].interfaces = ['Parent']
        self.files['Child'].interfaces = ['API', 'Middle']
        return dispatch

    def test_redeclaration_shadows_second_path_to_ancestor(self):
        self.overriding_site()
        first = self.scan()
        self.files['Child'].interfaces.reverse()
        self.assertEqual(first, self.scan())
        site = first['sites'][1]
        self.assertEqual((site['member']['owner'], site['table']), ('Child', 3))

    def test_reject_cached_ancestor_even_with_matching_signature(self):
        d = self.overriding_site()
        d['resolved_owner'] = 11
        self.sites[self.inner]['resolved_method'] = 8
        self.tables[3]['resolved_method'] = 8
        self.assertRaisesRegex(ValueError, 'Inherited interface declaration differs', self.scan)

    def abstract_peers(self):
        dispatch = self.overriding_site()
        peer = ClassFile('Peer', 12, [(9, 'invoke', '()V', 0x401, None)])
        peer.cls['access'] = peer.access = 0x601
        peer.interfaces = ['Parent']
        self.files[peer.name] = peer
        self.classes.append(peer.cls)
        self.files['Child'].interfaces.insert(0, peer.name)
        for raw in self.files.values():
            if raw.access & 0x200:
                raw.cls['interfaces'] = raw.interfaces.copy()
        return dispatch, peer

    def test_abstract_peers_keep_receiver_dispatch_and_source_order_independence(self):
        self.abstract_peers()
        original = deepcopy(self.tables[3])
        batch = self.scan()
        self.assertEqual(batch['sites'][1]['member']['owner'], 'Child')
        self.assertEqual(batch['sites'][1]['table'], 3)
        self.assertEqual(self.tables[3], original)
        self.assertEqual([m['UID'] for m in batch['original_method_roots']], [2, 4, 5])
        child = self.files['Child']
        child.interfaces.reverse()
        child.cls['interfaces'] = child.interfaces.copy()
        self.assertEqual(self.scan(), batch)

    def test_abstract_peers_require_the_compilers_declaration(self):
        dispatch, _ = self.abstract_peers()
        dispatch['resolved_owner'] = 12
        self.sites[self.inner]['resolved_method'] = 9
        self.tables[3]['resolved_method'] = 9
        self.assertRaisesRegex(ValueError, 'Inherited interface declaration differs', self.scan)

    def test_abstract_peers_reject_defaults_generated_sources_and_changed_code(self):
        _, peer = self.abstract_peers()
        with patch.dict(peer.methods[0], access=1):
            self.assertRaises(ValueError, self.scan)
        for key in ('generated', 'transformed'):
            with patch.dict(peer.cls['origin'], {key: True}):
                self.assertRaises(ValueError, self.scan)
        peer.bodies[0] = b'\xb1'
        self.assertRaises(ValueError, self.scan)

    def test_unrelated_override_remains_ambiguous(self):
        self.overriding_site()
        other = ClassFile('Peer', 12, [(9, 'invoke', '()V', 1025, None)])
        other.cls['access'] = other.access = 0x601
        other.interfaces = ['Parent']
        self.files[other.name] = other
        self.classes.append(other.cls)
        self.files['Child'].interfaces.append(other.name)
        self.assertRaisesRegex(ValueError, 'maximally specific', self.scan)

    def test_method_match_cannot_hide_interface_cycle(self):
        self.overriding_site()
        self.files['Parent'].interfaces = ['API']
        self.assertRaisesRegex(ValueError, 'Cyclic', self.scan)

    def test_method_match_cannot_hide_missing_parent(self):
        self.overriding_site()
        self.files['API'].interfaces = ['Missing']
        self.assertRaisesRegex(ValueError, 'Missing original superinterface', self.scan)

    def test_ambiguous_missing_or_cyclic_declaration(self):
        self.inherited_site()
        another = ClassFile('OtherAPI', 11, [(8, 'invoke', '()V', 1025, None)])
        another.cls['access'] = another.access = 0x601
        another.interfaces = []
        self.files[another.name] = another
        self.classes.append(another.cls)
        for parents in (['Missing'], ['Child'], ['API', 'OtherAPI'], ['Done'], []):
            with self.subTest(parents=parents), self.assertRaises(ValueError):
                self.files['Middle'].interfaces = parents
                self.scan()

    def test_invalid_retained_table_limit(self):
        for limit in (True, False, 0, -2, 1.5):
            with self.assertRaises(ValueError):
                self.scan(max_retained_targets=limit)

    def test_count_and_reserved_byte(self):
        for suffix in ('0000', '0200', '0101'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                self.files['Recursive'].bodies[0] = bytes.fromhex('2a b90002' + suffix + ' b1')
                self.scan()

    def test_wide_arguments_and_arrays(self):
        code = bytes.fromhex('b900020600')
        op = next(iter(M.C.IR.stream(code)))
        self.assertEqual(M._interface_operand(op, code, '(JD[J)V'), 2)
        with self.assertRaises(ValueError):
            M._interface_operand(op, code, '(JD)V')

    def test_receiver_table_changed(self):
        self.tables[3]['rows'].pop()
        with self.assertRaises(ValueError):
            self.scan()

    def test_conflicting_uid(self):
        self.classes.append(dict(self.classes[6]))
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_interface_identity(self):
        for key, value in [('caller_methods', [2, 2]), ('constant', 4), ('resolved_method', 1),
                           ('class_sha256', '0' * 64), ('descriptor', '(I)V')]:
            with self.subTest(field=key), patch.dict(self.sites[self.inner], {key: value}):
                with self.assertRaises(ValueError):
                    self.scan()

    def test_original_observation_required(self):
        self.stop['original_Context']['PC'] = 0
        with self.assertRaises(ValueError):
            self.scan()


if __name__ == '__main__':
    unittest.main()
