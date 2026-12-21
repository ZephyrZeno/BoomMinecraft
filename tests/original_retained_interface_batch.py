"""Test retained interface planning independently of a local game installation."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


spec = importlib.util.spec_from_file_location(
    'retained_interfaces', Path(__file__).resolve().parents[1] / 'scripts/original-retained-interface-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class RetainedInterfaces(unittest.TestCase):
    def setUp(self):
        self.ops = [dict(opcode=185, pc=pc, operand={'Interface': {'constant': 9}}) for pc in (4, 10)]
        member = dict(owner='Api', name='get', descriptor='()I', interface=True)
        self.plan = dict(verified=True, deferred_UIDs=[], dispatch_rows_pruned=False,
                         original_method_roots=[dict(UID=81, Class='Example', owner='Example', loader='app')],
                         calls=[dict(caller=81, PC=op['pc'], constant=9, opcode=185, member=member,
                                     kind='interface-dispatch') for op in self.ops])
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={})
        self.sources = SimpleNamespace(
            lookup=lambda loader, owner: dict(method_ids=[81]),
            raw=lambda cls: SimpleNamespace(methods=[{}], member=lambda cp: member, code=lambda method: {'bytes': b'code'}))
        self.sites = [dict(caller=81, PC=pc, site='site', table=42, table_selected=True, site_selected=False,
                           groups={90: [3, 4]}, error_rows=[dict(receiver=7, target=None)], member=member)
                      for pc in (4, 10)]
        for owner, name, value in [(M.Q.V.I, '_cache', lambda sources: {}),
                                   (M.Q.B.IR, 'stream', lambda data: self.ops),
                                   (M.Q.J, '_interface_site', lambda *args: self.sites[args[-1]['pc'] == 10])]:
            item = patch.object(owner, name, value)
            item.start()
            self.addCleanup(item.stop)

    def plan_calls(self):
        return M.retained_calls(self.sources, self.selection, self.plan)

    def test_shared_site_preserves_both_calls_and_error_rows(self):
        before = deepcopy(self.plan)
        with patch.object(M.Q, 'discover', return_value=self.plan) as walker:
            result = M.discover(self.sources, self.selection, {}, max_methods=8)
        self.assertEqual(walker.call_count, 1)
        self.assertEqual(result['verified_interface_calls'], self.sites)
        self.assertEqual(result['required_interface_sites'], ['site'])
        self.assertEqual(self.plan, before)

    def test_existing_adapter_needs_no_new_site(self):
        for s in self.sites:
            s['site_selected'] = True
        with patch.object(M.Q, 'discover', return_value=self.plan):
            result = M.discover(self.sources, self.selection, {})
        self.assertEqual(result['required_interface_sites'], [])

    def test_partition_keeps_calls_and_all_rows_without_scheduling_known_targets_twice(self):
        self.selection['selected_methods'] = {'93': {}}
        for site in self.sites:
            site.update(table_selected=False, groups={81: [1], 90: [3, 4], 93: [6]})
        before = deepcopy(self.sites)
        with patch.object(M.Q, 'discover', return_value=self.plan) as walker:
            result = M.partition(self.sources, self.selection, {}, max_methods=1)
        self.assertEqual(walker.call_count, 1)
        self.assertEqual(result['verified_interface_calls'], before)
        self.assertEqual(result['required_interface_tables'], [42])
        self.assertEqual(result['required_interface_sites'], ['site'])
        self.assertEqual(result['pending_interface_targets'], [90])
        self.assertFalse(result['link_ready'])
        self.assertFalse(result['dispatch_rows_pruned'])
        self.assertEqual(self.sites, before)

    def test_partition_preserves_retained_calls_beside_new_tables(self):
        self.selection['selected_methods'] = {}
        self.sites[0].update(site_selected=True)
        self.sites[1].update(table=43, site='other', table_selected=False, groups={96: [2]})
        with patch.object(M.Q, 'discover', return_value=self.plan):
            result = M.partition(self.sources, self.selection, {})
        self.assertEqual(result['required_interface_tables'], [43])
        self.assertEqual(result['required_interface_sites'], ['other'])
        self.assertEqual(result['pending_interface_targets'], [96])
        self.assertEqual(len(result['verified_interface_calls']), 2)

    def test_partition_rejects_missing_or_inconsistent_table(self):
        self.selection['selected_methods'] = {}
        for site in self.sites:
            site['table_selected'] = False
        for changes in [dict(site_selected=True), dict(groups={90: [3]}), dict(error_rows=[])]:
            with patch.object(M.Q, 'discover', return_value=self.plan), patch.dict(self.sites[0], changes):
                with self.assertRaises(ValueError):
                    M.partition(self.sources, self.selection, {})

    def test_unselected_table_uses_full_discovery(self):
        self.sites[1]['table_selected'] = False
        with patch.object(M.Q, 'discover', side_effect=[self.plan, {'full': True}]) as walker:
            result = M.discover(self.sources, self.selection, {}, max_methods=10)
        self.assertEqual(result, {'full': True})
        self.assertEqual(walker.call_args.kwargs, dict(max_methods=10, include_interfaces=True, follow_new_tables=True))

    def test_duplicate_missing_and_extra_instructions(self):
        original = self.plan['calls']
        for edges in (original[:1], original + [original[0]], original + [dict(original[0], PC=20)]):
            self.plan['calls'] = edges
            self.assertRaises(ValueError, self.plan_calls)

    def test_different_operand_or_caller_rejected(self):
        for item, key, value in [(self.plan['calls'][0], 'constant', 8), (self.sites[0], 'caller', 83),
                                 (self.sites[0], 'member', 'put'), (self.sites[1], 'PC', 4)]:
            old = item[key]
            item[key] = value
            self.assertRaises(ValueError, self.plan_calls)
            item[key] = old

    def test_partial_plan_rejected(self):
        for item, key, value in [(self.plan, 'verified', False), (self.plan, 'deferred_UIDs', [1]),
                                 (self.plan, 'dispatch_rows_pruned', True),
                                 (self.selection, 'dispatch_rows_pruned', True)]:
            old = item[key]
            item[key] = value
            self.assertRaises(ValueError, self.plan_calls)
            item[key] = old


class PrivateInterfaceCalls(unittest.TestCase):
    def setUp(self):
        self.api = ClassFile('Api', 0, [(10, 'read', '(J)I', 1, '2a 1f b900070300 ac'),
                                        (11, 'helper', '(J)I', 2, '04 ac')])
        self.api.access = self.api.cls['access'] = 0x601
        self.api.refs[7] = dict(owner='Api', name='helper', descriptor='(J)I', interface=True)
        self.classes = [self.api.cls]
        self.selection = dict(selected_methods={}, dispatch_rows_pruned=False)
        cache = patch.object(M.Q.V.I, '_cache', return_value=SimpleNamespace())
        cache.start()
        self.addCleanup(cache.stop)

    def lookup(self, loader, name):
        return self.api.cls if (loader, name) == ('bootstrap', 'Api') else None

    def raw(self, cls):
        return self.api

    def batch(self):
        target = M.Q.B._method(self, self.api.cls, 0, {})[0]
        stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                    diagnostic=dict(canonical_symbol='boom_m10'))
        return M.partition(self, self.selection, stop, include_interfaces=True)

    def test_private_method_scheduled_once_without_a_table(self):
        self.api.bodies[0] = bytes.fromhex('2a 1f b900070300 57 2a 1f b900070300 ac')
        plan = self.batch()
        self.assertEqual(plan['direct_method_ids'], [10, 11])
        self.assertEqual([r['PC'] for r in plan['calls']], [2, 10])
        self.assertTrue(all(r['private_interface'] and r['target'] == 11 for r in plan['calls']))
        self.assertEqual(plan['virtual_sites'], [])
        self.assertEqual(plan['verified_interface_calls'], [])
        self.assertEqual(plan['required_interface_sites'], [])

    def test_selected_target_rechecks_code(self):
        self.selection['selected_methods']['11'] = self.api.selection(1)
        plan = self.batch()
        self.assertEqual(plan['direct_method_ids'], [10])
        self.assertEqual(plan['calls'][0]['kind'], 'selected')
        self.api.bodies[1] = bytes.fromhex('05 ac')
        with self.assertRaisesRegex(ValueError, 'Existing method selection'):
            self.batch()

    def test_original_code_replay_rechecks_the_private_binding(self):
        call_plan = M.Q.V.I._load('original-method-call-plan')
        request = self.batch()
        methods, added = [], {}
        for slot, root in enumerate(request['original_method_roots']):
            code = self.api.bodies[slot]
            added[str(root['UID'])] = self.api.selection(slot)
            methods.append(dict(root, Class=0, Class_SHA256=root['origin']['sha256'], Code_hex=code.hex(),
                                emitted_PCs=[op['pc'] for op in M.Q.B.IR.stream(code)], bindings=[]))
        plans = call_plan.expanded(self, request, methods, {}, {}, added)
        call, = plans[10]
        self.assertEqual((call['label'], call['end_PC']), ('boom_m11', 7))
        request['calls'][0]['target'] = 12
        with self.assertRaisesRegex(ValueError, 'Original entry calls changed'):
            call_plan.expanded(self, request, methods, {}, {}, added)

    def test_cannot_convert_private_call_to_virtual_or_change_target(self):
        for replacement in (dict(target=12), dict(kind='interface-dispatch', private_interface=False)):
            plan = self.batch()
            plan['calls'][0].update(replacement)
            with self.subTest(change=replacement), self.assertRaisesRegex(ValueError, 'private interface binding'):
                M.interface_calls(self, self.selection, plan)

    def test_wide_argument_count_and_reserved_byte(self):
        for operand in ('b900070200', 'b900070301'):
            self.api.bodies[0] = bytes.fromhex('2a 1f ' + operand + ' ac')
            with self.subTest(operand=operand), self.assertRaisesRegex(ValueError, 'operands'):
                self.batch()

    def test_static_or_noninterface_reference_rejected(self):
        with patch.dict(self.api.methods[1], access=10), self.assertRaisesRegex(ValueError, 'instance Code'):
            self.batch()
        with patch.dict(self.api.refs[7], interface=False), self.assertRaisesRegex(ValueError, 'caller'):
            self.batch()

    def test_public_or_other_owner_keeps_dispatch(self):
        for target, change in [(self.api.refs[7], dict(owner='Parent')), (self.api.methods[1], dict(access=1))]:
            with patch.dict(target, **change):
                item, raw, body = M.Q.B._method(self, self.api.cls, 0, {})
                op = next(r for r in M.Q.B.IR.stream(body['bytes']) if r['opcode'] == 185)
                edge, direct = M.Q.B._resolve(self, {}, item, raw, op)
                self.assertIsNone(direct)
                self.assertEqual(edge['kind'], 'interface-dispatch')


class InterfaceGetClass(unittest.TestCase):
    def setUp(self):
        desc = '()Ljava/lang/Class;'
        self.host = ClassFile('Host', 0, [(10, 'read', '(LApi;)Ljava/lang/Class;', 9, '2a b900070100 b0')])
        self.host.refs[7] = dict(owner='Api', name='getClass', descriptor=desc, interface=True)
        self.api = ClassFile('Api', 1, [])
        self.api.access = self.api.cls['access'] = 0x601
        self.api.parent = 'java/lang/Object'
        self.root = ClassFile(self.api.parent, 2, [(20, 'getClass', desc, 0x111, None)])
        self.files = {c.name: c for c in (self.host, self.api, self.root)}
        self.classes = [c.cls for c in self.files.values()]
        self.selection = dict(selected_methods={}, dispatch_rows_pruned=False)
        cache = patch.object(M.Q.V.I, '_cache', return_value=SimpleNamespace())
        cache.start()
        self.addCleanup(cache.stop)

    def lookup(self, loader, name):
        return self.files[name].cls if loader == 'bootstrap' and name in self.files else None

    def raw(self, cls):
        return self.files[cls['name']]

    def batch(self):
        target = M.Q.B._method(self, self.host.cls, 0, {})[0]
        stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                    diagnostic=dict(canonical_symbol='boom_m10'))
        return M.partition(self, self.selection, stop)

    def test_interface_get_class_preserves_the_instruction_without_a_dispatch_table(self):
        plan = self.batch()
        self.assertEqual([m['UID'] for m in plan['original_method_roots']], [10])
        call, = plan['calls']
        self.assertEqual((call['kind'], call['opcode'], call['PC'], call['constant']),
                         ('object-get-class', 185, 1, 7))
        self.assertEqual((call['symbolic_owner'], call['defining_class'], call['target']), (1, 2, 20))
        self.assertEqual(plan['required_interface_tables'], [])
        self.assertEqual(plan['required_interface_sites'], [])
        self.assertEqual(M.Q._dispatch_layer(self, self.selection, None,
                                             plan['original_method_roots'], True, True), ([], {}))

    def test_interface_get_class_requires_one_receiver_and_zero_reserved_byte(self):
        for instruction in ('b900070200', 'b900070101'):
            with self.subTest(instruction=instruction), self.assertRaises(ValueError):
                self.host.bodies[0] = bytes.fromhex('2a ' + instruction + ' b0')
                self.batch()

    def test_interface_or_method_cannot_replace_object_get_class(self):
        for flags in (0x101, 0x119, 0x114):
            with self.subTest(flags=flags), patch.dict(self.root.methods[0], access=flags):
                self.assertRaises(ValueError, self.batch)
        with patch.dict(self.root.cls['origin'], loader='platform'):
            self.assertRaises(ValueError, self.batch)
        with patch.dict(self.api.cls, access=1):
            self.assertRaises(ValueError, self.batch)
        with patch.dict(self.host.refs[7], interface=False):
            self.assertRaises(ValueError, self.batch)
        self.api.methods.append(dict(self.root.methods[0], access=0x401))
        self.assertRaises(ValueError, self.batch)

    def test_prepared_intrinsic_must_still_match_original_bytecode_and_declaration(self):
        plan = self.batch()
        for change in ({'target': 10}, {'defining_class': 1}, {'constant': 8}, {'symbolic_owner': 2}):
            with self.subTest(change=change), patch.dict(plan['calls'][0], change):
                self.assertRaises(ValueError, M.interface_calls, self, self.selection, plan)
        with patch.dict(self.host.refs[7], name='other'):
            self.assertRaises(ValueError, M.interface_calls, self, self.selection, plan)


if __name__ == '__main__':
    unittest.main()
