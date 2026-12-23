"""Exercise typed field reader discovery with synthetic virtual and interface tables."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


spec = importlib.util.spec_from_file_location(
    'int_getter_batch', Path(__file__).resolve().parents[1] / 'scripts/original-int-getter-batch.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


class Readers(ClassFile):
    def code(self, method):
        return dict(super().code(method), max_stack=2 if method['descriptor'] == '()J' else 1,
                    max_locals=1, handlers=[])


class Batch(unittest.TestCase):
    def setUp(self):
        self.reader = Readers('p/Reader', 0, [(20, 'first', '()I', 1, '2ab40001ac'),
                                              (19, 'second', '()I', 1, '2ab40002ac')])
        self.caller = ClassFile('p/Host', 1, [(30, 'a', '()I', 1, '2ab900070100ac'),
                                              (31, 'b', '()I', 1, '2ab900080100ac')])
        self.reader.fields = []
        self.classes = [self.reader.cls, self.caller.cls, dict(name='p/Interface')]
        self.sel = dict(selected_methods={}, selected_dispatch_sites={}, selected_dispatch_tables={},
                        dispatch_rows_pruned=False)
        for i, name in enumerate(('first', 'second')):
            self.reader.fields.append(dict(name=name, descriptor='I', access=2))
            self.reader.refs[i + 1] = dict(owner='p/Reader', name=name, descriptor='I')
            self.caller.refs[i + 7] = dict(owner='p/Interface', name=name, descriptor='()I', interface=True)
            self.sel['selected_methods'][str(i + 30)] = self.caller.selection(i)
            label = f'boom_batch_call_1_{i + 7}_185'
            self.sel['selected_dispatch_sites'][label] = dict(
                label=label, caller_class=1, class_sha256=self.caller.cls['origin']['sha256'],
                opcode=185, constant=i + 7, descriptor='()I', resolved_method=80 + i,
                table=40 + i, diagnostic=None, caller_methods=[30 + i],
                dispatch=dict(interface=True, symbolic_owner=2))
            self.sel['selected_dispatch_tables'][str(40 + i)] = dict(
                id=40 + i, interface=True, resolved_method=80 + i, diagnostic=None,
                rows=[dict(receiver=0, target=20 - i, error=0), dict(receiver=5, target=26, error=0)])
        target = dict(UID=20, ClassID=0, Class=self.reader.name, name='first', descriptor='()I', access=1,
                      Code_length=5, Code_SHA256=sha256(self.reader.bodies[0]).hexdigest(),
                      origin=self.reader.cls['origin'], already_selected_Code=False)
        loc = dict(original=dict(UID=30, ClassID=1, origin=self.caller.cls['origin']),
                   operation=dict(pc=1, opcode=185, operand=dict(Interface=dict(count=1, constant=7))))
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                         actual_build='build', actual_PE='pe', actual_observation='entry',
                         original_Context=dict(PC=1, UID=30), context_location=loc,
                         diagnostic=dict(canonical_symbol='boom_m20'))
        self.req = dict(verified=True, source_only=True, actual_build='build', actual_PE='pe', entry='entry',
                        direct_method_ids=[20], deferred_UIDs=[], calls=[], pending_interface_targets=[],
                        additional_virtual_ids=[], dispatch_rows_pruned=False, compiled=False, linked=False,
                        executed=False, execution_inferred=False, actual_graph_installed=False,
                        original_method_roots=[dict(target, loader='bootstrap', owner=self.reader.name)])
        self.req['compiler_requests'] = B.REPLAY.requests(self.stop, self.req)
        self.table = self.sel['selected_dispatch_tables']['41']

    def expand(self, limit=512, peers=()):
        classes = {f.name.encode(): f for f in (self.caller, self.reader)}
        if hasattr(self, 'peer'):
            classes[self.peer.name.encode()] = self.peer
        with patch.object(B.IR, 'Source', side_effect=classes.__getitem__):
            return B.expand(self.stop, self.req, self.sel, self.classes,
                            lambda cls: cls['name'].encode(), max_methods=limit, peer_classes=peers)

    def add_peer(self):
        self.peer = Readers('p/Peer', 3, [(40, 'first', '()I', 1, '2ab40006ac'),
                                         (41, 'second', '()I', 1, '2ab40007ac')])
        self.peer.fields = deepcopy(self.reader.fields)
        for i in range(2):
            self.peer.refs[i + 6] = dict(self.reader.refs[i + 1], owner=self.peer.name)
            rows = self.sel['selected_dispatch_tables'][str(40 + i)]['rows']
            rows.append(dict(receiver=3, target=40 + i, error=0))
        self.classes.append(self.peer.cls)
        for cls in (self.peer.cls, self.reader.cls):
            cls['origin']['source_id'] = 'library'
        self.sel['selected_classes'] = [dict(class_id=3, name=self.peer.name, diagnostic=False,
                                             source_sha256=self.peer.cls['origin']['sha256'])]

    def nested(self):
        inner = self.stop['context_location']
        inner['original']['already_selected_Code'] = True
        self.stop.update(original_Context=dict(UID=9, PC=11),
                         context_location=dict(original=dict(UID=9), operation=dict(pc=11, opcode=178)),
                         failures=[dict(kind=0xb001, UID=9, PC=11, depth=2, class_id=4),
                                   dict(kind=0xb001, UID=30, PC=1, depth=3, class_id=7)],
                         class_failure_locations={'7': inner})
        return inner

    def test_auto_group_keeps_outer_report_and_expands_inner_interface(self):
        self.add_peer()
        self.nested()
        self.sel['unprovided_diagnostic_symbols'] = ['boom_m40', 'boom_m41']
        before = deepcopy((self.stop, self.req, self.sel))
        auto = B._load('original-entry-auto-batch')
        inputs = {x.name.encode(): x for x in (self.caller, self.reader, self.peer)}
        sources = unittest.mock.Mock(classes=self.classes)
        sources.raw.return_value = self.reader
        original = dict(kind='bytecode', stop=self.stop, request=self.req)
        with patch.object(auto, '_load', return_value=B), patch.object(B.IR, 'Source', side_effect=inputs.__getitem__):
            group = auto._group_methods(sources, self.sel, original, lambda cls: cls['name'].encode(), 20)
        self.assertEqual([20, 19, 40, 41], group['request']['direct_method_ids'])
        self.assertIs(group['stop'], self.stop)
        self.assertIs(group['initial_request'], self.req)
        self.assertFalse(group['request']['execution_inferred'])
        self.assertEqual(before, (self.stop, self.req, self.sel))

    def test_auto_peers_respect_method_limit(self):
        self.add_peer()
        self.sel['unprovided_diagnostic_symbols'] = ['boom_m40', 'boom_m41']
        for count in range(1, 5):
            self.assertEqual([20, 19, 40, 41][:count], self.expand(count, None)['direct_method_ids'])

    def test_auto_peers_require_pending_implementation_and_ready_class(self):
        self.add_peer()
        self.assertEqual([20, 19], self.expand(peers=None)['direct_method_ids'])
        self.sel['unprovided_diagnostic_symbols'] = ['boom_m40', 'boom_m41']
        self.sel['selected_classes'][0]['diagnostic'] = True
        self.assertEqual([20, 19], self.expand(peers=None)['direct_method_ids'])

    def test_auto_peers_skip_inherited_and_failed_receivers(self):
        self.add_peer()
        row = self.sel['selected_dispatch_tables']['40']['rows'][-1]
        self.sel['unprovided_diagnostic_symbols'] = ['boom_m20', 'boom_m40']
        for change in (dict(target=20), dict(error=14, target=None)):
            with patch.dict(row, change):
                self.assertEqual([20, 19], self.expand(peers=None)['direct_method_ids'])

    def test_auto_peers_exclude_different_or_modified_input(self):
        self.add_peer()
        self.sel['unprovided_diagnostic_symbols'] = ['boom_m40']
        for key, value in [('source_id', 'other'), ('loader', 'foreign'), ('transformed', True)]:
            with patch.dict(self.peer.cls['origin'], {key: value}):
                self.assertEqual([20, 19], self.expand(peers=None)['direct_method_ids'])

    def test_auto_peers_reject_duplicate_receiver(self):
        self.add_peer()
        rows = self.sel['selected_dispatch_tables']['40']['rows']
        rows.append(rows[-1].copy())
        self.assertRaises(ValueError, self.expand, peers=None)

    def test_initializer_different_pc_rejected(self):
        self.nested()
        self.stop['failures'][-1]['PC'] = 4
        self.assertRaises(ValueError, self.expand)

    def test_initializer_unselected_caller_rejected(self):
        inner = self.nested()
        inner['original']['already_selected_Code'] = False
        self.assertRaises(ValueError, self.expand)

    def test_initializer_unrelated_tied_failures_rejected(self):
        self.nested()
        self.stop['failures'][0]['depth'] = 3
        self.assertRaises(ValueError, self.expand)

    def test_initializer_shared_nested_call(self):
        inner = self.nested()
        self.stop['failures'][0] = dict(self.stop['failures'][1], class_id=4)
        self.stop['class_failure_locations'][4] = self.stop['class_failure_location'] = deepcopy(inner)
        self.assertEqual([20, 19], self.expand()['direct_method_ids'])

    def test_opt_in_interface_peers_preserve_the_observed_target(self):
        self.add_peer()
        before = deepcopy((self.req, self.sel))
        self.assertEqual([20, 19], self.expand()['direct_method_ids'])
        plan = self.expand(peers=[3])
        self.assertEqual([20, 19, 40, 41], plan['direct_method_ids'])
        self.assertEqual([0, 0, 3, 3], [r['class_id'] for r in plan['compiler_requests']])
        self.assertEqual(20, plan['observed_getter'])
        self.assertFalse(plan['execution_inferred'])
        self.assertEqual(plan['getter_sources'][0]['sites'], plan['getter_sources'][2]['sites'])
        self.assertEqual([20, 19, 40], self.expand(3, [3])['direct_method_ids'])
        self.assertEqual(before, (self.req, self.sel))

    def test_invalid_peer_ids(self):
        self.add_peer()
        for ids in ([True], [0], [3, 3], [-1], [4]):
            with self.subTest(ids=ids):
                self.assertRaises(ValueError, self.expand, peers=ids)

    def test_foreign_or_modified_peer(self):
        self.add_peer()
        for key, value in [('source_id', 'elsewhere'), ('loader', 'other'), ('transformed', True),
                           ('generated', True), ('sha256', 'e' * 64)]:
            with self.subTest(key=key), patch.dict(self.peer.cls['origin'], {key: value}):
                self.assertRaises(ValueError, self.expand, peers=[3])

    def test_peer_storage_must_be_selected(self):
        self.add_peer()
        self.sel['selected_classes'][0]['diagnostic'] = True
        self.assertRaises(ValueError, self.expand, peers=[3])
        self.sel['selected_classes'].clear()
        self.assertRaises(ValueError, self.expand, peers=[3])

    def test_peer_must_implement_observed_method(self):
        self.add_peer()
        row = self.sel['selected_dispatch_tables']['40']['rows'][-1]
        for change in (dict(error=1), dict(target=20), dict(target=41)):
            with self.subTest(change=change), patch.dict(row, change):
                self.assertRaises(ValueError, self.expand, peers=[3])

    def test_already_selected_and_volatile_peer_readers_are_skipped(self):
        self.add_peer()
        self.sel['selected_methods']['40'] = self.peer.selection(0)
        self.assertEqual([20, 19, 41], self.expand(peers=[3])['direct_method_ids'])
        self.peer.fields[1]['access'] |= 64
        self.assertEqual([20, 19], self.expand(peers=[3])['direct_method_ids'])

    def test_observation_first_with_independent_peer(self):
        before = deepcopy((self.req, self.sel))
        plan = self.expand()
        self.assertEqual([20, 19], [r['method_id'] for r in plan['compiler_requests']])
        self.assertEqual(plan['additional_getters'], [19])
        self.assertEqual(plan['observed_getter'], 20)
        self.assertFalse(plan['execution_inferred'])
        self.assertEqual(plan['getter_sources'][1]['sites'][0]['PCs'], [1])
        self.assertEqual(before, (self.req, self.sel))

    def set_reader(self, i, desc, ret):
        descriptor = '()' + desc
        self.reader.fields[i]['descriptor'] = self.reader.refs[i + 1]['descriptor'] = desc
        self.reader.methods[i]['descriptor'] = self.caller.refs[i + 7]['descriptor'] = descriptor
        self.reader.bodies[i] = bytes([42, 180, 0, i + 1, ret])
        self.caller.methods[i]['descriptor'] = descriptor
        self.caller.bodies[i] = bytes([42, 185, 0, i + 7, 1, 0, ret])
        self.sel['selected_methods'][str(30 + i)] = self.caller.selection(i)
        self.sel['selected_dispatch_sites'][f'boom_batch_call_1_{i + 7}_185']['descriptor'] = descriptor
        if i == 0:
            for target in (self.stop['target'], self.req['original_method_roots'][0]):
                target.update(descriptor=descriptor, Code_SHA256=sha256(self.reader.bodies[0]).hexdigest())
            self.req['compiler_requests'] = B.REPLAY.requests(self.stop, self.req)

    def virtual_site(self, i):
        name = f'boom_batch_call_1_{7+i}_'
        sites = self.sel['selected_dispatch_sites']
        site = sites.pop(name + '185')
        label = name + '182'
        sites[label] = site
        site.update(label=label, opcode=182, resolved_method=20-i,
                    dispatch=dict(interface=False, symbolic_owner=0, receiver_constraint=0,
                                  resolved_owner=0, resolved_index=i))
        self.sel['selected_dispatch_tables'][str(40+i)].update(interface=False, resolved_method=20-i)
        self.caller.refs[7+i].update(owner=self.reader.name, interface=False)
        self.caller.bodies[i] = bytes([42, 182, 0, 7+i, self.reader.bodies[i][-1]])
        self.sel['selected_methods'][str(30+i)] = self.caller.selection(i)
        if i == 0:
            self.stop['context_location']['operation'] = dict(pc=1, opcode=182, operand=dict(Constant=7))
        return site

    def test_boolean_getter_with_reference_peer(self):
        self.set_reader(0, 'Z', 0xac)
        self.set_reader(1, 'Ljava/lang/String;', 0xb0)
        for i in (0, 1):
            self.virtual_site(i)
        plan = self.expand()
        self.assertEqual(plan['direct_method_ids'], [20, 19])
        self.assertEqual([row['descriptor'] for row in plan['compiler_requests']], ['()Z', '()Ljava/lang/String;'])
        self.assertEqual(plan['getter_sources'][0]['field']['descriptor'], 'Z')
        self.assertFalse(plan['execution_inferred'])

    def test_boolean_field_requires_boolean_declaration(self):
        self.set_reader(1, 'Z', 0xac)
        for desc in ('B', 'I'):
            self.reader.refs[2]['descriptor'] = self.reader.fields[1]['descriptor'] = desc
            self.assertEqual(self.expand()['additional_getters'], [])
        self.set_reader(1, 'Z', 0xb0)
        self.assertEqual(self.expand()['additional_getters'], [])

    def chain(self):
        self.add_peer()
        self.set_reader(0, 'Lp/Peer;', 0xb0)
        self.virtual_site(0)
        site = self.virtual_site(1)
        site.update(caller_methods=[30], resolved_method=41,
                    dispatch=dict(interface=False, symbolic_owner=3, resolved_owner=3,
                                  receiver_constraint=3, resolved_index=1))
        self.table.update(resolved_method=41, rows=[dict(receiver=3, target=41, error=0)])
        self.caller.refs[8]['owner'] = self.peer.name
        self.caller.bodies[0] = bytes.fromhex('2a b60007 b60008 ac')
        self.caller.methods[0]['descriptor'] = '()I'
        self.sel['selected_methods']['30'] = self.caller.selection(0)
        self.sel['unprovided_diagnostic_symbols'] = ['boom_m41']
        return site

    def test_adjacent_virtual_getters_share_one_request(self):
        self.chain()
        before = deepcopy((self.stop, self.req, self.sel))
        batch = self.expand()
        self.assertEqual(batch['direct_method_ids'], [20, 41])
        self.assertEqual([r['class_id'] for r in batch['compiler_requests']], [0, 3])
        sources = batch['getter_sources']
        self.assertEqual(B.virtual_scopes(sources, 30, 1), {0, 3})
        self.assertEqual(sources[1]['sites'], [dict(caller=30, PCs=[4], label='boom_batch_call_1_8_182', table=41)])
        self.assertEqual(batch['observed_getter'], 20)
        self.assertFalse(batch['execution_inferred'])
        self.assertEqual(before, (self.stop, self.req, self.sel))

    def test_chain_under_initializer_respects_limit(self):
        self.chain()
        self.nested()
        self.assertEqual(self.expand(limit=1)['direct_method_ids'], [20])
        self.assertEqual(self.expand(limit=2)['direct_method_ids'], [20, 41])

    def test_intervening_opcode_ends_chain(self):
        self.chain()
        self.caller.bodies[0] = bytes.fromhex('2a b60007 57 2b b60008 ac')
        self.sel['selected_methods']['30'] = self.caller.selection(0)
        self.assertEqual(self.expand()['direct_method_ids'], [20])

    def test_chain_requires_declared_return_owner(self):
        self.chain()
        self.peer.cls['name'] = 'p/Other'
        self.assertEqual(self.expand()['direct_method_ids'], [20])

    def test_chain_requires_pending_target(self):
        self.chain()
        self.sel['unprovided_diagnostic_symbols'] = []
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_chain_requires_same_unmodified_source(self):
        self.chain()
        self.peer.cls['origin']['transformed'] = True
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_chain_requires_ready_receiver(self):
        self.chain()
        self.sel['selected_classes'][0]['diagnostic'] = True
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_chain_requires_original_slot(self):
        site = self.chain()
        site['dispatch']['resolved_index'] = 0
        self.assertRaises(ValueError, self.expand)

    def test_chain_cannot_reuse_different_layout(self):
        self.chain()
        self.sel['selected_classes'][0]['source_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.expand)

    def test_chain_excludes_volatile_reader(self):
        self.chain()
        self.peer.fields[1]['access'] |= 0x40
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_virtual_long_peers(self):
        for i in (0, 1):
            self.set_reader(i, 'J', 0xad)
            self.virtual_site(i)
        before = deepcopy((self.req, self.sel))
        plan = self.expand()
        self.assertEqual(plan['observed_getter'], 20)
        self.assertEqual(plan['additional_getters'], [19])
        self.assertEqual([r['descriptor'] for r in plan['compiler_requests']], ['()J', '()J'])
        self.assertEqual(plan['getter_sources'][1]['sites'],
                         [dict(caller=31, PCs=[1], label='boom_batch_call_1_8_182', table=41)])
        self.assertFalse(plan['execution_inferred'])
        self.assertEqual(before, (self.req, self.sel))

    def test_virtual_and_interface_are_separate_groups(self):
        self.virtual_site(0)
        self.assertEqual(self.expand()['direct_method_ids'], [20])

    def test_virtual_reference_peer(self):
        self.set_reader(1, 'Ljava/lang/String;', 0xb0)
        self.virtual_site(0)
        self.virtual_site(1)
        self.assertEqual(self.expand()['additional_getters'], [19])
        self.assertEqual(self.expand(1)['additional_getters'], [])

    def test_virtual_wrong_slot(self):
        self.virtual_site(0)['dispatch']['resolved_index'] = 1
        self.assertRaises(ValueError, self.expand)

    def test_virtual_wrong_receiver_target(self):
        self.virtual_site(0)
        self.sel['selected_dispatch_tables']['40']['rows'][0]['target'] = 19
        self.assertRaises(ValueError, self.expand)

    def test_virtual_receiver_must_be_unambiguous(self):
        self.virtual_site(0)
        self.virtual_site(1)
        self.table['rows'].append(deepcopy(self.table['rows'][0]))
        self.assertRaises(ValueError, self.expand)

    def test_virtual_wrong_member_kind(self):
        self.virtual_site(0)
        self.caller.refs[7]['interface'] = True
        self.assertRaises(ValueError, self.expand)

    def test_virtual_changed_invocation_opcode(self):
        self.virtual_site(0)
        self.caller.bodies[0] = bytes.fromhex('2ab70007ac')
        self.sel['selected_methods']['30'] = self.caller.selection(0)
        self.assertRaises(ValueError, self.expand)

    def test_virtual_peer_requires_its_own_declaration(self):
        self.virtual_site(0)
        self.virtual_site(1)['dispatch']['resolved_owner'] = 2
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_virtual_rejects_unrelated_receiver_constraint(self):
        self.virtual_site(0)['dispatch']['receiver_constraint'] = 2
        self.assertRaises(ValueError, self.expand)

    def test_virtual_rejects_interface_table(self):
        self.virtual_site(0)
        self.virtual_site(1)
        self.table['interface'] = True
        self.assertRaises(ValueError, self.expand)

    def test_observed_long_with_reference_peer(self):
        self.set_reader(0, 'J', 0xad)
        self.set_reader(1, 'Ljava/lang/String;', 0xb0)
        plan = self.expand()
        self.assertEqual(['()J', '()Ljava/lang/String;'],
                         [m['descriptor'] for m in plan['original_method_roots']])
        self.assertEqual([20, 19], plan['direct_method_ids'])
        self.assertEqual(plan['additional_getters'], [19])
        self.assertFalse(plan['execution_inferred'])

    def test_array_reference_keeps_element_descriptor(self):
        for desc in ('[I', '[[J', '[Lp/Element;'):
            self.set_reader(1, desc, 0xb0)
            self.assertEqual(self.expand()['getter_sources'][1]['field']['descriptor'], desc)

    def test_incompatible_getfield_and_return(self):
        for desc, ret in [('J', 0xac), ('I', 0xad), ('Ljava/lang/String;', 0xad), ('J', 0xb0)]:
            self.set_reader(1, desc, ret)
            self.assertEqual(self.expand()['additional_getters'], [])
        self.set_reader(1, 'J', 0xad)
        self.reader.refs[2]['descriptor'] = self.reader.fields[1]['descriptor'] = 'D'
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_excludes_invalid_or_unsupported_reference_shapes(self):
        for desc in ('L;', 'L/a;', 'Lx//y;', 'Lx.y;', 'Lx;;', '[V', '[' * 256 + 'J', 'D', 'F'):
            with self.subTest(desc=desc):
                self.assertIsNone(B.GETTER.shape('()' + desc))
        self.assertIsNone(B.GETTER.shape('(J)J'))

    def test_reference_type_must_match_field_exactly(self):
        self.set_reader(1, 'Ljava/lang/String;', 0xb0)
        self.reader.refs[2]['descriptor'] = self.reader.fields[1]['descriptor'] = 'Ljava/lang/Object;'
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_selected_site_return_type_must_match_method(self):
        self.set_reader(1, 'J', 0xad)
        self.sel['selected_dispatch_sites']['boom_batch_call_1_8_185']['descriptor'] = '()I'
        self.assertRaises(ValueError, self.expand)

    def test_method_limit(self):
        self.assertEqual(self.expand(1)['direct_method_ids'], [20])
        self.assertRaises(ValueError, self.expand, 0)

    def test_existing_implementation(self):
        self.sel['selected_methods']['19'] = self.reader.selection(1)
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_not_reachable_from_selected_caller(self):
        del self.sel['selected_methods']['31']
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_foreign_receiver_is_not_a_peer(self):
        self.table['rows'][0]['receiver'] = 99
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_reject_ambiguous_receiver(self):
        self.table['rows'].append(dict(self.table['rows'][0]))
        self.assertRaises(ValueError, self.expand)

    def test_static_volatile_and_inherited_fields_excluded(self):
        for flags in (8, 64):
            self.reader.fields[1]['access'] = flags
            self.assertEqual(self.expand()['additional_getters'], [])
        self.reader.fields[1]['access'] = 0
        self.reader.refs[2]['owner'] = 'p/Base'
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_non_leaf_and_synchronized_methods_excluded(self):
        self.reader.methods[1]['access'] |= 32
        self.assertEqual(self.expand()['additional_getters'], [])
        self.reader.methods[1]['access'] = 1
        self.reader.bodies[1] = bytes.fromhex('2ab60002ac')
        self.assertEqual(self.expand()['additional_getters'], [])

    def test_caller_code_must_match(self):
        self.caller.bodies[1] = self.caller.bodies[0]
        self.assertRaises(ValueError, self.expand)
        self.sel['selected_methods']['31'] = self.caller.selection(1)
        self.assertRaises(ValueError, self.expand)

    def test_class_hash_must_match(self):
        self.caller.cls['origin']['sha256'] = '0' * 64
        self.assertRaises(ValueError, self.expand)

    def test_wrong_interface_member(self):
        self.caller.refs[8]['name'] = 'first'
        self.assertRaises(ValueError, self.expand)

    def test_observed_reader_must_match(self):
        self.reader.bodies[0] = self.reader.bodies[1]
        self.assertRaises(ValueError, self.expand)
