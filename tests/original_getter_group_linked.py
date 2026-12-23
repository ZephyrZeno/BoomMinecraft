"""Cross-check selected getter batches against linked dispatch and field evidence."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location('group', Path(__file__).resolve().parents[1] /
                               'scripts' / 'original-getter-group-linked.py')
GROUP = module_from_spec(spec)
spec.loader.exec_module(GROUP)


def example(interface=False):
    opcode = 185 if interface else 182
    origin = dict(sha256='c' * 64)
    methods, sources, entries, readers = [], [], [], {}
    calls, sites, tables = [], {}, {}
    for i in range(2):
        uid, slot, key, cp, pc = 30 + i, i, 400 + i, 5 + i, 1 + 10*i
        body = bytes((42, 180, 0, cp, 173))
        field = dict(owner='Row', name='value' + str(i), descriptor='J')
        method = dict(UID=uid, name='get' + str(i), descriptor='()J', access=1,
                      Code_SHA256=sha256(body).hexdigest())
        root = dict(method, ClassID=9, Class='Row', origin=origin, Code_length=5)
        methods.append(dict(method, Class=9, declared_slot=slot, Code_hex=body.hex(), Class_SHA256=origin['sha256']))
        label = f'boom_batch_call_12_{cp}_{opcode}'
        sources.append(dict(root=root, field=field, sites=[dict(caller=70, PCs=[pc], table=key, label=label)]))
        target = uid + 100 if interface else uid
        tables[str(key)] = dict(id=key, interface=interface, diagnostic=None, resolved_method=target,
                                rows=[dict(receiver=9, error=0, target=uid)])
        dispatch = dict(interface=interface, symbolic_owner=8 if interface else 9, resolved_owner=9,
                        resolved_index=slot, receiver_constraint=9)
        sites[label] = dict(label=label, caller_class=12, caller_methods=[70], opcode=opcode, diagnostic=None,
                            dispatch=dispatch, table=key, descriptor='()J', resolved_method=target, constant=cp)
        calls.append(dict(label=label, caller=70, PC=pc, end_PC=pc+(5 if interface else 3),
                          table=key, incoming=True, outgoing=False))
        address = 3000 + 100*i
        entries.append(dict(UID=uid, Class=9, entry_RVA=address, diagnostic_RVA=0, state=1))
        load = dict(caller=uid, PC=1, end_PC=4, label=f'boom_field_map{cp}')
        site = dict(load, constant=cp, field=field, offset=8*i, map_id=cp, opcode=180, storage_bytes=8, reference=False)
        plan = dict(owner=9, code=method['Code_SHA256'], rows=[dict(receiver_class=9, offset=8*i)], site=site)
        reader = dict(verified=True, UID=uid, call=dict(load, call_RVA=address+10), field=dict(rows=1),
                      load_RVA=address+20, return_RVA=address+30, execution_inferred=False)
        readers[str(uid)] = dict(plan=plan, reader=reader)
    roots = [r['root'] for r in sources]
    batch = dict(direct_method_ids=[30, 31], getter_sources=sources, original_method_roots=deepcopy(roots),
                 observed_getter=30, additional_getters=[31], dispatch_rows_pruned=False, execution_inferred=False)
    operand = dict(Interface=dict(constant=5, count=1)) if interface else dict(Constant=5)
    location = dict(original=dict(ClassID=12, UID=70), operation=dict(pc=1, opcode=opcode, operand=operand))
    stop = dict(target=deepcopy(roots[0]), context_location=location, original_Context=dict(UID=70, PC=1))
    path = dict(calls=calls, sites=sites, tables=tables, execution_inferred=False)
    evidence = [dict(row, call_RVA=200+i) for i, row in enumerate(calls)]
    linked = dict(verified=True, execution_inferred=False, entries=entries, readers=deepcopy(readers),
                  calls=dict(calls=evidence, execution_inferred=False))
    return stop, batch, methods, path, linked


class GetterReceiverLayouts(unittest.TestCase):
    def setUp(self):
        self.args = example(True)
        _, _, _, path, linked = self.args
        self.layouts = {}
        for cid, start in ((9, 0), (10, 8)):
            fields = [dict(member=dict(owner=9, index=i, name=f'value{i}', descriptor='J', access=16),
                           reference=False, storage_bytes=8, offset=start + i*8) for i in range(2)]
            layout = dict(fields=fields, payload_bytes=16+start, reference_prefix=start//8)
            layout['class'] = cid
            self.layouts[cid] = dict(class_id=cid, name='Row' if cid == 9 else 'SubRow',
                                     diagnostic=None, candidate=layout)
        self.table = path['tables']['400']
        self.table['rows'].append(dict(receiver=10, target=30, error=0))
        self.plan = linked['readers']['30']['plan']
        self.plan['site']['index'] = 0
        linked['readers']['31']['plan']['site']['index'] = 1
        self.plan['rows'].append(dict(receiver_class=10, offset=8))
        linked['readers']['30']['reader']['field']['rows'] = 2
        self.child = self.layouts[10]['candidate']

    def reject(self):
        with self.assertRaises(ValueError):
            GROUP.verify(*self.args, layouts=self.layouts)

    def test_inherited_getter_uses_the_receiver_offset(self):
        result = GROUP.verify(*self.args, layouts=self.layouts)
        self.assertEqual(result['readers'][0]['receiver_layouts'], self.plan['rows'])
        self.assertEqual(len(result['readers'][1]['receiver_layouts']), 1)
        self.assertEqual(result['matched_calls'], 2)
        self.assertFalse(result['execution_inferred'])

    def test_reference_prefix_and_repeated_tables(self):
        self.plan['site']['field']['descriptor'] = 'LKey;'
        self.plan['site']['reference'] = True
        for layout in self.layouts.values():
            data = layout['candidate']
            data['reference_prefix'] += 1
            data['fields'][0]['member']['descriptor'] = 'LKey;'
            data['fields'][0]['reference'] = True
        tables = [self.table, deepcopy(self.table)]
        self.assertEqual(GROUP.receiver_layouts(self.plan, tables, self.layouts), self.plan['rows'])
        self.child['reference_prefix'] = 1
        with self.assertRaises(ValueError):
            GROUP.receiver_layouts(self.plan, tables, self.layouts)

    def test_missing_inherited_layout(self):
        del self.layouts[10]
        self.reject()

    def test_field_hiding_does_not_supply_inherited_slot(self):
        self.child['fields'][0]['member']['owner'] = 10
        self.reject()

    def test_missing_inherited_field_row(self):
        self.plan['rows'].pop()
        self.args[-1]['readers']['30']['reader']['field']['rows'] = 1
        self.reject()

    def test_wrong_subclass_offset(self):
        self.plan['rows'][1]['offset'] = 0
        self.reject()

    def test_changed_inherited_access(self):
        self.child['fields'][0]['member']['access'] = 1
        self.reject()

    def test_duplicate_inherited_slot(self):
        self.child['fields'].append(deepcopy(self.child['fields'][0]))
        self.reject()

    def test_ambiguous_subclass_dispatch(self):
        self.table['rows'].append(dict(receiver=10, target=31, error=0))
        self.reject()

    def test_unrelated_override_has_its_own_layout(self):
        self.table['rows'].append(dict(receiver=11, target=85, error=0))
        result = GROUP.verify(*self.args, layouts=self.layouts)
        self.assertEqual(result['readers'][0]['receiver_layouts'], self.plan['rows'])


class LinkedGetterGroup(unittest.TestCase):
    def setUp(self):
        self.args = example()
        self.stop, self.batch, self.methods, self.path, self.linked = self.args
        self.reader = self.linked['readers']['31']
        self.calls = self.linked['calls']['calls']

    def reject(self):
        with self.assertRaises(ValueError):
            GROUP.verify(*self.args)

    def shared_site(self):
        self.args = example(True)
        self.stop, self.batch, self.methods, self.path, self.linked = self.args
        origin = dict(sha256='c' * 64, loader='app', source_id='archive')
        self.stop['target']['origin'] = origin
        for src, root in zip(self.batch['getter_sources'], self.batch['original_method_roots']):
            root['origin'] = src['root']['origin'] = origin
        peer = self.batch['getter_sources'][1]
        peer['sites'] = deepcopy(self.batch['getter_sources'][0]['sites'])
        peer['root'].update(ClassID=10, Class='Peer', name='get0', origin=dict(origin, sha256='b' * 64))
        peer['field']['owner'] = 'Peer'
        self.batch['original_method_roots'][1] = deepcopy(peer['root'])
        self.methods[1].update(Class=10, Class_SHA256='b' * 64, name='get0')
        self.linked['entries'][1]['Class'] = 10
        plan = self.linked['readers']['31']['plan']
        plan['owner'] = plan['rows'][0]['receiver_class'] = 10
        plan['site']['field']['owner'] = 'Peer'
        self.path['tables']['400']['rows'].append(dict(receiver=10, target=31, error=0))
        self.path['calls'].pop()
        self.linked['calls']['calls'].pop()

    def test_shared_getters_under_initializer(self):
        self.shared_site()
        inner = self.stop['context_location']
        inner['original']['already_selected_Code'] = True
        self.stop.update(failures=[dict(kind=0xb001, UID=70, PC=1, depth=3, class_id=45)],
                         class_failure_locations={'45': inner}, original_Context=dict(UID=91, PC=10),
                         context_location=dict(operation=None))
        result = GROUP.verify(*self.args)
        self.assertEqual((1, 2), (result['matched_calls'], result['matched_receiver_calls']))
        self.assertFalse(result['execution_inferred'])

    def test_missing_initializer_instruction_cannot_use_outer_context(self):
        self.shared_site()
        self.stop.update(failures=[dict(kind=3, UID=70, PC=1, depth=3, class_id=45)])
        self.reject()

    def test_two_receivers_share_one_instruction(self):
        self.shared_site()
        result = GROUP.verify(*self.args)
        self.assertEqual((1, 2, 0), (result['matched_calls'], result['matched_receiver_calls'],
                                     result['other_incoming_calls']))
        self.assertEqual(result['readers'][0]['callers'], result['readers'][1]['callers'])
        self.assertEqual(result['observed_getter'], 30)
        self.assertFalse(result['execution_inferred'])

    def test_shared_call_missing_peer(self):
        self.shared_site()
        self.path['tables']['400']['rows'].pop()
        self.reject()

    def test_shared_call_cannot_swap_receivers(self):
        self.shared_site()
        rows = self.path['tables']['400']['rows']
        rows[0]['target'], rows[1]['target'] = rows[1]['target'], rows[0]['target']
        self.reject()

    def test_shared_call_cannot_change_source(self):
        for key, val in [('source_id', 'other'), ('loader', 'other'), ('transformed', True)]:
            self.shared_site()
            self.batch['getter_sources'][1]['root']['origin'][key] = val
            self.batch['original_method_roots'][1]['origin'][key] = val
            self.reject()

    def virtual_chain(self, next_pc=4, result='LPeer;'):
        first, second = self.batch['getter_sources']
        for item in (first, second):
            item['root']['origin'].update(loader='app', source_id='archive')
        code = bytes.fromhex('2a b40005 b0')
        digest = sha256(code).hexdigest()
        first['field']['descriptor'] = result
        first['root'].update(descriptor='()' + result, Code_SHA256=digest)
        self.methods[0].update(descriptor='()' + result, Code_SHA256=digest, Code_hex=code.hex())
        self.path['sites'][first['sites'][0]['label']]['descriptor'] = '()' + result
        read = self.linked['readers']['30']['plan']
        read['code'] = digest
        read['site'].update(reference=True, field=deepcopy(first['field']))
        self.stop['target'] = deepcopy(first['root'])
        second['root'].update(Class='Peer', ClassID=10,
                              origin=dict(first['root']['origin'], sha256='b' * 64))
        second['field']['owner'] = 'Peer'
        second['sites'][0]['PCs'] = [next_pc]
        self.batch['original_method_roots'] = deepcopy([first['root'], second['root']])
        self.methods[1].update(Class=10, Class_SHA256='b' * 64)
        site = self.path['sites'][second['sites'][0]['label']]
        site['dispatch'].update(symbolic_owner=10, resolved_owner=10, receiver_constraint=10)
        self.path['tables']['401']['rows'][0]['receiver'] = 10
        self.linked['entries'][1]['Class'] = 10
        self.reader['plan'].update(owner=10, rows=[dict(receiver_class=10, offset=8)])
        self.reader['plan']['site']['field'] = deepcopy(second['field'])
        for call in (self.path['calls'][1], self.calls[1]):
            call.update(PC=next_pc, end_PC=next_pc + 3)

    def test_virtual_chained_receivers(self):
        self.virtual_chain()
        result = GROUP.verify(*self.args)
        self.assertEqual([r['callers'][0]['PC'] for r in result['readers']], [1, 4])
        self.assertEqual(result['observed_getter'], 30)
        self.assertFalse(result['execution_inferred'])

    def test_virtual_chain_rejects_nonadjacent_reader(self):
        self.virtual_chain(next_pc=7)
        self.reject()

    def test_virtual_chain_rejects_unrelated_receiver(self):
        self.virtual_chain(result='LOther;')
        self.reject()

    def test_virtual_chain_checks_second_receiver(self):
        self.virtual_chain()
        self.path['tables']['401']['rows'][0]['receiver'] = 9
        self.reject()

    def test_virtual_with_other_host_sharing_table(self):
        label = 'boom_batch_call_9_44_182'
        self.path['sites'][label] = dict(next(iter(self.path['sites'].values())), caller_class=9,
                                        label=label, constant=44, caller_methods=[90])
        extra = dict(self.path['calls'][0], label=label, caller=90)
        self.path['calls'].append(extra)
        self.calls.append(dict(extra, call_RVA=800))
        result = GROUP.verify(*self.args)
        self.assertEqual((result['matched_calls'], result['other_incoming_calls']), (2, 1))
        self.assertEqual(result['readers'][1]['callers'], [dict(caller=70, PC=11, call_RVA=201)])
        self.assertFalse(result['execution_inferred'])

    def test_interface_can_resolve_to_an_implementation(self):
        self.assertEqual(GROUP.verify(*example(True))['observed_getter'], 30)

    def test_observed_pc_cannot_move_to_peer(self):
        self.stop['original_Context']['PC'] = self.stop['context_location']['operation']['pc'] = 11
        self.reject()

    def test_mismatched_class(self):
        self.methods[1]['Class_SHA256'] = '1' * 64
        self.reject()

    def test_different_field_same_width(self):
        self.reader['plan']['site']['field']['name'] = 'value0'
        self.reject()

    def test_wrong_field_operand(self):
        self.reader['plan']['site']['constant'] = 5
        self.reject()

    def test_wrong_receiver_offset(self):
        self.reader['plan']['rows'][0]['offset'] = 0
        self.reject()

    def test_diagnostic_entry(self):
        self.linked['entries'][1]['diagnostic_RVA'] = 42
        self.reject()

    def test_same_entry_address(self):
        self.linked['entries'][1]['entry_RVA'] = 3000
        self.reject()

    def test_moved_instruction(self):
        self.calls[1]['PC'] = 12
        self.reject()

    def test_dropped_source_call(self):
        self.path['calls'].pop()
        self.calls.pop()
        self.reject()

    def test_wrong_target(self):
        self.path['tables']['401']['rows'][0]['target'] = 30
        self.reject()

    def test_wrong_slot(self):
        self.path['sites']['boom_batch_call_12_6_182']['dispatch']['resolved_index'] = 0
        self.reject()

    def test_duplicated_position(self):
        self.batch['getter_sources'][1]['sites'][0]['PCs'] = [11, 1]
        self.reject()

    def test_reused_call_address(self):
        self.calls[1]['call_RVA'] = self.calls[0]['call_RVA']
        self.reject()

    def test_changed_body(self):
        self.methods[1]['Code_hex'] = self.methods[0]['Code_hex']
        self.reject()

    def test_extra_method(self):
        self.methods.append(self.methods[0])
        self.reject()

    def test_no_inferred_peer_execution(self):
        self.reader['reader']['execution_inferred'] = True
        self.reject()


if __name__ == '__main__':
    unittest.main()
