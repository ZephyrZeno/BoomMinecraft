"""Shared-object installation, original initializer sites, and linked constructor paths."""
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load

M = load('original-constructor-factory-install')
K = load('original-constructor-factory-linked')


def stub(label, row):
    return (f'PUBLIC {label}\n{label} PROC\n lea rdx,boom_diagnostic_row{row}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{label} ENDP\n')


class Batch(unittest.TestCase):
    def setUp(self):
        self.items, self.records, self.classes = [], [], []
        self.selection = dict(dispatch_rows_pruned=False, unprovided_diagnostic_symbols=['boom_m8'],
                              selected_methods={})
        self.text = stub('boom_m8', 50)
        self.namespace = dict(type_capacity=20, method_capacity=40)
        self.code = dict(complete_COFF_equal=True, exports=[], imports=[])
        self.storage = dict(complete_COFF_equal=True, exports=['bank'])
        self.traces, self.bindings = [], {}
        self.dispatch = dict(receivers=[20, 21], sites=[], targets=[], dispatch=[], tables=[])
        self.body = b'\xba\x00\x07\x00\x00\xb1'
        for i in range(2):
            cid, uid, caller, target = 20+i, 40+3*i, 10+i, 30+i
            name = f'Host{i}'
            label = f'boom_batch_call_{i}_7_186'
            origin = dict(sha256=sha256(name.encode()).hexdigest())
            host = dict(class_id=i, name=name, origin=origin)
            self.classes.append(dict(id=i, name=name, origin=origin, method_ids=[caller]))
            self.selection['selected_methods'][str(caller)] = dict(class_id=i, name='<clinit>', descriptor='()V',
                source_sha256=origin['sha256'], code_sha256=sha256(self.body).hexdigest())
            self.selection['unprovided_diagnostic_symbols'].append(label)
            self.text += stub(label, i+1)
            site = dict(name='<clinit>', pc=0, method=caller, descriptor='()V')
            member = dict(name='<init>', method=target, class_id=i, access=4)
            contract = dict(host=host, constant=7, binding_label=label, source_instruction=site,
                            source_instructions=[site], captures=[], instantiated_arguments=['LP;'],
                            implementation=dict(reference_kind=8), implementation_member=member,
                            factory_descriptor='()LF;', sam_name='apply', sam_descriptor='(LO;)LO;')
            item = dict(contract=contract, observed=i == 1, binding=dict(original_member=member),
                        operation=dict(pc=0, next=5, opcode=186, operand=dict(Constant=7)),
                        diagnostic=dict(row=i+1, canonical_stop=stub(label, i+1)))
            self.items.insert(0, item)
            methods = [dict(id=uid, name='<init>', descriptor='()V'),
                       dict(id=uid+1, name='$capture', descriptor='()LF;'),
                       dict(id=uid+2, name='apply', descriptor='(LO;)LO;')]
            record = dict(type_id=cid, class_id=cid, methods=methods, contract=contract,
                          object_constructor=dict(method=5), class_file=dict(digest=origin))
            self.records.append(record)
            self.bindings[str(cid)] = dict(P=8)
            self.dispatch['targets'].extend(K._targets(record))
            self.dispatch['sites'].append(dict(caller=caller, PC=0, end_PC=5, label=label, factory=uid+1))
            root = f'boom_lambda_failure_root{cid}'
            self.storage['exports'].append(root)
            self.code['imports'].extend([root, f'boom_m{target}'])
            self.code['exports'].extend([label, f'boom_class{cid}', f'boom_layout{cid}', f'boom_t{cid}'])
            for method in methods:
                symbol = 'boom_m' + str(method['id'])
                trace = 'boom_trace_method' + str(method['id'])
                self.code['exports'].extend([symbol, symbol+'_body'])
                self.code['imports'].append(trace)
                self.traces.append(trace)
        self.dispatch['tables'].append(dict(id=2, old_rows=4, new_rows=6, appended=[
            dict(receiver=20, target=42), dict(receiver=21, target=45)]))
        self.batch = dict(verified=True, factories=self.items, execution_inferred=False,
                          factories_installed=False, linked=False, executed=False)
        seed = self.items[0]
        self.stop = dict(verified=True, actual_build='bin', actual_PE='pe', actual_observation='ob',
                         contract=seed['contract'], diagnostic=seed['diagnostic'], routing=dict(main=2),
                         class_failure_locations={'1': {}})
        self.request = dict(verified=True, actual_build='bin', actual_PE='pe', entry='ob', factory_only=True,
                            compiler_requests=[], original_method_roots=[], dispatch_rows_pruned=False,
                            linked=False, executed=False, factories_installed=False, binding=seed['binding'],
                            retained_implementation_ids=[31], factory_labels=[seed['contract']['binding_label']])

    def install(self, replay=None):
        with patch.object(M.ROUTE, 'initializer_batch', return_value=replay or self.batch), \
                patch.object(M.CAPTURED, 'reference_constructor', return_value=True), \
                patch.object(M.CAPTURED, 'replay_factory', return_value=True):
            return M.project_initializers(None, self.selection, self.text, self.stop, self.request,
                                          self.namespace, self.batch, self.records, lambda r: b'',
                                          [self.code, self.storage], self.traces, max_methods=6)

    def prepare(self):
        def source(data):
            return SimpleNamespace(name=data.decode(), methods=[dict(name='<clinit>', descriptor='()V')],
                                   code=lambda method: dict(bytes=self.body))
        with patch.object(K.ABI.SOURCE.C.I, 'Source', source):
            return K.prepare_initializers(self.batch, self.records, self.dispatch, self.classes,
                                          lambda host: host['name'].encode(), self.selection, self.bindings)

    def set_prefix(self):
        self.body = b'\xb8\x00\x01\xb3\x00\x02' + self.body
        for record, site in zip(self.records, self.dispatch['sites'], strict=True):
            record['contract']['source_instruction']['pc'] = 6
            site.update(PC=6, end_PC=11)
            self.selection['selected_methods'][str(site['caller'])]['code_sha256'] = sha256(self.body).hexdigest()
        for item in self.items:
            item['operation'].update(pc=6, next=11)

    def test_link_plan_includes_prefix_boundaries(self):
        self.set_prefix()
        result = self.prepare()
        for trace in result['traces']:
            self.assertEqual(trace['emitted_PCs'], [0, 3, 6, 11])
            self.assertEqual((trace['sites'][0]['PC'], trace['sites'][0]['end_PC']), (6, 11))

    def nested_plan(self):
        outer_body = b'\xba\x00\x08\x00\x00\xb1'
        self.namespace['all_normal_additions'] = []
        body = dict(name='factory', descriptor='()V', access=0x100a)
        for i, record in enumerate(self.records):
            contract = record['contract']
            item = self.items[1-i]
            origin = contract['source_instruction']
            code = self.selection['selected_methods'][str(10+i)]
            code.update(body)
            origin.update(body, code_sha256=code['code_sha256'])
            contract.update(factory_descriptor='()Ljava/util/function/BiFunction;',
                            interface=dict(name='java/util/function/BiFunction'),
                            instantiated_arguments=['LP;', 'LQ;'], implementation_arguments=['LP;', 'LQ;'],
                            sam_descriptor='(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;')
            contract['implementation']['descriptor'] = '(LP;LQ;)V'
            self.bindings[str(20+i)]['Q'] = 9
            self.classes[i]['method_ids'].append(100+i)
            site = dict(method=100+i, name='<clinit>', descriptor='()V', pc=0,
                        code_sha256=sha256(outer_body).hexdigest())
            self.selection['selected_methods'][str(100+i)] = dict(site, class_id=i, source_sha256=code['source_sha256'])
            label = f'boom_batch_call_{i}_8_186'
            target = dict(body, class_id=i, method=10+i, code_sha256=code['code_sha256'])
            wrapper = dict(host=contract['host'], binding_label=label, constant=8, source_instruction=site,
                           implementation_member=target, implementation=dict(reference_kind=6), captures=[])
            self.namespace['all_normal_additions'].append(dict(type_id=15+i, contract=wrapper,
                methods=[dict(id=60+3*i+j) for j in range(3)], object_constructor=dict(method=5)))
            item.update(callback_method=dict(body, ClassID=i, UID=10+i, Code_SHA256=code['code_sha256']),
                        initializer_callback=dict(type_id=15+i, label=label, initializer=site,
                                                  implementation=10+i, execution_inferred=False))

        def source(data):
            return SimpleNamespace(name=data.decode(), methods=[body, dict(name='<clinit>', descriptor='()V')],
                                   code=lambda method: dict(bytes=self.body if method == body else outer_body))
        mock = patch.object(K.ABI.SOURCE.C.I, 'Source', source)
        mock.start()
        self.addCleanup(mock.stop)

    def prepare_nested(self):
        return K.prepare_initializers(self.batch, self.records, self.dispatch, self.classes,
                                      lambda host: host['name'].encode(), self.selection, self.bindings,
                                      namespace=self.namespace)

    def test_binary_nested_paths_match_receivers_in_declaration_order(self):
        self.nested_plan()
        plan = self.prepare_nested()
        self.assertEqual([(p['outer']['type_id'], p['enclosing']['UID']) for p in plan['enclosing']],
                         [(15, 100), (16, 101)])
        self.assertEqual([t['UID'] for t in plan['traces']], [10, 11])
        self.assertTrue({'boom_batch_call_1_8_186', 'boom_t9', 'boom_m61_body', 'boom_m101_body',
                         'boom_lambda_failure_root15'} <= set(plan['symbols']))
        for parents in ([], plan['enclosing'][::-1]):
            with self.subTest(parents=len(parents)), self.assertRaises(ValueError):
                K.verify_initializers(SimpleNamespace(frames=[]), dict.fromkeys(plan['symbols']),
                                      dict(plan, enclosing=parents), {}, None, self.records, None,
                                      self.bindings, self.dispatch)

    def test_binary_nested_paths_reject_wrong_wrappers_and_stale_code(self):
        self.nested_plan()
        for change in (dict(type_id=15), dict(implementation=10), dict(execution_inferred=True)):
            with patch.dict(self.items[0]['initializer_callback'], change), self.assertRaises(ValueError):
                self.prepare_nested()
        self.selection['selected_methods']['101']['code_sha256'] = '0'*64
        with self.assertRaises(ValueError):
            self.prepare_nested()

    def test_nonzero_site_rejects_changed_opcode_constant_or_offset(self):
        self.set_prefix()
        for change in (dict(pc=0), dict(next=5), dict(opcode=184), dict(operand=dict(Constant=8))):
            with self.subTest(change=change), patch.dict(self.items[0]['operation'], change):
                self.assertRaises(ValueError, self.prepare)
        with patch.dict(self.dispatch['sites'][0], PC=0, end_PC=5):
            self.assertRaises(ValueError, self.prepare)
        # Even a consistent set of edited metadata must match the class file.
        self.items[0]['operation'].update(pc=3, next=8)
        self.records[1]['contract']['source_instruction']['pc'] = 3
        self.dispatch['sites'][1].update(PC=3, end_PC=8)
        self.assertRaises(ValueError, self.prepare)

    def test_final_singleton_factory_has_one_receiver(self):
        self.set_prefix()
        del self.items[1]
        del self.records[0]
        self.dispatch.update(receivers=[21], targets=K._targets(self.records[0]), sites=self.dispatch['sites'][1:])
        self.dispatch['tables'][0].update(new_rows=5, appended=[dict(receiver=21, target=45)])
        trace, = self.prepare()['traces']
        self.assertEqual((trace['UID'], trace['sites'][0]['PC']), (11, 6))
        self.code['exports'] = self.code['exports'][10:]
        self.storage['exports'] = ['bank', 'boom_lambda_failure_root21']
        self.traces = self.traces[3:]
        self.namespace.update(type_capacity=21, method_capacity=43)
        updated, code, _ = self.install()
        self.assertIn('boom_batch_call_0_7_186', updated['unprovided_diagnostic_symbols'])
        self.assertNotIn('boom_batch_call_1_7_186', code)

    def test_single_atomic_retirement_preserves_other_symbols(self):
        before = deepcopy(self.selection)
        updated, text, inverse = self.install()
        self.assertEqual(self.selection, before)
        self.assertEqual(text, stub('boom_m8', 50))
        self.assertEqual(updated['unprovided_diagnostic_symbols'], ['boom_m8'])
        self.assertEqual(M.RETIRE.restore(text, inverse), self.text)
        self.assertEqual([r['row'] for r in inverse['retired']], [1, 2])

    def test_changed_seed_and_incomplete_group(self):
        with patch.dict(self.request, retained_implementation_ids=[30]):
            self.assertRaises(ValueError, self.install)
        with patch.dict(self.stop, class_failure_locations={1: {}, '1': {}}):
            self.assertRaises(ValueError, self.install)
        self.assertRaises(ValueError, self.install, dict(self.batch, factories=self.items[:1]))
        self.records[1] = self.records[0]
        self.assertRaises(ValueError, self.install)

    def test_missing_trace_failure_cell_or_import_rejects_entire_group(self):
        for seq in (self.code['imports'], self.code['exports'], self.traces, self.storage['exports']):
            value = seq.pop()
            self.assertRaises(ValueError, self.install)
            seq.append(value)
        self.code['imports'].append('boom_m31_body')
        self.assertRaises(ValueError, self.install)

    def test_method_slot_and_diagnostic_must_match(self):
        with patch.dict(self.namespace, method_capacity=41):
            self.assertRaises(ValueError, self.install)
        self.text = self.text.replace('boom_diagnostic_row1', 'boom_diagnostic_row3')
        self.assertRaises(ValueError, self.install)

    def test_factory_binding_is_independent_of_discovery_order(self):
        plan = self.prepare()
        self.assertEqual(plan['observed_label'], 'boom_batch_call_1_7_186')
        self.assertEqual([r['UID'] for r in plan['traces']], [10, 11])
        self.assertTrue({'boom_m31_body', 'boom_m10_body', 'boom_m43', 'boom_t8'} <= set(plan['symbols']))
        self.assertFalse(plan['execution_inferred'])

    def verify_shared(self, pair, *, swapped=False):
        plan = self.prepare()
        image = SimpleNamespace(frames=[], frame_starts=set())
        edges = [dict(caller=uid, callee=callee, call_RVA=uid*8) for uid, callee in self.dispatch['targets']]
        report = dict(edges=edges, calls=self.dispatch['sites'], receiver_rows=self.dispatch['tables'][0]['appended'])
        seen = []

        def check(exe, symbols, record, blob, types, *, coff_pair):
            self.assertIs(coff_pair, pair)
            self.assertIs(types, self.bindings[str(record['type_id'])])
            seen.append(record['type_id'])
            uid = record['methods'][2]['id']
            if swapped:
                uid = 45 if uid == 42 else 42
            return dict(method=uid, constructor=record['contract']['implementation_member']['method'],
                        constructor_call_RVA=uid*8)

        if swapped:
            # Both factories can legitimately use the same constructor. Their SAMs must stay distinct.
            self.records[1]['contract']['implementation_member']['method'] = 30
            edges[-1]['callee'] = 'boom_m30'
        with patch.object(K.STEPS, 'verify', side_effect=lambda *args: args[-1]), \
                patch.object(K.CALLBACK, 'verify', return_value=report), \
                patch.object(K.ENTRY, 'instance_entry', return_value={}), \
                patch.object(K.ABI, 'verify', side_effect=check):
            result = K.verify_initializers(image, dict.fromkeys(plan['symbols']), plan, {10: '', 11: ''},
                None, self.records, lambda r: r['contract']['host']['name'].encode(),
                self.bindings, self.dispatch, coff_pair=pair)
        return seen, result

    def test_shared_objects_checked_for_each_receiver(self):
        seen, result = self.verify_shared((object(), object()))
        self.assertEqual(seen, [20, 21])
        self.assertEqual([c['constructor_abi']['method'] for c in result['constructors']], [42, 45])
        self.assertFalse(result['execution_inferred'])

    def test_shared_objects_require_two_independent_inputs(self):
        first = object()
        for pair in ((), (first,), (first, first)):
            with self.subTest(count=len(pair)), self.assertRaisesRegex(ValueError, 'two independent'):
                self.verify_shared(pair)

    def test_shared_objects_reject_swapped_sams_even_for_one_target(self):
        with self.assertRaisesRegex(ValueError, 'Initializer target'):
            self.verify_shared((object(), object()), swapped=True)

    def test_swapped_entries_and_missing_receiver(self):
        self.dispatch['targets'][2][1] = 'boom_m31'
        self.assertRaises(ValueError, self.prepare)
        self.dispatch['targets'][2][1] = 'boom_m30'
        with patch.dict(self.dispatch['sites'][1], factory=41):
            self.assertRaises(ValueError, self.prepare)
        self.dispatch['tables'][0]['appended'].pop()
        self.assertRaises(ValueError, self.prepare)

    def test_reject_fictitious_observation_and_stale_code(self):
        with patch.dict(self.items[1], observed=True):
            self.assertRaises(ValueError, self.prepare)
        self.body = self.body[:-1] + b'\0'
        self.assertRaises(ValueError, self.prepare)
