"""Entry report, factory identity, companion selection and dependency tests."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'lambda_entry', Path(__file__).resolve().parents[1] / 'scripts/original-entry-lambda-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def stub(row, cp):
    label = f'boom_batch_call_0_{cp}_186'
    return (f'boom_diagnostic_row{row} DWORD {row},3,0,10,{cp},186\n'
            f' QWORD OFFSET boom_diagnostic_label{row},OFFSET boom_diagnostic_source{row},0\n'
            f'PUBLIC {label}\n{label} PROC\n lea rdx,boom_diagnostic_row{row}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{label} ENDP\n')


class LambdaEntry(unittest.TestCase):
    def setUp(self):
        self.classes = [dict(id=0, name='p/Host', access=1, method_ids=[10, 11],
                             origin=dict(loader='vanilla-application', sha256='a' * 64))]
        self.code = b'\xba\x00\x08\x00\x00\x57\xba\x00\x09\x00\x00\x57\xb1'
        self.impl = b'\x2a\xb0'
        self.methods = [dict(name='run', descriptor='()V', access=9),
                        dict(name='identity', descriptor='(Ljava/lang/Object;)Ljava/lang/Object;', access=10)]
        self.symbol = dict(name='apply', descriptor='()Lp/Function;', bootstrap=dict(name='metafactory'),
                           arguments=[1, 2, 3])
        self.peer_kind = 6
        self.peer_interface = False
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={})
        self.select_caller()
        self.report = bytearray(576)
        struct.pack_into('<2I', self.report, 0, 0x52454d56, 14)
        struct.pack_into('<6I', self.report, 12, 0xb001, 6, 10, 0, 2, 55)
        struct.pack_into('<I', self.report, 312, 55)
        self.obs = dict(verified=True, natural_termination=True, timed_out=False, process_exit=86,
                        main_source_row=55, first_diagnostic_row=55, context_row_drops=0, Main_stages=[1, 1, 0],
                        actual_build='image', actual_PE='linked', execution='run',
                        original_Context=dict(kind=0xb001, UID=10, PC=6, depth=0))
        self.text = stub(54, 8) + stub(55, 9)
        # The static inventory has its own classfile tests. Keep the report and Code walker real here.
        checker = SimpleNamespace(C=M.STATIC.C, F=M.STATIC.F, site=self.site,
                                  verify_contract=lambda sources, contract: True,
                                  instructions=lambda contract: [contract['source_instruction']])
        for mock in (patch.object(M, 'STATIC', checker), patch.object(M.Q.V.I, '_cache', return_value={})):
            mock.start()
            self.addCleanup(mock.stop)

    def select_caller(self):
        self.selection['selected_methods']['10'] = dict(class_id=0, name='run', descriptor='()V',
            code_sha256=sha256(self.code).hexdigest(), source_sha256='a' * 64)

    def raw(self, cls):
        return SimpleNamespace(name=cls['name'], access=1, methods=self.methods,
                               symbol=lambda cp: dict(InvokeDynamic=self.symbol),
                               cp=[None, (16, 0), (15, (self.peer_kind, 4)), (16, 0), (10, 0)],
                               member=lambda i: dict(interface=self.peer_interface, name='identity'),
                               code=lambda method: dict(bytes=self.code if method['name'] == 'run' else self.impl))

    def lookup(self, loader, name):
        return self.classes[0] if (loader, name) == ('vanilla-application', 'p/Host') else None

    def site(self, sources, host, cp):
        return dict(binding_label=f'boom_batch_call_0_{cp}_186', constant=cp, sam_name='apply',
                    factory_descriptor='()Lp/Function;', bootstrap=dict(name='metafactory'),
                    source_instruction=dict(method=10, pc={8: 0, 9: 6}[cp], name='run', descriptor='()V',
                                            code_sha256=sha256(self.code).hexdigest()),
                    implementation_member=dict(method=11, class_id=0, class_sha256=host['origin']['sha256'],
                                               code_sha256=sha256(self.impl).hexdigest()))

    def resolve(self):
        return M.resolve(self.report, self.obs, 'receipt', dict(role='remaining-original-diagnostics'),
                         self.text, self, self.selection)

    def test_observed_site_first_and_shared_implementation_once(self):
        before = deepcopy(self.selection)
        stop = self.resolve()
        self.assertIsNone(stop['target'])
        self.assertFalse(stop['next_is_original_Java_Code_gap'])
        self.assertEqual([(r['contract']['constant'], r['observed']) for r in stop['factories']],
                         [(9, True), (8, False)])
        batch = M.prepare(self, self.selection, stop)
        self.assertEqual(batch['implementation_ids'], [11])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11])
        self.assertFalse(batch['execution_inferred'] or batch['factories_installed'] or batch['compiled'])
        self.assertEqual(self.selection, before)

    def compile(self, stop, batch):
        return M.compile_batch(stop, batch, report=self.report, observation=self.obs, receipt='receipt',
                               owner=dict(role='remaining-original-diagnostics'), assembly=self.text,
                               sources=self, selection=self.selection, workers=1)

    def test_compiler_uses_implementation_once_and_does_not_claim_execution(self):
        stop = self.resolve()
        batch = M.prepare(self, self.selection, stop)
        with patch.object(M.D.REPLAY, '_compile_rows', return_value={'candidate': 'unlinked'}) as emit:
            result = self.compile(dict(stop, corroboration={}), dict(batch, inputs=[]))
        emit.assert_called_once_with(batch['compiler_requests'], workers=1)
        self.assertEqual(result['implementation_ids'], [11])
        self.assertFalse(result['implementation_observed'] or result['factories_installed']
                         or result['dispatch_emitted'])
        self.assertEqual(result['candidate'], 'unlinked')
        self.assertRaises(ValueError, M.D.REPLAY.requests, stop, batch)

    def test_reject_altered_batch_before_compiler_runs(self):
        stop = self.resolve()
        batch = M.prepare(self, self.selection, stop)
        with patch.object(M.D.REPLAY, '_compile_rows') as emit:
            for key, value in [('entry', 'older'), ('actual_PE', 'other'), ('implementation_ids', [10]),
                               ('required_sites', ['new']), ('required_tables', [3]), ('factories_installed', True),
                               ('dispatch_rows_pruned', True), ('compiled', True), ('calls', [{'caller': 11}]),
                               ('original_method_roots', []), ('compiler_requests', [])]:
                with self.subTest(key=key), self.assertRaises(ValueError):
                    self.compile(stop, dict(batch, **{key: value}))
            emit.assert_not_called()

    def test_reject_changed_entry_or_claimed_observation(self):
        stop = self.resolve()
        batch = M.prepare(self, self.selection, stop)
        with patch.object(M.D.REPLAY, '_compile_rows') as emit:
            for key, value in [('actual_execution', 'other-run'), ('implementation_observed', True),
                               ('target', batch['original_method_roots'][0]), ('next_is_original_Java_Code_gap', True),
                               ('factories', stop['factories'][:1])]:
                with self.subTest(key=key), self.assertRaises(ValueError):
                    self.compile(dict(stop, **{key: value}), batch)
            self.text = self.text.replace('55,3,0,10,9', '55,3,0,10,8')
            self.assertRaises(ValueError, self.compile, stop, batch)
            emit.assert_not_called()

    def test_reject_fresh_code_even_if_saved_batch_is_self_consistent(self):
        stop = self.resolve()
        batch = M.prepare(self, self.selection, stop)
        self.impl = b'\x01\xb0'
        with patch.object(M.D.REPLAY, '_compile_rows') as emit:
            self.assertRaises(ValueError, self.compile, stop, batch)
            emit.assert_not_called()

    def test_different_factory_signature_is_not_batched(self):
        self.symbol['descriptor'] = '()Lp/Other;'
        self.assertEqual(len(self.resolve()['factories']), 1)

    def test_primitive_peer_separate_from_boxed_factory_without_relaxing_observed_stop(self):
        first = dict(self.site(self, self.classes[0], 9), rule=M.STATIC.F.BOOLEAN_RULE)
        self.text = stub(55, 9)
        target = dict(name='primitive', descriptor='(Lp/Value;)Z', reference_kind=6, interface=False)
        with patch.object(M.STATIC.C, 'handle', return_value=target), \
                patch.object(M.STATIC, 'site', return_value=first) as site:
            stop = self.resolve()
            self.assertEqual([9], [c['contract']['constant'] for c in stop['factories']])
            site.assert_called_once_with(self, self.classes[0], 9)
            self.text = stub(54, 8)
            with self.assertRaisesRegex(ValueError, 'Missing canonical factory stop'):
                self.resolve()

    def test_virtual_peer_with_same_sam_does_not_block_static_factory(self):
        self.text = stub(55, 9)
        for kind, interface in ((5, False), (9, True)):
            with self.subTest(kind=kind):
                self.peer_kind, self.peer_interface = kind, interface
                stop = self.resolve()
                self.assertEqual([f['contract']['constant'] for f in stop['factories']], [9])
                self.assertEqual(M.prepare(self, self.selection, stop)['implementation_ids'], [11])

    def test_observed_factory_never_skipped(self):
        self.peer_kind = 5
        with patch.object(M.STATIC, 'site', side_effect=ValueError('unsupported observed site')) as site:
            with self.assertRaisesRegex(ValueError, 'unsupported observed site'):
                self.resolve()
            site.assert_called_once_with(self, self.classes[0], 9)

    def private_interface(self, *, selected=False):
        # Keep the original instruction, report, and implementation byte checks real.
        # The private Class parser is tested separately.
        host = self.classes[0]
        host['access'] = 0x601
        self.peer_kind, self.peer_interface = 9, True
        self.methods[1]['access'] = 0x1002
        raw = self.raw(host)
        raw.access = host['access']
        impl = dict(interface=True, owner=host['name'], name='identity',
                    descriptor=self.methods[1]['descriptor'])
        raw.member = lambda i: impl
        contract = self.site(self, host, 9)
        contract['implementation_member'].update(self.methods[1])
        contract.update(rule=M.PRIVATE.RULE, implementation=dict(impl, reference_kind=9),
                        invocation=dict(receiver_source='capture0', virtual_override_selection_required=False))
        if selected:
            self.selection['selected_methods']['11'] = dict(class_id=0, name='identity',
                descriptor=self.methods[1]['descriptor'], source_sha256=host['origin']['sha256'],
                code_sha256=sha256(self.impl).hexdigest())
        for mock in (patch.object(self, 'raw', return_value=raw),
                     patch.object(M.PRIVATE, 'site', return_value=contract),
                     patch.object(M.PRIVATE, 'verify_contract', return_value=True)):
            mock.start()
            self.addCleanup(mock.stop)
        return contract

    def test_private_interface_retains_the_original_method_and_isolates_observed_site(self):
        self.private_interface(selected=True)
        stop = self.resolve()
        self.assertEqual(stop['next_source_kind'], M.PRIVATE_KIND)
        self.assertEqual([x['contract']['constant'] for x in stop['factories']], [9])
        self.assertFalse(stop['implementation_observed'])
        batch = M.prepare(self, self.selection, stop)
        self.assertTrue(batch['factory_only'])
        self.assertEqual(batch['retained_implementation_ids'], [11])
        self.assertEqual(batch['compiler_requests'], [])
        self.assertFalse(batch['factories_installed'])

    def test_missing_private_implementation_still_needs_compilation(self):
        self.private_interface()
        batch = M.prepare(self, self.selection, self.resolve())
        self.assertEqual(batch['implementation_ids'], [11])
        self.assertEqual([row['method_id'] for row in batch['compiler_requests']], [11])
        self.assertFalse(batch['execution_inferred'])

    def test_private_interface_rejects_changed_receiver_and_overridable_target(self):
        plan = self.private_interface()
        for key, value in (('receiver_source', 'sam0'), ('virtual_override_selection_required', True)):
            with self.subTest(key=key), patch.dict(plan['invocation'], {key: value}):
                self.assertRaises(ValueError, self.resolve)
        for key, value in (('access', 1), ('access', 10), ('class_id', 1)):
            with self.subTest(key=key, value=value), patch.dict(plan['implementation_member'], {key: value}):
                self.assertRaises(ValueError, self.resolve)

    def test_private_interface_rechecks_kind_and_implementation_bytes(self):
        self.private_interface()
        stop = self.resolve()
        with patch.dict(stop, next_source_kind=M.STATIC_KIND):
            self.assertRaises(ValueError, M.prepare, self, self.selection, stop)
        self.impl = b'\x01\xb0'
        self.assertRaises(ValueError, M.prepare, self, self.selection, stop)

    def test_changed_virtual_peer_fails_replay(self):
        self.peer_kind = 5
        stop = self.resolve()
        self.peer_kind = 6
        with self.assertRaises(ValueError):
            M.prepare(self, self.selection, stop)

    def test_reject_invalid_peer_handle_and_argument_kinds(self):
        for kind, interface, args in [(5, True, [1, 2, 3]), (9, False, [1, 2, 3]),
                                      (5, False, [1, 3, 2]), (5, False, [1, 9, 3]),
                                      (5, False, [1, 2])]:
            with self.subTest(kind=kind, args=args), self.assertRaises(ValueError):
                self.peer_kind, self.peer_interface = kind, interface
                self.symbol['arguments'] = args
                self.resolve()

    def test_changed_diagnostic_is_rejected(self):
        original = self.text
        for text in (original + stub(56, 9), original.replace('55,3,0,10,9', '55,3,0,10,8'),
                     original.replace('source55,0', 'source54,0'), original.replace('55,3,0', '55,1,0'),
                     original.replace('55,3,0,10', '55,3,0,11'), stub(54, 8)):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.text = text
                self.resolve()

    def test_report_cannot_name_another_site_or_thread(self):
        for first, main in ((54, 54), (55, 54)):
            struct.pack_into('<I', self.report, 32, first)
            struct.pack_into('<I', self.report, 312, main)
            self.obs.update(first_diagnostic_row=first, main_source_row=main)
            with self.assertRaises(ValueError):
                self.resolve()

    def test_reject_nonzero_reserved_bytes(self):
        self.code = self.code[:9] + b'\x00\x01' + self.code[11:]
        self.select_caller()
        with self.assertRaises(ValueError):
            self.resolve()

    def test_context_must_point_to_the_original_invocation(self):
        struct.pack_into('<I', self.report, 16, 5)
        self.obs['original_Context']['PC'] = 5
        with self.assertRaises(ValueError):
            self.resolve()

    def test_replay_rejects_changed_implementation_or_missing_companion(self):
        stop = self.resolve()
        for field in ('implementation', 'companion', 'observed', 'diagnostic'):
            item = deepcopy(stop)
            if field == 'implementation':
                item['factories'][0]['contract']['implementation_member']['method'] = 12
            elif field == 'companion':
                item['factories'].pop()
            elif field == 'observed':
                item['factories'][1]['observed'] = True
            else:
                item['factories'][1]['diagnostic']['DWORDs'][-2] = 9
            with self.subTest(field=field), self.assertRaises(ValueError):
                M.prepare(self, self.selection, item)

    def test_reject_pruned_dispatch_and_empty_budget(self):
        stop = self.resolve()
        with self.assertRaises(ValueError):
            M.prepare(self, self.selection, stop, max_methods=0)
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            M.prepare(self, self.selection, stop)

    def inherited_plan(self, *, access=17, stale=False, missing=False, parent='p/Base', retained=False,
                       corrupt_table=False, pending=False, compiled=True, parent_targets=(), repeat=False,
                       max_methods=512, parameter=None, on_methods=None, base_loader=None):
        from original_entry_dispatch_batch import ClassFile

        self.impl = bytes.fromhex('2ab6000159b6000257b60002b0' if repeat else '2ab60001b60002b0')
        if parameter:
            self.methods[1]['descriptor'] = f'(L{parameter};)Ljava/lang/Object;'
            self.impl = bytes.fromhex('2ab60002b0')
        first = ClassFile('p/Box', 1, [(12, 'get', '()Lp/Value;', 1, '01b0')])
        child = ClassFile('p/Value', 2, [])
        child.parent = parent
        base = ClassFile('p/Base', 3, [(13, 'read', '()Ljava/lang/Object;', access, '01b0')])
        base.parent = None
        if base_loader:
            base.cls['origin']['loader'] = base_loader
        override = ClassFile('p/Other', 4, [(14, 'read', '()Ljava/lang/Object;', 1, '01b0')])
        override.parent = child.name
        other = {f.name: f for f in [first, child, base, override]}
        self.classes = self.classes[:1] + [f.cls for f in other.values()]
        host = self.raw(self.classes[0])
        host.member = {4: host.member(4),
                       1: dict(owner=first.name, name='get', descriptor='()Lp/Value;', interface=False),
                       2: dict(owner=child.name, name='read', descriptor='()Ljava/lang/Object;',
                               interface=False)}.__getitem__
        label = 'boom_batch_call_0_1_182'
        site = dict(label=label, caller_class=0, caller_methods=[11], class_sha256='a' * 64,
                    constant=1, opcode=182, descriptor='()Lp/Value;', resolved_method=12, diagnostic=None,
                    dispatch=dict(symbolic_owner=1, resolved_owner=1, resolved_index=0, interface=False), table=8)
        table = dict(id=8, interface=False, rows=[dict(receiver=1, target=12, error=0)],
                     resolved_method=12, diagnostic=None, array_target=None)
        self.selection.update(selected_dispatch_sites={}, selected_dispatch_tables={})
        if retained:
            self.selection['selected_dispatch_tables']['8'] = deepcopy(table)
        if corrupt_table:
            table['resolved_method'] = 13
        if compiled:
            self.selection['selected_methods']['12'] = first.selection(0)
        self.selection['unprovided_diagnostic_symbols'] = ['boom_m12'] if pending else []
        if not missing:
            self.selection['selected_methods']['13'] = base.selection(0)
        if stale:
            self.selection['selected_methods']['13']['code_sha256'] = 'not-current'
        sites, tables = {label: site}, {8: table}
        if parent_targets:
            inherited = 'boom_batch_call_0_2_182'
            sites[inherited] = dict(site, label=inherited, constant=2, table=9, resolved_method=13,
                                    descriptor='()Ljava/lang/Object;',
                                    dispatch=dict(symbolic_owner=2, resolved_owner=3, receiver_constraint=2,
                                                  resolved_index=0, interface=False))
            rows = [dict(receiver=receiver, target=target, error=14 if target is None else 0)
                    for receiver, target in parent_targets]
            tables[9] = dict(table, id=9, resolved_method=13, rows=rows)
            self.selection['selected_dispatch_tables']['9'] = deepcopy(tables[9])
            self.selection['unprovided_diagnostic_symbols'].extend(
                f'boom_m{target}' for target in sorted({n for _, n in parent_targets if n is not None})
                if str(target) not in self.selection['selected_methods'])
        cache = SimpleNamespace(site=sites.__getitem__, table=tables.__getitem__)
        def lookup(loader, name):
            if name == 'p/Host':
                return self.classes[0]
            return other[name].cls if name in other else None
        with patch.object(self, 'lookup', lookup), \
                patch.object(self, 'raw', lambda c: host if c['id'] == 0 else other[c['name']]), \
                patch.object(M.Q.V.I, '_cache', return_value=cache):
            return M.prepare(self, self.selection, self.resolve(), max_methods=max_methods, on_methods=on_methods)

    def test_repeated_inherited_calls_schedule_one_body_and_keep_the_table(self):
        batch = self.inherited_plan(access=1, missing=True, repeat=True, parent_targets=[(2, 13), (3, 13)])
        self.assertEqual(batch['additional_virtual_ids'], [13])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11, 13])
        rows = [r for r in batch['dispatch_sources'] if r['table'] == 9]
        self.assertEqual([(r['PC'], r['UID'], r['receivers'], r['status']) for r in rows],
                         [(5, 13, [2, 3], 'request'), (9, 13, [2, 3], 'request')])
        self.assertNotIn(9, batch['required_tables'])
        self.assertEqual(self.selection['unprovided_diagnostic_symbols'], ['boom_m13'])
        self.assertFalse(batch['execution_inferred'] or batch['dispatch_emitted'])

    def test_already_selected_inherited_body_stays_selected(self):
        batch = self.inherited_plan(access=1, parent_targets=[(2, 13)])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual(batch['dispatch_sources'][-1]['status'], 'selected')

    def test_multiple_overrides_keep_their_existing_diagnostics(self):
        batch = self.inherited_plan(access=1, missing=True, parent_targets=[(2, 13), (4, 14)])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual([(r['UID'], r['status']) for r in batch['dispatch_sources'] if r['table'] == 9],
                         [(13, 'retained'), (14, 'retained')])

    def test_typed_parameter_requests_inherited_body_and_keeps_overrides(self):
        batch = self.inherited_plan(access=1, missing=True, parameter='p/Value',
                                    parent_targets=[(2, 13), (4, 14)])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11, 13])
        self.assertEqual(batch['additional_virtual_ids'], [13])
        self.assertEqual([(r['UID'], r['receivers'], r['status']) for r in batch['dispatch_sources']],
                         [(13, [2], 'request'), (14, [4], 'retained')])
        self.assertEqual(batch['required_sites'], ['boom_batch_call_0_2_182'])
        self.assertEqual(batch['required_tables'], [])
        self.assertEqual(self.selection['unprovided_diagnostic_symbols'], ['boom_m13', 'boom_m14'])
        self.assertFalse(batch['dispatch_rows_pruned'] or batch['dispatch_emitted'] or batch['execution_inferred'])

    def test_inherited_parameter_must_match_the_class_exactly(self):
        for name in ('p/ValueExtra', 'p/Base', 'java/lang/Object'):
            with self.subTest(parameter=name):
                batch = self.inherited_plan(access=1, missing=True, parameter=name,
                                            parent_targets=[(2, 13), (4, 14)])
                self.assertEqual(batch['additional_virtual_ids'], [])
                self.assertEqual([r['status'] for r in batch['dispatch_sources']], ['retained', 'retained'])

    def test_parameter_hint_cannot_replace_a_missing_receiver_row(self):
        batch = self.inherited_plan(access=1, missing=True, parameter='p/Value',
                                    parent_targets=[(3, 13), (4, 14)])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual(batch['dispatch_sources'][0]['status'], 'retained')

    def test_parameter_hint_keeps_inherited_error_and_selected_rows(self):
        batch = self.inherited_plan(access=1, missing=True, parameter='p/Value',
                                    parent_targets=[(2, 13), (3, None), (4, 14)])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual(batch['virtual_sites'][0]['error_rows'], [dict(receiver=3, target=None, error=14)])
        batch = self.inherited_plan(access=1, parameter='p/Value', parent_targets=[(2, 13), (4, 14)])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual([r['status'] for r in batch['dispatch_sources']], ['selected', 'retained'])

    def test_parameter_dependency_obeys_compiler_budget(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete implementation dependency batch'):
            self.inherited_plan(access=1, missing=True, parameter='p/Value',
                                parent_targets=[(2, 13), (4, 14)], max_methods=1)

    def test_single_override_is_not_the_inherited_declaration(self):
        batch = self.inherited_plan(access=1, missing=True, parent_targets=[(4, 14)])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual(batch['dispatch_sources'][-1]['status'], 'retained')

    def test_error_receiver_prevents_inherited_promotion(self):
        batch = self.inherited_plan(access=1, missing=True, parent_targets=[(2, 13), (4, None)])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual(batch['virtual_sites'][-1]['error_rows'], [dict(receiver=4, target=None, error=14)])

    def test_inherited_target_counts_against_batch_limit(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete implementation dependency batch'):
            self.inherited_plan(access=1, missing=True, parent_targets=[(2, 13)], max_methods=1)

    def test_new_table_and_inherited_final_in_one_factory(self):
        batch = self.inherited_plan()
        self.assertEqual(batch['required_sites'], ['boom_batch_call_0_1_182'])
        self.assertEqual(batch['required_tables'], [8])
        self.assertEqual([x['kind'] for x in batch['calls']], ['virtual-dispatch', 'selected'])
        self.assertEqual(batch['calls'][1]['target'], 13)
        self.assertTrue(batch['calls'][1]['inherited_final'])
        final, = batch['inherited_final_calls']
        self.assertEqual((final['PC'], final['end_PC'], final['symbolic_owner'], final['resolved_owner'],
                          final['label']), (4, 7, 2, 3, 'boom_m13'))
        self.assertFalse(batch['dispatch_emitted'] or batch['factories_installed'])

    def test_new_site_can_use_existing_table(self):
        batch = self.inherited_plan(retained=True)
        self.assertEqual(batch['required_tables'], [])
        self.assertEqual(batch['required_sites'], ['boom_batch_call_0_1_182'])
        self.assertEqual(batch['dispatch_sources'][0]['receivers'], [1])

    def test_existing_virtual_receiver_can_keep_its_installed_diagnostic(self):
        batch = self.inherited_plan(retained=True, pending=True, compiled=False)
        self.assertEqual(batch['implementation_ids'], [11])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual(batch['required_tables'], [])
        self.assertEqual([(x['UID'], x['status'], x['receivers']) for x in batch['dispatch_sources']],
                         [(12, 'retained', [1])])
        self.assertFalse(batch['dispatch_rows_pruned'] or batch['execution_inferred'])
        self.assertEqual(self.selection['unprovided_diagnostic_symbols'], ['boom_m12'])

    def test_missing_receiver_needs_both_table_and_diagnostic_for_reuse(self):
        for installed, pending in ((False, True), (True, False), (False, False)):
            with self.subTest(installed=installed, pending=pending):
                batch = self.inherited_plan(retained=installed, pending=pending, compiled=False)
                self.assertEqual(batch['additional_virtual_ids'], [12])
                self.assertEqual(batch['dispatch_sources'][0]['status'], 'request')
                self.assertEqual(batch['required_tables'], [] if installed else [8])

    def test_pending_label_cannot_hide_mismatched_installed_table(self):
        with self.assertRaises(ValueError):
            self.inherited_plan(retained=True, pending=True, compiled=False, corrupt_table=True)

    def test_changed_inherited_final_is_rejected(self):
        with self.assertRaises(ValueError):
            self.inherited_plan(stale=True)

    def test_discovery_requests_missing_final_once_for_two_calls(self):
        batch = self.inherited_plan(missing=True, repeat=True)
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11, 13])
        self.assertEqual(batch['additional_virtual_ids'], [13])
        self.assertEqual([(r['PC'], r['resolved_method'], r['requires_code'])
                          for r in batch['inherited_final_calls']], [(5, 13, True), (9, 13, True)])
        self.assertEqual([r['kind'] for r in batch['calls']],
                         ['virtual-dispatch', 'original-code', 'original-code'])
        self.assertEqual(batch['required_tables'], [8])
        self.assertFalse(batch['dispatch_rows_pruned'] or batch['factories_installed'])

    def test_discovery_stages_each_method_once_without_exposing_the_plan(self):
        layers = []

        def stage(rows):
            layers.append([dict(row) for row in rows])
            rows[0]['code_sha256'] = '0' * 64
            rows.clear()

        batch = self.inherited_plan(missing=True, repeat=True, on_methods=stage)
        self.assertEqual([[r['method_id'] for r in layer] for layer in layers], [[11], [13]])
        self.assertEqual(layers[0] + layers[1], batch['compiler_requests'])

    def test_discovery_staged_code_survives_incomplete_plan_without_admission(self):
        staged = []
        with self.assertRaises(ValueError):
            self.inherited_plan(missing=True, repeat=True, max_methods=1, on_methods=staged.extend)
        self.assertEqual([r['method_id'] for r in staged], [11])
        self.assertEqual(set(staged[0]), {'class_id', 'method_id', 'name', 'descriptor',
                                        'class_sha256', 'code_sha256'})

    def test_discovery_charges_missing_final_to_the_common_limit(self):
        with self.assertRaises(ValueError):
            self.inherited_plan(missing=True, max_methods=1)

    def test_resolution_walk_inherited_final_compares_defining_loader_and_package(self):
        # ClassFile uses the bootstrap loader. Match it for the positive case.
        self.classes[0]['origin']['loader'] = 'bootstrap'
        for access in (0x10, 0x14):
            with self.subTest(access=access):
                plan = self.inherited_plan(access=access, repeat=True)
                self.assertEqual([f['resolved_access'] for f in plan['inherited_final_calls']], [access] * 2)
                self.assertEqual([f['package_path'] for f in plan['inherited_final_calls']], [[2, 3]] * 2)
                self.assertRaises(ValueError, self.inherited_plan, access=access, base_loader='platform')

    def test_no_static_private_or_synchronized_final_substitution(self):
        for access in (25, 18, 0x34):
            with self.subTest(access=access), self.assertRaises(ValueError):
                self.inherited_plan(access=access)

    def test_inheritance_cycle_and_wrong_table(self):
        self.assertRaises(ValueError, self.inherited_plan, parent='p/Value')
        self.assertRaises(ValueError, self.inherited_plan, corrupt_table=True)


class InterfaceIntCallback(unittest.TestCase):
    def setUp(self):
        self.host = dict(name='p/Callbacks', access=0x601)
        self.symbol = dict(name='applyAsInt', descriptor='(I)Ljava/util/function/ToIntFunction;',
                           bootstrap=dict(owner=M.STATIC.C.BOOTSTRAP), arguments=[1, 2, 3])
        self.handle = dict(owner=self.host['name'], interface=True,
                           descriptor='(ILp/State;)I')
        self.raw = SimpleNamespace(cp=[None, (16, 0), (15, (6, 4)), (16, 0), (11, 0)],
                                   member=lambda index: dict(self.handle))

    def route(self):
        with patch.object(M.STATIC.C, 'method_type', return_value='(Ljava/lang/Object;)I'):
            return M.primitive_callback(self, self.host, self.raw, 7, self.symbol)

    def test_static_interface_factory_replays_source_and_contract(self):
        plan = object()
        with patch.object(M.PRIMITIVE, 'site', return_value=plan) as site, \
                patch.object(M.PRIMITIVE, 'verify_contract') as verify, \
                patch.object(M.PRIMITIVE, 'exact_callback', return_value=True):
            self.assertIs(self.route(), plan)
        site.assert_called_once_with(self, self.host, 7)
        verify.assert_called_once_with(self, plan)

    def test_reject_other_interface_and_nonstatic_handle(self):
        with patch.object(M.PRIMITIVE, 'site') as site:
            self.handle['owner'] = 'p/Other'
            self.assertIsNone(self.route())
            self.handle['owner'] = self.host['name']
            self.host['access'] = 1
            self.assertIsNone(self.route())
            self.host['access'] = 0x601
            self.raw.cp[2] = (15, (9, 4))
            self.assertIsNone(self.route())
            site.assert_not_called()


class StreamArrayCompanion(unittest.TestCase):
    def setUp(self):
        from original_array_int_function import ARRAY, ELEMENT, array_factory, object_mapper

        self.host = dict(id=0, name='example/Host', access=1, method_ids=[10], origin={})
        self.sources = SimpleNamespace(classes=[self.host])
        self.mapper = object_mapper([ELEMENT])[0][0]['contract']
        self.factory = array_factory()[0][0]['contract']
        self.code = (b'\xba\x00\x08\0\0\xb9\x00\x0a\x02\0'
                     b'\xba\x00\x09\0\0\xb9\x00\x0b\x02\0\xb0')
        self.selection = dict(selected_methods={'10': dict(class_id=0)},
                              unprovided_diagnostic_symbols=['boom_batch_call_0_9_186'])
        self.members = {
            10: dict(interface=True, owner='java/util/stream/IntStream', name='mapToObj',
                     descriptor='(Ljava/util/function/IntFunction;)Ljava/util/stream/Stream;'),
            11: dict(interface=True, owner='java/util/stream/Stream', name='toArray',
                     descriptor='(Ljava/util/function/IntFunction;)[Ljava/lang/Object;')}
        self.contracts = {8: self.mapper, 9: self.factory}
        self.symbols = {}
        for cp, plan in self.contracts.items():
            plan.update(constant=cp, bootstrap=dict(name='metafactory'), binding_label=f'boom_batch_call_0_{cp}_186')
            self.symbols[cp] = dict(InvokeDynamic=dict(name='apply', descriptor=plan['factory_descriptor'],
                                                      bootstrap=plan['bootstrap'], arguments=[1, 2, 3]))
        self.types = {1: '(I)Ljava/lang/Object;', 3: '(I)' + ARRAY}
        self.handle = dict(self.factory['implementation'], interface=False)

    def calls(self, pc=0):
        raw = SimpleNamespace(symbol=self.symbols.__getitem__, member=self.members.__getitem__,
                              cp=[None, (16, 0), (15, (6, 4)), (16, 0)])
        caller = dict(name='array', descriptor='()V', Code_SHA256=sha256(self.code).hexdigest())
        for cp, plan in self.contracts.items():
            plan['source_instruction'] = dict(method=10, pc=(cp - 8) * 10, name='array',
                                              descriptor='()V', code_sha256=caller['Code_SHA256'])
        with patch.object(M.D.CODE, '_method', return_value=(caller, raw, dict(bytes=self.code))), \
                patch.object(M.STATIC.C, 'handle', return_value=self.handle), \
                patch.object(M.STATIC.C, 'method_type', side_effect=lambda _, i: self.types[i]), \
                patch.object(M.STATIC, 'site', side_effect=lambda _, host, cp: self.contracts[cp]), \
                patch.object(M.STATIC, 'verify_contract', return_value=True), \
                patch.object(M.STATIC, 'instructions', side_effect=lambda p: [p['source_instruction']]):
            _, calls = M._calls(self.sources, self.selection, 10, pc)
        return [(c['contract']['constant'], c['observed']) for c in calls]

    def test_pair_captured_mapper_with_unobserved_array_factory(self):
        self.assertEqual(self.calls(), [(8, True), (9, False)])
        self.assertEqual(self.calls(pc=10), [(9, True)])

    def test_already_installed_factory_is_not_requested(self):
        self.selection['unprovided_diagnostic_symbols'] = []
        self.assertEqual(self.calls(), [(8, True)])

    def test_require_both_stream_calls_and_their_signatures(self):
        for index in (10, 11):
            for key, value in [('name', 'other'), ('descriptor', '()V'), ('owner', 'example/Stream'),
                               ('interface', False)]:
                with self.subTest(index=index, key=key), patch.dict(self.members[index], {key: value}):
                    self.assertEqual(self.calls(), [(8, True)])

    def test_skip_incompatible_metafactory_types_and_handles(self):
        for data in ({'reference_kind': 5}, {'interface': True}, {'descriptor': '(I)[Ljava/lang/String;'}):
            with self.subTest(data=data), patch.dict(self.handle, data):
                self.assertEqual(self.calls(), [(8, True)])
        for key in (1, 3):
            with patch.dict(self.types, {key: '(I)I'}):
                self.assertEqual(self.calls(), [(8, True)])

    def test_reject_different_verified_factory_contract(self):
        self.factory['implementation_result'] = '[Ljava/lang/String;'
        with self.assertRaisesRegex(ValueError, 'Array factory'):
            self.calls()


class NestedPredicates(unittest.TestCase):
    """Keep the original instruction, Code and entry walkers active across three lambdas."""

    def setUp(self):
        self.host = dict(id=0, name='p/Host', access=1, method_ids=[10, 11, 12, 13],
                         origin=dict(loader='vanilla-application', sha256='a' * 64))
        self.classes = [self.host]
        self.bodies = [bytes.fromhex(hexcode) for hexcode in (
            '01ba0009000057b1', '1bba000a00005704ac', '1bba000b00005704ac', '03ac')]
        self.methods = [dict(name='run', descriptor='()V', access=9)]
        self.plans, self.symbols = {}, {}
        for i, capture in enumerate(('Ljava/lang/Object;', 'I', 'I')):
            cp, label = i + 9, 'run' + str(i)
            sam, desc = '(III)Z', '(' + capture + 'III)Z'
            self.methods.append(dict(name=label, descriptor=desc, access=0x100a))
            handle = dict(owner='p/Host', reference_kind=6, name=label, descriptor=desc, interface=False)
            impl = dict(handle, method=11+i, class_id=0, access=0x100a, class_sha256='a' * 64,
                        code_sha256=sha256(self.bodies[i+1]).hexdigest())
            source = dict(method=10+i, pc=1, name=self.methods[i]['name'], descriptor=self.methods[i]['descriptor'],
                          code_sha256=sha256(self.bodies[i]).hexdigest())
            bootstrap = dict(owner=M.STATIC.C.BOOTSTRAP, name='metafactory')
            factory = '(' + capture + ')Lp/Check;'
            self.symbols[cp] = dict(name='test', descriptor=factory, bootstrap=bootstrap, arguments=[1, 2, 1])
            self.plans[cp] = dict(rule=M.PRIMITIVE.E.RULE, primitive_type_adaptation='exact_descriptor_identity_only',
                sam_arguments=['I'] * 3, instantiated_arguments=['I'] * 3, sam_result='Z', instantiated_result='Z',
                implementation_result='Z', implementation_arguments=[capture] + ['I'] * 3,
                captures=[capture], capture_layout=M.PRIMITIVE.E.capture_layout([capture]),
                sam_descriptor=sam, instantiated_descriptor=sam, sam_name='test', factory_descriptor=factory,
                interface=dict(class_id=1, name='p/Check'), bootstrap=bootstrap, source_instruction=source,
                implementation=handle, implementation_member=impl, constant=cp, binding_label=f'boom_batch_call_0_{cp}_186',
                ordinary_target=dict(class_sha256='a' * 64, CallerSensitive=False, signature_polymorphic=False))
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={'10': self.selected(0)})
        self.report = bytearray(576)
        struct.pack_into('<2I', self.report, 0, 0x52454d56, 14)
        struct.pack_into('<6I', self.report, 12, 0xb001, 1, 10, 0, 2, 55)
        struct.pack_into('<I', self.report, 312, 55)
        self.obs = dict(verified=True, natural_termination=True, timed_out=False, process_exit=86,
                        main_source_row=55, first_diagnostic_row=55, context_row_drops=0, Main_stages=[1, 1, 0],
                        actual_build='image', actual_PE='linked', execution='run',
                        original_Context=dict(kind=0xb001, UID=10, PC=1, depth=0))
        # Only the source parser is substituted. Descriptor, capture layout, method and PC checks still run.
        for p in (patch.object(M.Q.V.I, '_cache', return_value={}),
                  patch.object(M.PRIMITIVE, 'site', side_effect=lambda _, host, cp: deepcopy(self.plans[cp])),
                  patch.object(M.PRIMITIVE, 'verify_contract', return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def selected(self, index):
        m = self.methods[index]
        return dict(class_id=0, name=m['name'], descriptor=m['descriptor'],
                    source_sha256='a' * 64, code_sha256=sha256(self.bodies[index]).hexdigest())

    def raw(self, cls):
        return SimpleNamespace(name=cls['name'], access=1, methods=self.methods,
                               symbol=lambda cp: dict(InvokeDynamic=self.symbols[cp]),
                               cp=[None, (16, 3), (15, (6, 4))], text=lambda _: '(III)Z',
                               member=lambda _: dict(interface=False, descriptor='(IIII)Z'),
                               code=lambda m: dict(bytes=self.bodies[self.methods.index(m)]))

    def lookup(self, loader, name):
        return self.host if (loader, name) == ('vanilla-application', 'p/Host') else None

    def resolve(self):
        return M.resolve(self.report, self.obs, 'receipt', dict(role='remaining-original-diagnostics'),
                         stub(55, 9), self, self.selection)

    def prepare(self, limit=3):
        return M.prepare(self, self.selection, self.resolve(), max_methods=limit)

    def test_reference_capture_and_two_nested_scalar_captures(self):
        before = deepcopy(self.selection)
        stop = self.resolve()
        self.assertEqual([f['contract']['constant'] for f in stop['factories']], [9])
        self.assertFalse(stop['implementation_observed'])
        batch = M.prepare(self, self.selection, stop)
        self.assertEqual(batch['implementation_ids'], [11, 12, 13])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11, 12, 13])
        self.assertEqual([(r['caller'], r['contract']['constant'], r['observed']) for r in batch['nested_factories']],
                         [(11, 10, False), (12, 11, False)])
        self.assertFalse(batch['execution_inferred'] or batch['factories_installed'])
        self.assertEqual(self.selection, before)

    def reference_batch(self, *, limit=3, selected=False, mutate=None):
        # The integer callback calls a separate helper, which captures a reference
        # in a Predicate. Both Code walkers use the fixture's real instructions.
        state, arg = 'Lp/State;', 'Lp/Direction;'
        self.bodies[1:3] = [bytes.fromhex('2bb80005ac'), bytes.fromhex('2aba000b00005703ac')]
        self.methods[2].update(descriptor=f'({state})Z')
        for cp, interface, sam, capture, param, result in (
                (9, 'ToIntFunction', 'applyAsInt', 'I', state, 'I'),
                (11, 'Predicate', 'test', state, arg, 'Z')):
            plan = self.plans[cp]
            index = cp - 8
            name = 'java/util/function/' + interface
            desc = f'({capture}{param}){result}'
            self.methods[index].update(descriptor=desc)
            self.symbols[cp].update(name=sam, descriptor=f'({capture})L{name};')
            plan.update(interface=dict(name=name, class_id=cp), sam_name=sam, captures=[capture],
                        capture_layout=M.PRIMITIVE.E.capture_layout([capture]),
                        factory_descriptor=self.symbols[cp]['descriptor'],
                        sam_descriptor=f'(Ljava/lang/Object;){result}', sam_arguments=['Ljava/lang/Object;'],
                        instantiated_arguments=[param], instantiated_descriptor=f'({param}){result}',
                        implementation_arguments=[capture, param], sam_result=result, instantiated_result=result,
                        implementation_result=result)
            plan['source_instruction'].update(descriptor=self.methods[index-1]['descriptor'],
                                              code_sha256=sha256(self.bodies[index-1]).hexdigest())
            plan['implementation'].update(descriptor=desc)
            plan['implementation_member'].update(descriptor=desc, code_sha256=sha256(self.bodies[index]).hexdigest())
        raw = self.raw(self.host)
        helper = dict(owner=self.host['name'], name=self.methods[2]['name'], descriptor=f'({state})Z', interface=False)
        target = {k: v for k, v in self.plans[11]['implementation'].items() if k != 'reference_kind'}
        raw.member = {4: target, 5: helper}.__getitem__
        if selected:
            self.selection['selected_methods']['13'] = self.selected(3)
        if mutate:
            mutate(self.plans[11], self.symbols[11])
        stop = dict(factories=[dict(contract=self.plans[9])], actual_build='image', actual_PE='linked',
                    actual_observation='receipt')
        with patch.object(self, 'raw', return_value=raw):
            root, _, _ = M.D.CODE._method(self, self.host, 1, self.selection['selected_methods'])
            with patch.object(M, '_implementations', return_value={11: root}):
                return M.prepare(self, self.selection, stop, max_methods=limit)

    def test_reference_predicate_in_transitive_helper(self):
        batch = self.reference_batch()
        self.assertEqual(batch['implementation_ids'], [11, 13])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11, 13, 12])
        child, = batch['nested_factories']
        self.assertEqual((child['caller'], child['operation']['pc'], child['observed']), (12, 1, False))
        self.assertFalse(batch['execution_inferred'] or batch['factories_installed'])

    def test_reference_predicate_keeps_selected_code(self):
        batch = self.reference_batch(selected=True, limit=2)
        self.assertEqual(batch['implementation_ids'], [11])
        self.assertEqual(len(batch['nested_factories']), 1)

    def test_reference_predicate_counts_transitive_method_budget(self):
        self.assertRaises(ValueError, self.reference_batch, limit=2)

    def test_reference_predicate_different_bootstrap_is_not_selected(self):
        batch = self.reference_batch(mutate=lambda _, symbol: symbol['bootstrap'].update(name='altMetafactory'))
        self.assertNotIn('nested_factories', batch)
        self.assertEqual(batch['implementation_ids'], [11])

    def test_reference_predicate_rechecks_source_position(self):
        def change(plan, _):
            plan['source_instruction'].update(pc=2)

        self.assertRaisesRegex(ValueError, 'Different captured predicate', self.reference_batch, mutate=change)

    def test_reference_predicate_rechecks_target_body(self):
        def change(plan, _):
            plan['implementation_member'].update(code_sha256='b' * 64)

        self.assertRaisesRegex(ValueError, 'Different nested predicate implementation',
                               self.reference_batch, mutate=change)

    def test_nested_body_counts_toward_limit(self):
        self.assertRaises(ValueError, self.prepare, 2)

    def consumer_plan(self, *, limit=5, gap='', selected=False, wrapper=False):
        from original_entry_dispatch_batch import ClassFile

        desc = '(Lp/Check;)Z'
        self.bodies[1] = bytes.fromhex('011bba000a0000' + gap + 'b60005ac')
        digest = sha256(self.bodies[1]).hexdigest()
        self.plans[9]['implementation_member']['code_sha256'] = digest
        self.plans[10]['source_instruction'].update(pc=2, code_sha256=digest)
        owner = ClassFile('p/Visitor', 1, [(14, 'accept', desc, 1, '04ac')])
        child = ClassFile('p/Other', 2, [(15, 'accept', desc, 1, '03ac')])
        if wrapper:
            impl = '(Lp/Check;III)Z'
            child = ClassFile('p/Other', 2, [(15, 'accept', desc, 1, '2bba000c00005703ac'),
                                              (16, 'wrap', impl, 0x100a, '04ac')])
            plan = deepcopy(self.plans[9])
            plan.update(captures=['Lp/Check;'], implementation_arguments=['Lp/Check;'] + ['I'] * 3,
                        capture_layout=M.PRIMITIVE.E.capture_layout(['Lp/Check;']),
                        factory_descriptor='(Lp/Check;)Lp/Check;', constant=12,
                        binding_label='boom_batch_call_2_12_186')
            plan['source_instruction'].update(method=15, name='accept', descriptor=desc,
                                              code_sha256=child.selection(0)['code_sha256'])
            plan['implementation'].update(owner=child.name, name='wrap', descriptor=impl)
            plan['implementation_member'].update(plan['implementation'], method=16, class_id=2,
                class_sha256=child.cls['origin']['sha256'], code_sha256=child.selection(1)['code_sha256'])
            plan['ordinary_target']['class_sha256'] = child.cls['origin']['sha256']
            self.plans[12] = plan
            child.cp = [None, (16, 3), (15, (6, 4))]
            child.text = lambda _: '(III)Z'
            child.refs[4] = {k: v for k, v in plan['implementation'].items() if k != 'reference_kind'}
            child.symbol = lambda cp: dict(InvokeDynamic=dict(self.symbols[9], descriptor=plan['factory_descriptor']))
        child.parent = owner.name
        check = ClassFile('p/Check', 3, [])
        for plan in self.plans.values():
            plan['interface']['class_id'] = 3
        self.classes = [self.host, owner.cls, child.cls, check.cls]
        host = self.raw(self.host)
        original = host.member
        host.member = lambda i: dict(owner=owner.name, name='accept', descriptor=desc, interface=False) \
            if i == 5 else original(i)
        label = 'boom_batch_call_0_5_182'
        site = dict(label=label, caller_class=0, caller_methods=[11], class_sha256='a' * 64,
                    constant=5, opcode=182, descriptor=desc, resolved_method=14, diagnostic=None, table=8,
                    dispatch=dict(symbolic_owner=1, resolved_owner=1, resolved_index=0, interface=False))
        table = dict(id=8, interface=False, rows=[dict(receiver=i, target=i+13, error=0) for i in (1, 2)],
                     resolved_method=14, diagnostic=None, array_target=None)
        self.selection.update(selected_dispatch_tables={'8': deepcopy(table)}, selected_dispatch_sites={},
                              unprovided_diagnostic_symbols=['boom_m15'] if selected else ['boom_m14', 'boom_m15'])
        if selected:
            self.selection['selected_methods']['14'] = owner.selection(0)
        cache = SimpleNamespace(site={label: site}.__getitem__, table={8: table}.__getitem__)
        with patch.object(self, 'lookup', lambda loader, name: next(c for c in self.classes if c['name'] == name)), \
                patch.object(self, 'raw', lambda c: [host, owner, child, check][c['id']]), \
                patch.object(M.Q.V.I, '_cache', return_value=cache):
            return self.prepare(limit)

    def test_adjacent_predicate_queues_every_pending_consumer(self):
        batch = self.consumer_plan()
        self.assertEqual(batch['additional_virtual_ids'], [14, 15])
        self.assertEqual([(r['UID'], r['status'], r['receivers']) for r in batch['dispatch_sources']],
                         [(14, 'request', [1]), (15, 'request', [2])])
        self.assertEqual(batch['required_tables'], [])
        self.assertFalse(batch['dispatch_rows_pruned'] or batch['execution_inferred'])

    def test_already_compiled_consumer_not_requested_twice(self):
        batch = self.consumer_plan(selected=True)
        self.assertEqual(batch['additional_virtual_ids'], [15])
        self.assertEqual([r['status'] for r in batch['dispatch_sources']], ['selected', 'request'])

    def test_consumers_share_the_method_limit(self):
        self.assertRaises(ValueError, self.consumer_plan, limit=4)

    def test_cross_class_consumer_adds_an_unobserved_wrapper(self):
        batch = self.consumer_plan(limit=6, wrapper=True)
        self.assertEqual(batch['implementation_ids'], [11, 12, 13, 16])
        self.assertEqual(batch['additional_virtual_ids'], [14, 15])
        wrapper = batch['nested_factories'][-1]
        self.assertEqual((wrapper['caller'], wrapper['operation']['pc'], wrapper['observed']), (15, 1, False))
        self.assertEqual(wrapper['contract']['binding_label'], 'boom_batch_call_2_12_186')
        self.assertEqual(len(batch['compiler_requests']), 6)

    def test_wrapper_shares_limit_with_original_receivers(self):
        self.assertRaises(ValueError, self.consumer_plan, wrapper=True)

    def test_discarded_predicate_keeps_pending_receivers(self):
        batch = self.consumer_plan(gap='5701')
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual([r['status'] for r in batch['dispatch_sources']], ['retained', 'retained'])

    def test_consumer_requires_same_caller_pc_and_last_argument(self):
        results = {(11, 7): self.plans[10]}
        for caller, pc, desc, expected in (
                (11, 7, '(ILp/Check;)V', True), (11, 7, '(Lp/Check;I)V', False),
                (11, 7, '()Z', False), (11, 7, '([Lp/Check;)Z', False),
                (12, 7, '(Lp/Check;)Z', False), (11, 8, '(Lp/Check;)Z', False)):
            with self.subTest(caller=caller, pc=pc, desc=desc):
                site = dict(caller=caller, PC=pc, member=dict(descriptor=desc))
                self.assertIs(M._factory_argument(site, results), self.plans[10] if expected else None)

    def test_preselected_inner_target_keeps_factory_dependency(self):
        self.selection['selected_methods']['13'] = self.selected(3)
        batch = self.prepare(2)
        self.assertEqual(batch['implementation_ids'], [11, 12])
        self.assertEqual(len(batch['nested_factories']), 2)

    def test_changed_inner_body_rejected(self):
        self.bodies[3] = bytes.fromhex('04ac')
        self.assertRaises(ValueError, self.prepare)

    def test_changed_caller_pc_rejected(self):
        self.plans[10]['source_instruction']['pc'] = 2
        self.assertRaises(ValueError, self.prepare)

    def test_different_interface_identity_rejected(self):
        self.plans[11]['interface']['class_id'] = 2
        self.assertRaises(ValueError, self.prepare)

    def test_different_capture_layout_rejected(self):
        self.plans[10]['capture_layout']['fields'][0]['offset'] += 8
        self.assertRaises(ValueError, self.prepare)

    def test_unrelated_invocation_is_not_a_predicate_dependency(self):
        self.symbols[10]['name'] = 'different'
        batch = self.prepare()
        self.assertEqual(batch['implementation_ids'], [11])
        self.assertNotIn('nested_factories', batch)
        self.assertEqual(batch['calls'][0]['kind'], 'invokedynamic')

    def test_replay_cannot_drop_inner_factory(self):
        stop, batch = self.resolve(), self.prepare()
        batch['nested_factories'].pop()
        with patch.object(M.D.REPLAY, '_compile_rows') as emit:
            self.assertRaises(ValueError, M.compile_batch, stop, batch, report=self.report, observation=self.obs,
                              receipt='receipt', owner=dict(role='remaining-original-diagnostics'), assembly=stub(55, 9),
                              sources=self, selection=self.selection)
        emit.assert_not_called()


if __name__ == '__main__':
    unittest.main()
