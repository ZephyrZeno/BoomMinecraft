"""Mixed method-directory gaps and ordinary diagnostic replacements."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest

import original_stack_trace_delta_source as frames


spec = importlib.util.spec_from_file_location(
    'ready_batch', Path(__file__).resolve().parents[1] / 'scripts' / 'original-ready-batch.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


def stop(uid):
    name = f'boom_m{uid}'
    return (f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{uid}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n')


class ReadyBatchTests(unittest.TestCase):
    def setUp(self):
        fixture = frames.OriginalFrameDeltaTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.frame_unit = fixture.owner
        self.contracts = []
        self.methods = []
        self.replayed = {}
        selected = {}
        units = []
        for cid, name in [(10, 'caller'), (11, 'callee')]:
            uid = cid * 100
            code = b'\xb1'
            contract = frames.F.record(f'example/C{cid}', cid, [],
                                       [dict(name=name, descriptor='()V', access=9, code=code)])
            contract['traces'] = [dict(id=uid, class_id=cid, flags=0, code_length=len(code))]
            self.contracts.append(contract)
            origin = contract['Class']['origin']['sha256']
            digest = sha256(code).hexdigest()
            self.methods.append(dict(UID=uid, Class=cid, access=9, name=name, descriptor='()V',
                                     Class_SHA256=origin, Code_SHA256=digest, bindings=[]))
            selected[str(uid)] = dict(class_id=cid, name=name, descriptor='()V',
                                      code_sha256=digest, source_sha256=origin)
            entry = f'boom_m{uid}'
            body = entry + '_body'
            call = ' call boom_m1100\n' if cid == 10 else ''
            self.replayed[uid] = {entry: f'{entry} PROC\n jmp {body}\n{entry} ENDP\n',
                                  body: f'{body} PROC\n{call} ret\n{body} ENDP\n'}
            units.append(dict(UID=uid, imports=['boom_m1100'] if cid == 10 else ['boom_trace_enter'],
                              exports=[entry, body], complete_COFF_equal=True))
        self.combined = {name: proc for table in self.replayed.values() for name, proc in table.items()}
        hashes = {name: B.DIRECTORY.sha(text) for name, text in self.combined.items()}
        self.selection = dict(selected_methods=selected, selected_function_sha256=hashes,
                              selected_classes=[dict(class_id=i) for i in (10, 11)])
        self.delta = dict(new_method_ids=[1000, 1100], verified_unchanged_prefix_and_explicit_additions=True,
                          new_Class_states=[], original_numeric_namespaces_unchanged=True,
                          ordinary_root_cells_before=4, ordinary_root_cells_after=4,
                          new_static_reference_fields=[], new_static_scalar_fields=[], new_diagnostic_symbols=[],
                          source_map_additions=dict(selected_methods=selected, selected_dispatch_sites={},
                                                    selected_array_clone_contracts={}, selected_function_sha256=hashes),
                          new_original_function_sha256=hashes, removed_diagnostic_symbols=['boom_m1000'])
        self.machine = dict(verified=True, complete_COFF_equal=True, all_imports_resolved=True, assembly_emitted=2,
                            units=units, available_imports=['boom_trace_enter'], absent_imports=[],
                            diagnostic_imports=[], diagnostic_replacements_required=['boom_m1000'])
        self.directory = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128, row_bytes=32,
                              source_epoch=9, namespace_token=7, original_method_capacity=2000,
                              original_Class_count=20, row_counts=dict(ready=0, pending=0, gap=2),
                              rows=[[1000, 10, 9, 0, None, None], [1100, 11, 9, 0, None, None]])
        self.diagnostics = stop(1000) + stop(1500)

    def project(self, **kwargs):
        return B.project(self.delta, self.machine, self.methods, self.selection, self.replayed, self.combined,
                         directory_source=B.DIRECTORY.M.render(self.directory)[0], directory=self.directory,
                         diagnostics=self.diagnostics, frame_unit=self.frame_unit, contracts=self.contracts, **kwargs)

    def incoming(self, *, additional=False):
        self.machine['actual_build'] = 'image'
        ids = [1000]
        if additional:
            ids.append(1100)
            self.machine['diagnostic_replacements_required'].append('boom_m1100')
            self.diagnostics += stop(1100)
        tables = {'6': dict(id=6, diagnostic=None, rows=[])}
        hits = []
        for uid in ids:
            self.diagnostics += f'boom_diagnostic_row{uid} DWORD {uid},1,{uid // 100},{uid},0,0\n'
            hits.append(dict(table=6, receiver=uid // 100, target=uid))
            tables['6']['rows'].append(dict(receiver=uid // 100, target=uid, error=0))
        self.selection['selected_dispatch_tables'] = tables
        return dict(verified=True, actual_parent='image', execution_inferred=False,
                    tables=deepcopy(tables), targets=hits)

    def test_retained_dispatch_can_share_the_only_frontier_stop(self):
        result = self.project(incoming_dispatch=self.incoming())
        self.assertEqual(result['batch']['retired'], ['boom_m1000'])
        self.assertEqual(result['batch']['new_entries'], ['boom_m1100'])

    def test_matched_and_additional_stops_retire_once(self):
        incoming = self.incoming(additional=True)
        result = self.project(incoming_dispatch=incoming)
        self.assertEqual(result['batch']['retired'], ['boom_m1000', 'boom_m1100'])
        incoming['targets'].pop()
        with self.assertRaisesRegex(ValueError, 'Missing retained receiver'):
            self.project(incoming_dispatch=incoming)

    def test_shared_frontier_stop_still_requires_its_row(self):
        incoming = self.incoming()
        self.diagnostics = self.diagnostics.replace('1000,1,10,1000', '1000,1,11,1000')
        with self.assertRaisesRegex(ValueError, 'Wrong retained diagnostic identity'):
            self.project(incoming_dispatch=incoming)

    def test_no_extra_stops_does_not_admit_unrelated_receivers(self):
        incoming = self.incoming()
        incoming['targets'].clear()
        with self.assertRaisesRegex(ValueError, 'No retained receiver'):
            self.project(incoming_dispatch=incoming)

    def test_gap_can_have_a_dispatch_stop(self):
        original = deepcopy(self.directory)
        result = self.project()
        self.assertEqual(self.directory, original)
        self.assertEqual(result['diagnostics'], stop(1500))
        self.assertEqual(result['directory']['row_counts'], dict(ready=2, pending=0, gap=0))
        self.assertEqual(result['batch']['internal_calls'], ['boom_m1100'])
        self.assertEqual(result['batch']['new_entries'], ['boom_m1100'])
        self.assertEqual([r['uid'] for r in result['records']], [1000, 1100])

    def test_pending_entry_promoted(self):
        self.directory['rows'][0][3:] = [2, None, 'boom_m1000']
        self.directory['row_counts'].update(gap=1, pending=1)
        self.assertEqual(self.project()['diagnostics'], stop(1500))

    def test_pending_entry_must_be_retired(self):
        self.directory['rows'][1][3:] = [2, None, 'boom_m1100']
        self.directory['row_counts'].update(gap=1, pending=1)
        with self.assertRaisesRegex(ValueError, 'Pending'):
            self.project()

    def test_unexpected_or_missing_diagnostic(self):
        for text in [stop(1500), self.diagnostics + stop(1100), self.diagnostics + stop(1000)]:
            self.diagnostics = text
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.project()

    def test_unresolved_or_incomplete_imports(self):
        for key, value in [('diagnostic_imports', ['boom_trace_enter']), ('available_imports', []),
                           ('absent_imports', ['boom_missing']), ('diagnostic_replacements_required', [])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                B.plan(self.delta, dict(self.machine, **{key: value}), self.methods)

    def test_other_projections_must_run_before_admission(self):
        for key, value in [('new_Class_states', [10]), ('new_diagnostic_symbols', ['boom_m700']),
                           ('ordinary_root_cells_after', 5), ('new_static_reference_fields', [88])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                B.plan(dict(self.delta, **{key: value}), self.machine, self.methods)
        self.delta['source_map_additions']['selected_dispatch_sites']['site'] = {}
        with self.assertRaises(ValueError):
            self.project()

    def test_wrong_entry_or_body(self):
        self.combined['boom_m1000_body'] = self.combined['boom_m1100_body']
        with self.assertRaises(ValueError):
            self.project()

    def test_missing_frame(self):
        self.contracts.pop()
        with self.assertRaisesRegex(ValueError, 'Frame delta'):
            self.project()

    def with_array_clone(self):
        code = b'\x01\xb6\x00\x07\x57\xb1'
        contract = frames.F.record('example/C10', 10, [], [dict(name='caller', descriptor='()V', access=9, code=code)])
        contract['traces'] = [dict(id=1000, class_id=10, flags=0, code_length=len(code))]
        self.contracts[0] = contract
        label = 'boom_batch_call_10_7_182'
        site = dict(label=label, caller_class=10, class_sha256=contract['Class']['origin']['sha256'],
                    caller_methods=[1000], opcode=182, constant=7, descriptor=B.ADAPTERS.CLONE_DESC, array_type=73)
        call = dict(label=label, kind='array_clone', caller_class=10, caller_method=1000, opcode=182, constant=7,
                    descriptor=site['descriptor'], array_type=73, resolved_method=None)
        digest = sha256(code).hexdigest()
        self.methods[0].update(bindings=[call], Code_hex=code.hex(), Code_SHA256=digest,
                               Class_SHA256=site['class_sha256'], emitted_PCs=[0, 1, 4, 5])
        self.methods[1].update(Code_hex='b1', emitted_PCs=[0])
        self.selection['selected_methods']['1000'].update(source_sha256=site['class_sha256'], code_sha256=digest)
        self.selection['selected_array_clone_pool_sha256'] = B.ADAPTERS._digest(B.ADAPTERS.CLONE_POOL)
        self.selection['selected_array_clone_contracts'] = {label: site}
        self.delta['source_map_additions']['selected_array_clone_contracts'] = {label: deepcopy(site)}
        body = 'boom_m1000_body'
        self.combined[body] = self.combined[body].replace(' ret\n', f' call {label}\n ret\n')
        self.replayed[1000][body] = self.combined[body]
        self.combined[label] = B.ADAPTERS._clone_body(label, 73)
        for name in (body, label):
            self.selection['selected_function_sha256'][name] = B.DIRECTORY.sha(self.combined[name])
        self.machine['units'][0]['imports'].append(label)
        self.machine.update(all_imports_resolved=False, absent_imports=[label])
        return label

    def test_clone_uses_kernel_pool_and_type_without_directory_slot(self):
        label = self.with_array_clone()
        result = self.project()
        self.assertEqual(set(result['batch']['imports']),
                         {'boom_array_clone', 'boom_batch_array_clone_pool', 'boom_t73', 'boom_trace_enter'})
        self.assertIn(label, result['batch']['exports'])
        self.assertEqual(result['directory']['row_counts']['ready'], 2)
        self.assertEqual(result['replay']['array_clones'], 1)

    def test_different_clone_pool_or_selection_rejected(self):
        label = self.with_array_clone()
        self.selection['selected_array_clone_contracts'][label]['array_type'] = 72
        with self.assertRaisesRegex(ValueError, 'Selected array clone'):
            self.project()
        self.selection['selected_array_clone_contracts'][label]['array_type'] = 73
        self.selection['selected_array_clone_pool_sha256'] = 'different'
        with self.assertRaisesRegex(ValueError, 'Selected array clone'):
            self.project()

    def test_clone_procedure_binds_type_and_call_pc(self):
        label = self.with_array_clone()
        adapter = dict(procedures={label: self.combined[label]}, additions=dict(
            selected_array_clone_contracts=self.selection['selected_array_clone_contracts'],
            selected_function_sha256={label: B.DIRECTORY.sha(self.combined[label])}),
            concat_data=None, positions=[dict(caller=1000, PC=1, end_PC=4, opcode=182, label=label)])
        render = lambda: B.adapter_assembly(adapter, self.methods, self.machine['units'])
        emitted = render()
        self.assertEqual(emitted['exports'], [label])
        self.assertEqual(emitted['imports'], ['boom_array_clone', 'boom_batch_array_clone_pool', 'boom_t73'])
        self.assertIn(' lea r9,boom_t73\n jmp boom_array_clone', emitted['assembly'])
        adapter['positions'][0]['PC'] = 0
        with self.assertRaisesRegex(ValueError, 'positions'):
            render()
        adapter['positions'][0]['PC'] = 1
        adapter['procedures'][label] = B.ADAPTERS._clone_body(label, 74)
        adapter['additions']['selected_function_sha256'][label] = B.DIRECTORY.sha(adapter['procedures'][label])
        with self.assertRaisesRegex(ValueError, 'different type'):
            render()

    def with_class_literal(self):
        label = 'boom_batch_literal_load_10_7'
        method = self.methods[0]
        self.machine['units'][0]['imports'].append(label)
        self.machine['available_imports'].append(label)
        site = dict(label=label, caller_class=10, caller_methods=[1000], constant=7, type_id=42,
                    diagnostic=None, class_sha256=method['Class_SHA256'])
        self.delta['source_map_additions']['selected_Class_literals'] = {label: site}
        method['bindings'].append(dict(label=label, kind='literal_resolution', opcode=18,
            caller_method=1000, caller_class=10, constant=7, literal_type=42,
            descriptor='Ljava/lang/Class;'))
        record = dict(site=deepcopy(site), original_Class=dict(sha256=site['class_sha256']),
                      represented_type=dict(id=42), original_Class_row=dict(type_id=42),
                      selected_callers=[1000], original_instructions=[
                          dict(UID=1000, PCs=[0], Code_SHA256=method['Code_SHA256'])])
        return dict(verified=True, Source_only=True, requires_actual_retained_Class_owner_PE=True,
                    new_Class_rows=0, new_functions=0, new_namespace_IDs=0,
                    selected_original_sites=1, sites=[record])

    def test_retained_class_literal_requires_proof(self):
        proof = self.with_class_literal()
        with self.assertRaises(ValueError):
            B.plan(self.delta, self.machine, self.methods)
        result = B.plan(self.delta, self.machine, self.methods, retained_literals=proof)
        self.assertIn('boom_batch_literal_load_10_7', result['imports'])
        self.assertNotIn('boom_batch_literal_load_10_7', result['exports'])

    def test_literal_owner_and_real_import_must_agree(self):
        proof = self.with_class_literal()
        self.machine['units'][0]['imports'].pop()
        self.machine['units'][1]['imports'].append('boom_batch_literal_load_10_7')
        with self.assertRaises(ValueError):
            B.plan(self.delta, self.machine, self.methods, retained_literals=proof)

    def test_literal_evidence_rejects_wrong_type_or_code(self):
        proof = self.with_class_literal()
        for field, change in [('represented_type', dict(id=41)), ('selected_callers', [1100]),
                              ('original_Class_row', dict(type_id=99)), ('original_instructions', [])]:
            altered = dict(proof, sites=[dict(proof['sites'][0], **{field: change})])
            with self.subTest(field=field), self.assertRaises(ValueError):
                B.plan(self.delta, self.machine, self.methods, retained_literals=altered)

    def test_literal_new_metadata_not_admissible(self):
        proof = self.with_class_literal()
        for key in ('new_functions', 'new_Class_rows', 'new_namespace_IDs'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                B.plan(self.delta, self.machine, self.methods, retained_literals=dict(proof, **{key: 1}))

    def inline_table(self):
        method, unit = self.methods[0], self.machine['units'][0]
        handlers = [dict(start=0, end=3, target=5, catch_type=None),
                    dict(start=5, end=6, target=5, catch_type=None)]
        table = ('.const\nALIGN 8\nboom_handlers1000 DWORD 045584348h, 1, 2, 0\n'
                 '    QWORD OFFSET boom_handler_rows1000, OFFSET boom_runtime_type_map, OFFSET boom_t90\n'
                 'boom_handler_rows1000 LABEL BYTE\n'
                 '    DWORD 0, 3, 5, 0\n    QWORD 0\n    DWORD 5, 6, 5, 0\n    QWORD 0\n')
        text = table + '.code\n' + self.replayed[1000]['boom_m1000_body']
        method.update(original_handlers=handlers, assembly_SHA256=sha256(text.encode()).hexdigest())
        unit['assembly'] = dict(digest=dict(sha256=method['assembly_SHA256']))
        self.delta['source_map_additions']['selected_handler_data_sha256'] = {'1000': sha256(table.encode()).hexdigest()}
        row = dict(UID=1000, original_Class=dict(sha256=method['Class_SHA256']),
                   Code_SHA256=method['Code_SHA256'], handlers=deepcopy(handlers))
        return dict(assemblies={1000: text}, projection=dict(assembly=table, methods=[row],
                    original_handler_order_preserved=True, complete_cached_data_replay=True,
                    writable_data=False, Code_emitted=False))

    def test_private_exception_table_matches_both_sources(self):
        inline = self.inline_table()
        result = B.plan(self.delta, self.machine, self.methods, inline_handlers=inline)
        self.assertEqual(result['imports'], ['boom_trace_enter'])
        self.assertNotIn('boom_handlers1000', result['exports'])

    def test_exception_table_evidence_is_required(self):
        inline = self.inline_table()
        with self.assertRaises(ValueError):
            B.plan(self.delta, self.machine, self.methods)
        del self.delta['source_map_additions']['selected_handler_data_sha256']
        with self.assertRaises(ValueError):
            B.plan(self.delta, self.machine, self.methods, inline_handlers=inline)

    def test_mismatched_handler_cohort_or_row_order(self):
        for key in ('method', 'order', 'assembly', 'writable', 'source', 'duplicate'):
            inline = self.inline_table()
            row = inline['projection']['methods'][0]
            if key == 'method':
                row['UID'] = 1100
            elif key == 'order':
                row['handlers'].reverse()
            elif key == 'assembly':
                inline['assemblies'][1000] += '\n'
            elif key == 'writable':
                inline['projection']['writable_data'] = True
            elif key == 'source':
                row['Code_SHA256'] = '0' * 64
            else:
                inline['projection']['assembly'] *= 2
            with self.subTest(key=key), self.assertRaises(ValueError):
                B.plan(self.delta, self.machine, self.methods, inline_handlers=inline)

    def test_rehashed_method_cannot_change_exception_range(self):
        inline = self.inline_table()
        edited = inline['assemblies'][1000].replace('0, 3, 5', '0, 4, 5')
        inline['assemblies'][1000] = edited
        digest = sha256(edited.encode()).hexdigest()
        self.methods[0]['assembly_SHA256'] = digest
        self.machine['units'][0]['assembly']['digest']['sha256'] = digest
        with self.assertRaises(ValueError):
            B.plan(self.delta, self.machine, self.methods, inline_handlers=inline)

    def observed(self):
        method = self.methods[0]
        self.delta['removed_diagnostic_symbols'] = []
        self.machine.update(actual_build='build', actual_PE='pe')
        return dict(verified=True, next_is_original_Java_Code_gap=True, actual_build='build', actual_PE='pe',
                    target=dict(UID=1000, ClassID=10, name='caller', descriptor='()V', already_selected_Code=False,
                                origin=dict(sha256=method['Class_SHA256']), Code_SHA256=method['Code_SHA256']),
                    diagnostic=dict(canonical_stop=stop(1000), row=1000, canonical_symbol='boom_m1000',
                                    actual_owner=dict(role='remaining-original-diagnostics')))

    def test_observed_dispatch_diagnostic_absent_from_source_delta(self):
        observed = self.observed()
        with self.assertRaises(ValueError):
            self.project()
        self.assertEqual(self.project(observed_stop=observed)['diagnostics'], stop(1500))

    def test_observed_stop_does_not_override_source_retirement(self):
        observed = self.observed()
        self.delta['removed_diagnostic_symbols'] = ['boom_m1000']
        with self.assertRaises(ValueError):
            self.project(observed_stop=observed)

    def test_observed_stop_requires_the_exact_link_and_method(self):
        for key in ('build', 'PE', 'selected', 'source', 'symbol', 'row', 'owner'):
            observed = self.observed()
            if key in ('build', 'PE'):
                observed['actual_' + key] = 'stale'
            elif key == 'selected':
                observed['target']['already_selected_Code'] = True
            elif key == 'source':
                observed['target']['Code_SHA256'] = '0' * 64
            elif key == 'symbol':
                observed['diagnostic']['canonical_symbol'] = 'boom_m1100'
            elif key == 'row':
                observed['diagnostic']['row'] = 1500
            else:
                observed['diagnostic']['actual_owner']['role'] = 'another-bank'
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.project(observed_stop=observed)

    def test_observed_row_must_be_the_one_retired(self):
        observed = self.observed()
        self.diagnostics = self.diagnostics.replace('row1000', 'row1010')
        with self.assertRaisesRegex(ValueError, 'Retired diagnostic'):
            self.project(observed_stop=observed)

    def with_retained_site(self, opcode=185):
        caller = self.methods[0]
        code = b'\x01' + bytes([opcode, 0, 7]) + (b'\x01\x00' if opcode == 185 else b'') + b'\xb1'
        contract = frames.F.record('example/C10', 10, [], [dict(name='caller', descriptor='()V', access=9, code=code)])
        contract['traces'] = [dict(id=1000, class_id=10, flags=0, code_length=len(code))]
        self.contracts[0] = contract
        digest, origin = sha256(code).hexdigest(), contract['Class']['origin']['sha256']
        caller.update(Code_hex=code.hex(), Code_SHA256=digest, Class_SHA256=origin)
        self.selection['selected_methods']['1000'].update(code_sha256=digest, source_sha256=origin)
        label = f'boom_batch_call_10_7_{opcode}'
        key = 'boom_batch_vconstraints_' + label
        site = dict(label=label, caller_class=10, constant=7, opcode=opcode, class_sha256=origin,
                    descriptor='()V', resolved_method=19, table=12, caller_methods=[1000], diagnostic=None,
                    dispatch=dict(symbolic_owner=20, receiver_constraint=21, interface=opcode == 185))
        table = dict(id=12, resolved_method=19, interface=opcode == 185, diagnostic=None,
                     rows=[dict(receiver=5, target=1100, error=0), dict(receiver=6, target=None, error=7)],
                     array_target=None, array_error=13)
        caller['bindings'] = [dict(deepcopy(site), caller_method=1000, kind='virtual_dispatch')]
        self.selection.update(selected_dispatch_sites={label: deepcopy(site)}, selected_dispatch_tables={'12': table})
        constraint = B.DISPATCH.constraint_source(site)
        self.delta['source_map_additions'].update(selected_dispatch_sites={label: site},
                                                  selected_dispatch_data_sha256={key: sha256(constraint.encode()).hexdigest()})
        self.machine.update(absent_imports=[label], all_imports_resolved=False)
        self.machine['units'][0]['imports'].append(label)
        self.combined[label] = (f'{label} PROC\n lea r8,boom_batch_vtable12\n lea r9,{key}\n'
                                f' jmp boom_batch_virtual_invoke\n{label} ENDP\n')
        body = 'boom_m1000_body'
        self.combined[body] = self.replayed[1000][body] = self.combined[body].replace(' ret', f' call {label}\n ret')
        for name in (body, label):
            self.delta['new_original_function_sha256'][name] = B.DIRECTORY.sha(self.combined[name])
        text = B.DISPATCH.table_source(table).split('PUBLIC boom_batch_vtable12\n')[1]
        record = dict(table_id=12, symbol='boom_batch_vtable12', original_table=deepcopy(table),
                      complete_original_table_Source_SHA256=sha256(text.encode()).hexdigest())
        return dict(verified=True, complete_cached_data_replay=True, complete_retained_table_Source_replayed=True,
                    retained_whole_owner_PE_required=True, receiver_pruning=False, writable_data=False,
                    Code_emitted=False, tables=[], new_tables=0, sites=[label], exports=[key],
                    original_callers=[dict(label=label, UID=1000, PCs=[1], Code_SHA256=digest)],
                    retained_tables=[record], assembly=constraint.replace(key, f'PUBLIC {key}\n{key}', 1))

    def test_interface_dispatch_reuses_complete_table(self):
        proof = self.with_retained_site()
        result = self.project(retained_dispatch=proof)
        label, = proof['sites']
        self.assertEqual(result['batch']['imports'], sorted(['boom_batch_vtable12', 'boom_trace_enter',
                         'boom_batch_virtual_invoke', 'boom_batch_vconstraints_' + label]))
        self.assertEqual(result['replay']['dispatch_sites'], 1)
        self.assertEqual(result['directory']['row_counts']['ready'], 2)
        self.assertNotIn(label, result['directory_source'])
        self.assertIn(label, result['batch']['exports'])

    def test_virtual_dispatch_uses_the_original_constant(self):
        proof = self.with_retained_site(opcode=182)
        result = self.project(retained_dispatch=proof)
        self.assertIn('boom_batch_call_10_7_182', result['batch']['exports'])

    def test_no_unproven_or_unrelated_imports(self):
        proof = self.with_retained_site()
        with self.assertRaises(ValueError):
            self.project()
        for imports in ([], proof['sites'] + ['boom_missing'], proof['sites'] * 2):
            with self.subTest(imports=imports), self.assertRaises(ValueError):
                B.plan(self.delta, dict(self.machine, absent_imports=imports), self.methods, retained_dispatch=proof)

    def test_retained_table_does_not_allow_pruning_or_new_data(self):
        proof = self.with_retained_site()
        for field, value in [('receiver_pruning', True), ('new_tables', 1), ('tables', [12]),
                             ('retained_tables', []), ('retained_tables', proof['retained_tables'] * 2),
                             ('retained_whole_owner_PE_required', False), ('writable_data', True)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.project(retained_dispatch=dict(proof, **{field: value}))

    def test_retained_receiver_errors_and_array_fallback_are_preserved(self):
        proof = self.with_retained_site()
        for change in ('target', 'error', 'array_error', 'resolved_method'):
            altered = deepcopy(proof)
            table = altered['retained_tables'][0]['original_table']
            if change in ('target', 'error'):
                table['rows'][int(change == 'error')][change] += 1
            else:
                table[change] += 1
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.project(retained_dispatch=altered)

    def test_replay_binding_and_bytecode_offsets_must_match(self):
        proof = self.with_retained_site()
        for key, value in [('constant', 8), ('opcode', 182), ('caller_method', 1100),
                           ('resolved_method', 29), ('descriptor', '(J)V')]:
            methods = deepcopy(self.methods)
            methods[0]['bindings'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                B.plan(self.delta, self.machine, methods, retained_dispatch=proof)
        proof['original_callers'][0]['PCs'] = [2]
        with self.assertRaisesRegex(ValueError, 'positions'):
            self.project(retained_dispatch=proof)

    def test_dispatch_import_cannot_move_to_another_method(self):
        proof = self.with_retained_site()
        self.machine['units'][1]['imports'].append(self.machine['units'][0]['imports'].pop())
        with self.assertRaisesRegex(ValueError, 'same method'):
            self.project(retained_dispatch=proof)

    def test_dispatch_index_detects_unlisted_caller_with_matching_import(self):
        proof = self.with_retained_site()
        label, = proof['sites']
        self.machine['units'][1]['imports'].append(label)
        self.methods[1]['bindings'].append(dict(self.methods[0]['bindings'][0], caller_method=self.methods[1]['UID']))
        with self.assertRaisesRegex(ValueError, 'same method'):
            self.project(retained_dispatch=proof)

    def test_dispatch_index_keeps_all_bindings_by_caller(self):
        proof = self.with_retained_site()
        self.methods[0]['bindings'].append(dict(self.methods[0]['bindings'][0], constant=9))
        with self.assertRaisesRegex(ValueError, 'binding differs'):
            self.project(retained_dispatch=proof)

    def test_dispatch_index_rejects_duplicate_object_or_method(self):
        proof = self.with_retained_site()
        units = self.machine['units']
        for methods, objects in ((self.methods + self.methods[:1], units), (self.methods, units + units[:1])):
            with self.assertRaisesRegex(ValueError, 'Distinct original'):
                B._dispatch_index(self.selection['selected_dispatch_sites'],
                                  proof['original_callers'], methods, objects)

    def test_dispatch_requires_original_constraints(self):
        proof = self.with_retained_site()
        proof['assembly'] = proof['assembly'].replace('boom_t21', 'boom_t22')
        with self.assertRaisesRegex(ValueError, 'constraints'):
            self.project(retained_dispatch=proof)

    def test_site_cannot_substitute_a_direct_target_even_if_rehashed(self):
        proof = self.with_retained_site()
        label, = proof['sites']
        self.combined[label] = self.combined[label].replace('jmp boom_batch_virtual_invoke', 'jmp boom_m1100')
        self.delta['new_original_function_sha256'][label] = B.DIRECTORY.sha(self.combined[label])
        with self.assertRaisesRegex(ValueError, 'dispatch procedure'):
            self.project(retained_dispatch=proof)

    def test_selection_must_retain_the_certified_table(self):
        proof = self.with_retained_site()
        self.selection['selected_dispatch_tables']['12']['rows'].pop()
        with self.assertRaisesRegex(ValueError, 'Selected table'):
            self.project(retained_dispatch=proof)

    def mixed_sites(self, suffix=b''):
        proof = self.with_retained_site()
        caller = self.methods[0]
        code = bytes.fromhex(caller['Code_hex'])[:-1] + b'\x01\xb6\x00\x08' + suffix + b'\xb1'
        contract = frames.F.record('example/C10', 10, [], [dict(name='caller', descriptor='()V', access=9, code=code)])
        contract['traces'] = [dict(id=1000, class_id=10, flags=0, code_length=len(code))]
        self.contracts[0] = contract
        digest, origin = sha256(code).hexdigest(), contract['Class']['origin']['sha256']
        caller.update(Code_hex=code.hex(), Code_SHA256=digest, Class_SHA256=origin)
        self.selection['selected_methods']['1000'].update(code_sha256=digest, source_sha256=origin)
        old, = proof['sites']
        additions = self.delta['source_map_additions']
        for entry in (caller['bindings'][0], additions['selected_dispatch_sites'][old],
                      self.selection['selected_dispatch_sites'][old]):
            entry['class_sha256'] = origin
        proof['original_callers'][0]['Code_SHA256'] = digest

        retained, = proof['retained_tables']
        table = retained['original_table']
        extra = [dict(receiver=7, target=1100, error=0)]
        full = B.DISPATCH.table_source(dict(table, rows=table['rows'] + extra))
        prefix = '.const\nALIGN 8\nPUBLIC boom_batch_vtable12\n'
        retained.update(extension_rows=extra, canonical_section_alignment_and_export_prefix=prefix,
                        complete_runtime_table_Source_SHA256=sha256(full.removeprefix(prefix).encode()).hexdigest())

        label = 'boom_batch_call_10_8_182'
        key = 'boom_batch_vconstraints_' + label
        site = dict(deepcopy(additions['selected_dispatch_sites'][old]), label=label, constant=8, opcode=182, table=13)
        site['dispatch']['interface'] = False
        new = dict(deepcopy(table), id=13, interface=False)
        caller['bindings'].append(dict(deepcopy(site), caller_method=1000, kind='virtual_dispatch'))
        additions['selected_dispatch_sites'][label] = site
        additions['selected_dispatch_tables'] = {'13': new}
        self.selection['selected_dispatch_sites'][label] = deepcopy(site)
        self.selection['selected_dispatch_tables']['13'] = deepcopy(new)
        data, constraint = B.DISPATCH.table_source(new), B.DISPATCH.constraint_source(site)
        additions['selected_dispatch_data_sha256'].update(
            {key: sha256(constraint.encode()).hexdigest(), 'boom_batch_vtable13': sha256(data.encode()).hexdigest()})
        self.machine['absent_imports'].append(label)
        self.machine['units'][0]['imports'].append(label)
        self.combined[label] = (f'{label} PROC\n lea r8,boom_batch_vtable13\n lea r9,{key}\n'
                                f' jmp boom_batch_virtual_invoke\n{label} ENDP\n')
        body = 'boom_m1000_body'
        self.combined[body] = self.replayed[1000][body] = self.combined[body].replace(' ret', f' call {label}\n ret')
        for name in (body, label):
            self.delta['new_original_function_sha256'][name] = B.DIRECTORY.sha(self.combined[name])
        proof.update(mode='mixed', retained_sites=[old], sites=[old, label], new_tables=1, tables=['13'],
                     generated_receiver_count=1, linked_receiver_check_required=True, unselected_target_UIDs=[],
                     target_Code_selection=[dict(UID=1100, original_Code_selected=True)], imports=['boom_m1100'])
        proof['exports'].extend([key, 'boom_batch_vtable13'])
        proof['assembly'] += data + constraint.replace(key, f'PUBLIC {key}\n{key}', 1)
        proof['original_callers'].append(dict(label=label, UID=1000, PCs=[7], Code_SHA256=digest))
        return proof

    def concat_sites(self):
        dispatch = self.mixed_sites(b'\x01\xba\x00\x09\x00\x00\x57')
        contract = dict(abi=1, context_bytes=32, pool_bytes=80, bootstrap=dict(class_id=20),
                        source_layout=dict(class_id=21, value_offset=0, coder_offset=12, hash_offset=8,
                                           hash_is_zero_offset=13))
        caller = self.methods[0]
        label = 'boom_batch_call_10_9_186'
        plan = dict(parts=[dict(kind='literal', utf16=[65]), dict(kind='argument', operation=5, index=0)],
                    arguments=['Ljava/lang/String;'], conversions=[])
        site = dict(label=label, caller_class=10, constant=9, opcode=186, class_sha256=caller['Class_SHA256'],
                    descriptor='(Ljava/lang/String;)Ljava/lang/String;', caller_methods=[1000], diagnostic=None,
                    plan=plan)
        caller['bindings'].append(dict(deepcopy(site), caller_method=1000, kind='invokedynamic'))
        pool, proc = B.CONCAT.V.body(label, plan, 20, contract['source_layout']).split('.code\n')
        updates = dict(selected_String_concat_sites={label: site},
                       selected_concat_data_sha256={label: sha256(pool.encode()).hexdigest()})
        self.delta['source_map_additions'].update(updates)
        self.selection.update(deepcopy(updates))
        self.machine['absent_imports'].append(label)
        self.machine['units'][0]['imports'].append(label)
        body = 'boom_m1000_body'
        self.combined[label] = proc
        self.combined[body] = self.replayed[1000][body] = self.combined[body].replace(' ret', f' call {label}\n ret')
        for name in (body, label):
            self.delta['new_original_function_sha256'][name] = B.DIRECTORY.sha(self.combined[name])
        row = dict(label=label, UID=1000, PCs=[11], Code_SHA256=caller['Code_SHA256'])
        proof = dict(B.CONCAT.render([pool], [label + '_pool']), complete_cached_data_replay=True,
                     original_recipe_and_conversions_replayed=True, writable_data=False, Code_emitted=False,
                     sites=[label], original_callers=[row])
        return dict(retained_dispatch=dispatch, concat_data=proof, concat_contract=contract)

    def test_concat_index_rejects_new_external_or_duplicate_object(self):
        args = self.concat_sites()
        label, = args['concat_data']['sites']
        additions = self.delta['source_map_additions']
        units = self.machine['units']
        for extra in [units[0], dict(units[1], UID=9999, imports=[label])]:
            with self.subTest(uid=extra['UID']), self.assertRaisesRegex(ValueError, 'caller inventory'):
                B._concat_imports(additions, args['concat_data'], args['concat_contract'],
                                  self.methods, units + [extra])

    def test_concat_index_checks_binding_without_matching_import(self):
        args = self.concat_sites()
        method, other = self.methods
        other['bindings'].append(dict(method['bindings'][-1], caller_method=other['UID']))
        with self.assertRaises(ValueError):
            self.project(**args)

    def test_concat_index_keeps_uncompiled_original_callers(self):
        args = self.concat_sites()
        proof = args['concat_data']
        label, = proof['sites']
        additions = self.delta['source_map_additions']
        site = additions['selected_String_concat_sites'][label]
        site['caller_methods'].append(9999)
        proof['original_callers'].append(dict(proof['original_callers'][0], UID=9999))
        additions['selected_function_sha256'] = {label: B.DIRECTORY.sha(self.combined[label])}
        needed = B._concat_imports(additions, proof, args['concat_contract'],
                                   self.methods, self.machine['units'])
        self.assertIn(label + '_pool', needed)
        proof['original_callers'].reverse()
        with self.assertRaises(ValueError):
            B._concat_imports(additions, proof, args['concat_contract'], self.methods, self.machine['units'])

    def test_concat_and_mixed_dispatch_share_one_projection(self):
        result = self.project(**self.concat_sites())
        label = 'boom_batch_call_10_9_186'
        self.assertIn(label, result['batch']['internal_calls'])
        self.assertTrue({label + '_pool', 'boom_java_concat', 'boom_class20', 'boom_class_ensure32'}
                        <= set(result['batch']['imports']))
        self.assertEqual(result['directory']['row_counts']['ready'], 2)
        self.assertEqual(result['replay']['procedures'], 7)

    def test_concat_requires_complete_source_and_runtime_layout(self):
        args = self.concat_sites()
        for key, value in [('concat_data', None), ('concat_contract', None),
                           ('concat_contract', dict(args['concat_contract'], pool_bytes=72))]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.project(**dict(args, **{key: value}))

    def test_concat_rejects_changed_pool_or_caller(self):
        args = self.concat_sites()
        proof = args['concat_data']
        row, = proof['original_callers']
        for key, value in [('assembly', proof['assembly'].replace('00041h', '00042h')),
                           ('exports', []), ('imports', []), ('writable_data', True),
                           ('original_recipe_and_conversions_replayed', False),
                           ('original_callers', [dict(row, PCs=[10])]), ('original_callers', [row, row]),
                           ('original_callers', [dict(row, Code_SHA256='0' * 64)])]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.project(**dict(args, concat_data=dict(proof, **{key: value})))

    def test_concat_import_belongs_to_its_caller(self):
        args = self.concat_sites()
        caller, other = self.machine['units']
        other['imports'].append(caller['imports'].pop())
        with self.assertRaises(ValueError):
            self.project(**args)

    def test_concat_procedure_cannot_redirect_runtime(self):
        args = self.concat_sites()
        label, = args['concat_data']['sites']
        self.combined[label] = self.combined[label].replace('call boom_java_concat', 'call boom_m1100')
        self.delta['new_original_function_sha256'][label] = B.DIRECTORY.sha(self.combined[label])
        with self.assertRaises(ValueError):
            self.project(**args)

    def test_concat_requires_the_same_selected_data(self):
        args = self.concat_sites()
        self.selection['selected_concat_data_sha256'].clear()
        with self.assertRaises(ValueError):
            self.project(**args)

    def test_mixed_dispatch_keeps_extended_receivers_and_new_table(self):
        result = self.project(retained_dispatch=self.mixed_sites())
        self.assertEqual(result['replay']['dispatch_sites'], 2)
        self.assertTrue({'boom_batch_vtable12', 'boom_batch_vtable13'} <= set(result['batch']['imports']))
        self.assertEqual(result['directory']['row_counts']['ready'], 2)

    def test_changed_generated_receiver_is_rejected(self):
        proof = self.mixed_sites()
        proof['retained_tables'][0]['extension_rows'][0]['target'] = 1000
        with self.assertRaisesRegex(ValueError, 'Retained dispatch data'):
            self.project(retained_dispatch=proof)

    def test_new_receiver_table_requires_exact_assembly(self):
        proof = self.mixed_sites()
        proof['assembly'] = proof['assembly'].replace('PUBLIC boom_batch_vtable13', 'PUBLIC boom_batch_vtable12')
        with self.assertRaisesRegex(ValueError, 'New receiver table'):
            self.project(retained_dispatch=proof)

    def test_new_dispatch_targets_require_selected_code_and_imports(self):
        original = self.mixed_sites()
        for key, value in [('target_Code_selection', []), ('imports', []), ('unselected_target_UIDs', [1100]),
                           ('retained_sites', []), ('generated_receiver_count', 0)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.project(retained_dispatch=dict(original, **{key: value}))

    def test_new_tables_must_match_selected_receivers(self):
        proof = self.mixed_sites()
        self.selection['selected_dispatch_tables']['13']['rows'].pop()
        with self.assertRaisesRegex(ValueError, 'Selected new table'):
            self.project(retained_dispatch=proof)

    def separate_handlers(self, code=' lea r8,boom_handlers1000\n lea rcx,boom_runtime_type_map\n'):
        evidence = self.inline_table()
        evidence['separate_object'] = True
        names = ['boom_runtime_type_map', 'boom_t90']
        evidence['projection'].update(exports=['boom_handlers1000'], imports=names)
        self.machine['units'][0]['imports'].extend(names)
        self.machine['available_imports'].extend(names)
        text = 'EXTERN boom_t90:BYTE\n' + evidence['assemblies'][1000] + code
        evidence['assemblies'][1000] = text
        digest = sha256(text.encode()).hexdigest()
        self.methods[0]['assembly_SHA256'] = digest
        self.machine['units'][0]['assembly']['digest']['sha256'] = digest
        return evidence

    def test_separate_handlers_keep_only_code_dependencies(self):
        evidence = self.separate_handlers()
        result = B.plan(self.delta, self.machine, self.methods, inline_handlers=evidence)
        self.assertEqual(result['imports'], ['boom_handlers1000', 'boom_runtime_type_map', 'boom_trace_enter'])

    def test_separate_handlers_keep_import_used_by_other_method(self):
        evidence = self.separate_handlers()
        self.machine['units'][1]['imports'].append('boom_t90')
        result = B.plan(self.delta, self.machine, self.methods, inline_handlers=evidence)
        self.assertIn('boom_t90', result['imports'])

    def test_handler_name_in_comment_is_not_a_code_reference(self):
        evidence = self.separate_handlers(' ; lea r8,boom_handlers1000\n')
        with self.assertRaisesRegex(ValueError, 'own exception table'):
            B.plan(self.delta, self.machine, self.methods, inline_handlers=evidence)

    def test_separate_handler_requires_correct_export(self):
        evidence = self.separate_handlers()
        evidence['projection']['exports'] = ['boom_handlers1100']
        with self.assertRaisesRegex(ValueError, 'projected tables'):
            B.plan(self.delta, self.machine, self.methods, inline_handlers=evidence)

    def constructor_sources(self):
        contract = frames.F.record('example/C11', 11, [], [dict(name='<init>', descriptor='()V', access=1, code=b'\xb1')])
        contract['traces'] = self.contracts[1]['traces']
        self.contracts[1] = contract
        origin = contract['Class']['origin']['sha256']
        self.methods[1].update(name='<init>', Class_SHA256=origin, access=1)
        self.selection['selected_methods']['1100'].update(name='<init>', source_sha256=origin)
        self.machine['diagnostic_replacements_required'].append('boom_m1100')
        digest = self.methods[1]['Code_SHA256']
        directory = dict(records=[dict(method=1100, owner=11, slot=0, descriptor='()V', source_sha256=origin,
                                       code_sha256=digest, modifiers=1, parameters=[], noninstantiable=False,
                                       target_emitted=True, available=True)])
        source = 'option casemap:none\n' + B.CINV.C.selected_sites(directory, [11], {})[0] + 'END\n'
        rows = [dict(UID=1100, Class=11, slot=0, symbol='boom_m1100', descriptor='()V',
                     original_Class_SHA256=origin, original_Code_SHA256=digest, Java_implementation_supplied=False)]
        pending = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, rows=rows)
        return dict(directory=directory, directory_source=source, pending=pending,
                    pending_source=B.PENDING.CANONICAL._canonical_pending(rows))

    def test_constructor_retired_separately_from_ordinary_method(self):
        sources = self.constructor_sources()
        result = self.project(constructor_sources=sources)
        self.assertEqual(result['batch']['retired'], ['boom_m1000'])
        self.assertEqual(result['batch']['constructor_retired'], ['boom_m1100'])
        self.assertEqual(result['constructors']['update']['added_ready_indices'], [0])
        self.assertEqual(result['directory']['row_counts']['ready'], 1)
        self.assertEqual([row['uid'] for row in result['records']], [1000, 1100])

    def test_constructor_on_source_frontier_retires_only_in_constructor_bank(self):
        sources = self.constructor_sources()
        self.delta['removed_diagnostic_symbols'].append('boom_m1100')
        result = self.project(constructor_sources=sources)
        self.assertEqual(result['batch']['retired'], ['boom_m1000'])
        self.assertEqual(result['batch']['constructor_retired'], ['boom_m1100'])
        self.assertEqual(result['constructors']['retirement']['retained_constructor_stops'], 0)

    def test_retained_receiver_evidence_excludes_verified_constructor_stops(self):
        sources = self.constructor_sources()
        incoming = self.incoming()
        for removed in (['boom_m1000'], ['boom_m1000', 'boom_m1100']):
            self.delta['removed_diagnostic_symbols'] = removed
            result = self.project(constructor_sources=sources, incoming_dispatch=incoming)
            self.assertEqual(result['batch']['retired'], ['boom_m1000'])
            self.assertEqual(result['batch']['constructor_retired'], ['boom_m1100'])

    def test_constructor_frontier_does_not_hide_an_ordinary_stop(self):
        sources = self.constructor_sources()
        self.delta['removed_diagnostic_symbols'].append('boom_m1100')
        self.diagnostics += stop(1100)
        with self.assertRaisesRegex(ValueError, 'Diagnostic bank'):
            self.project(constructor_sources=sources)

    def test_duplicate_constructor_frontier_entry_rejected(self):
        sources = self.constructor_sources()
        self.delta['removed_diagnostic_symbols'] += ['boom_m1100'] * 2
        with self.assertRaisesRegex(ValueError, 'Duplicate source diagnostic'):
            self.project(constructor_sources=sources)

    def test_constructor_frontier_still_needs_machine_replacement(self):
        sources = self.constructor_sources()
        self.delta['removed_diagnostic_symbols'].append('boom_m1100')
        self.machine['diagnostic_replacements_required'].remove('boom_m1100')
        with self.assertRaisesRegex(ValueError, 'constructor replacement'):
            self.project(constructor_sources=sources)

    def initialized_owner(self):
        sources = self.constructor_sources()
        names = ['<init>', '<clinit>']
        contract = frames.F.record('example/C11', 11, [], [
            dict(name=name, descriptor='()V', access=flags, code=b'\xb1')
            for name, flags in zip(names, (1, 8))])
        contract['traces'] = [dict(id=uid, class_id=11, flags=0, code_length=1) for uid in (1100, 1101)]
        origin = contract['Class']['origin']['sha256']
        self.contracts[1] = contract
        self.methods[1]['Class_SHA256'] = origin
        self.methods.append(dict(self.methods[1], UID=1101, name='<clinit>', access=8))
        self.selection['selected_methods']['1100']['source_sha256'] = origin
        self.selection['selected_methods']['1101'] = dict(self.selection['selected_methods']['1100'], name='<clinit>')
        field = dict(index=0, access=8, reference=True, constant=None)
        state = dict(class_id=11, source_sha256=origin, diagnostic=None, fields=[field], dependencies=[3],
                     initializer=dict(method=1101, assembly_emitted=True, code_sha256=self.methods[2]['Code_SHA256']))
        self.selection['selected_classes'][1] = deepcopy(state)
        self.delta.update(new_Class_states=[state], new_method_ids=[1000, 1100, 1101],
                          new_static_reference_fields=[dict(class_id=11, field=field)], ordinary_root_cells_after=6)
        label = 'boom_batch_initialize_11'
        self.diagnostics += stop(12).replace('boom_m12', label)
        self.delta['removed_diagnostic_symbols'].append(label)
        sources['directory']['records'][0]['source_sha256'] = origin
        sources['pending']['rows'] = []
        sources['pending_source'] = B.PENDING.CANONICAL._canonical_pending([])
        self.replayed[1101] = {name.replace('1100', '1101'): proc.replace('1100', '1101')
                               for name, proc in self.replayed[1100].items()}
        self.combined['boom_m1101_body'] = self.replayed[1101]['boom_m1101_body']
        self.combined[label] = B.REPLAY.STATE.initialization_body(state) + '\n'
        for name in (label, 'boom_m1101_body'):
            self.delta['new_original_function_sha256'][name] = B.DIRECTORY.sha(self.combined[name])
        self.machine['units'].append(dict(UID=1101, imports=['boom_s11_0', 'boom_class11'],
                                          exports=['boom_m1101', 'boom_m1101_body'], complete_COFF_equal=True))
        self.machine.update(assembly_emitted=3, all_imports_resolved=False,
                            diagnostic_replacements_required=['boom_m1000'], absent_imports=['boom_class11', 'boom_s11_0'])
        storage = dict(complete_source_inverse=True, original_root_prefix_preserved=True,
                       original_Field_Type_Method_namespace_changed=False, added_class_ids=[11],
                       provided_data_symbols=['boom_batch_class_failure_root11', 'boom_class11', 'boom_s11_0'],
                       root_symbols=['boom_s11_0', 'boom_batch_class_failure_root11'],
                       ordinary_roots_before=9, ordinary_roots_after=11)
        return dict(class_storage=storage, constructor_sources=sources)

    def test_unemitted_initializer_keeps_its_original_body_import_during_scan(self):
        args = self.initialized_owner()
        state = self.delta['new_Class_states'][0]
        state['initializer']['assembly_emitted'] = False
        pending = dict(class_id=11, method_id=1101, name='<clinit>', descriptor='()V',
                       class_sha256=state['source_sha256'], code_sha256=state['initializer']['code_sha256'])
        methods = self.methods[:-1]
        def scan(rows):
            return B._implicit_classes(self.delta, methods, args['class_storage'], pending_initializers=rows)
        hidden, thunks, cells, imports = scan([pending])
        self.assertFalse(hidden)
        self.assertEqual(thunks, {'boom_batch_initialize_11'})
        self.assertIn('boom_class11', cells)
        self.assertIn('boom_m1101_body', imports)
        self.assertRaises(ValueError, B._implicit_classes, self.delta, methods, args['class_storage'])
        for rows in ([pending, pending], [dict(pending, class_id=12)], [dict(pending, code_sha256='0' * 64)],
                     [dict(pending, name='other')], [pending, dict(pending, method_id=1102)]):
            self.assertRaises(ValueError, scan, rows)
        self.assertRaises(ValueError, B._implicit_classes, self.delta, self.methods, args['class_storage'],
                          pending_initializers=[pending])

    def test_implicit_initializer_and_new_constructor(self):
        result = self.project(**self.initialized_owner())
        batch = result['batch']
        self.assertNotIn('boom_m1101', batch['exports'])
        self.assertIn('boom_m1101_body', batch['exports'])
        self.assertEqual(batch['new_entries'], ['boom_m1100'])
        self.assertEqual(batch['retired'], ['boom_batch_initialize_11', 'boom_m1000'])
        self.assertEqual(batch['constructor_retired'], [])
        self.assertEqual(result['directory']['row_counts']['ready'], 1)
        self.assertTrue({'boom_class3', 'boom_class_ensure32', 'boom_s11_0'} <= set(batch['imports']))
        self.assertEqual([r['uid'] for r in result['records']], [1000, 1100, 1101])

    def dependent_child(self):
        args = self.initialized_owner()
        child = dict(class_id=12, source_sha256='c' * 64, diagnostic=None, fields=[],
                     dependencies=[11], initializer=None)
        self.selection['selected_classes'].append(child)
        self.delta['new_Class_states'].append(child)
        self.delta['ordinary_root_cells_after'] += 1
        storage = args['class_storage']
        storage['added_class_ids'].append(12)
        storage['ordinary_roots_after'] += 1
        storage['root_symbols'].append('boom_batch_class_failure_root12')
        storage['provided_data_symbols'] = sorted(storage['provided_data_symbols'] + [
            'boom_class12', 'boom_batch_class_failure_root12'])
        label = 'boom_batch_initialize_12'
        self.diagnostics += stop(13).replace('boom_m13', label)
        self.delta['removed_diagnostic_symbols'].append(label)
        self.combined[label] = B.REPLAY.STATE.initialization_body(child) + '\n'
        self.delta['new_original_function_sha256'][label] = B.DIRECTORY.sha(self.combined[label])
        return args, child

    def test_dependent_child_without_clinit_keeps_its_thunk(self):
        args, _ = self.dependent_child()
        result = self.project(**args)
        self.assertEqual(result['replay']['initializers'], 1)
        for key in ('exports', 'retired'):
            self.assertIn('boom_batch_initialize_12', result['batch'][key])
        self.assertIn('boom_class11', result['batch']['imports'])
        self.assertEqual([r['uid'] for r in result['records']], [1000, 1100, 1101])

    def test_dependent_child_replays_the_exact_parent_call(self):
        args, _ = self.dependent_child()
        name = 'boom_batch_initialize_12'
        self.combined[name] = self.combined[name].replace('boom_class11', 'boom_class10')
        self.delta['new_original_function_sha256'][name] = B.DIRECTORY.sha(self.combined[name])
        with self.assertRaisesRegex(ValueError, 'Class initialization sequence'):
            self.project(**args)

    def test_no_initializer_requires_supported_work_and_no_orphan_body(self):
        args, child = self.dependent_child()
        for change in (dict(dependencies=[]), dict(vm_post_initializer='unsafe_constants'),
                       dict(diagnostic=5)):
            delta = deepcopy(self.delta)
            delta['new_Class_states'][-1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                B._implicit_classes(delta, self.methods, args['class_storage'])
        self.delta['new_Class_states'][0]['initializer'] = None
        with self.assertRaises(ValueError):
            B._implicit_classes(self.delta, self.methods, args['class_storage'])

    def implicit_source(self):
        args = self.initialized_owner()
        entry = ('boom_m1101 PROC FRAME\n    lea rcx, boom_class11\n'
                 '    call boom_class_ensure32\n    call boom_m1101_body\nboom_m1101 ENDP\n')
        self.replayed[1101]['boom_m1101'] = entry
        text = ('EXTERN boom_class11:BYTE\nEXTERN boom_class_ensure32:PROC\n.code\n'
                + entry + self.combined['boom_m1101_body'] + 'END\n')
        digest = sha256(text.encode()).hexdigest()
        self.methods[2]['assembly_SHA256'] = digest
        unit = self.machine['units'][2]
        unit['assembly'] = dict(digest=dict(sha256=digest))
        unit['imports'].append('boom_class_ensure32')
        self.machine['available_imports'].append('boom_class_ensure32')
        return dict(args, initializer_assemblies={1101: text})

    def test_implicit_wrapper_does_not_add_a_spurious_owner_import(self):
        batch = self.project(**self.implicit_source())['batch']
        self.assertNotIn('boom_class11', batch['imports'])
        self.assertIn('boom_class_ensure32', batch['imports'])

    def test_other_method_still_needs_initializer_owner(self):
        args = self.implicit_source()
        self.machine['units'][0]['imports'].append('boom_class11')
        self.assertIn('boom_class11', self.project(**args)['batch']['imports'])

    def test_initializer_proof_requires_every_selected_implicit_method(self):
        args = self.implicit_source()
        args['initializer_assemblies'].clear()
        with self.assertRaisesRegex(ValueError, 'Incomplete implicit'):
            self.project(**args)

    def test_reject_initializer_source_changed_after_assembly(self):
        args = self.implicit_source()
        args['initializer_assemblies'][1101] += '; different\n'
        with self.assertRaisesRegex(ValueError, 'assembled input'):
            self.project(**args)

    def test_reject_wrapper_bound_to_another_class_even_if_rehashed(self):
        args = self.implicit_source()
        text = args['initializer_assemblies'][1101].replace('lea rcx, boom_class11', 'lea rcx, boom_class12')
        args['initializer_assemblies'][1101] = text
        digest = sha256(text.encode()).hexdigest()
        self.machine['units'][2]['assembly']['digest']['sha256'] = self.methods[2]['assembly_SHA256'] = digest
        with self.assertRaisesRegex(ValueError, 'Unexpected initializer wrapper'):
            self.project(**args)

    def explicit_initializer(self):
        args = self.initialized_owner()
        entry = 'boom_m1101'
        self.combined[entry] = self.replayed[1101][entry]
        self.delta['new_original_function_sha256'][entry] = B.DIRECTORY.sha(self.combined[entry])
        method = self.methods[2]
        args['initializer_requests'] = [dict(method_id=1101, class_id=11, name='<clinit>', descriptor='()V',
                                             class_sha256=method['Class_SHA256'], code_sha256=method['Code_SHA256'])]
        return args

    def test_explicit_initializer_is_not_an_ordinary_method(self):
        result = self.project(**self.explicit_initializer())
        self.assertIn('boom_m1101', result['batch']['exports'])
        self.assertEqual(result['batch']['new_entries'], ['boom_m1100'])
        self.assertEqual(result['directory']['row_counts']['ready'], 1)
        self.assertEqual(result['replay']['initializers'], 1)

    def test_explicit_initializer_needs_one_matching_request(self):
        args = self.explicit_initializer()
        request, = args.pop('initializer_requests')
        for requests in ([], [request, request], [dict(request, method_id=1100)], [dict(request, class_id=10)],
                         [dict(request, code_sha256='0' * 64)], [dict(request, class_sha256='0' * 64)]):
            with self.subTest(requests=requests), self.assertRaises(ValueError):
                self.project(**args, initializer_requests=requests)

    def test_explicit_initializer_rejects_direct_imports(self):
        args = self.explicit_initializer()
        imports = self.machine['units'][0]['imports']
        for symbol in ('boom_m1101', 'boom_m1101_body', 'boom_batch_initialize_11'):
            with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, 'direct initializer call'):
                imports.append(symbol)
                self.project(**args)
            imports.pop()

    def test_explicit_initializer_replays_entry_against_compiler_output(self):
        args = self.explicit_initializer()
        entry = 'boom_m1101'
        self.combined[entry] = self.combined[entry].replace('jmp boom_m1101_body', 'ret')
        self.delta['new_original_function_sha256'][entry] = B.DIRECTORY.sha(self.combined[entry])
        with self.assertRaisesRegex(ValueError, 'initializer entry differs'):
            self.project(**args)

    def test_thunk_imports_constant_cell_without_method_reference(self):
        args = self.initialized_owner()
        state = self.delta['new_Class_states'][0]
        field = dict(index=1, access=24, reference=False, constant=54, initial_bits=4, string_constant=None)
        state['fields'].append(field)
        self.selection['selected_classes'][1] = deepcopy(state)
        self.delta['new_static_scalar_fields'] = [dict(class_id=11, field=field)]
        args['class_storage']['provided_data_symbols'].append('boom_s11_1')
        label = 'boom_batch_initialize_11'
        self.combined[label] = B.REPLAY.STATE.initialization_body(state) + '\n'
        self.delta['new_original_function_sha256'][label] = B.DIRECTORY.sha(self.combined[label])
        result = self.project(**args)
        self.assertIn('boom_s11_1', result['batch']['imports'])
        self.assertFalse(any('boom_s11_1' in unit['imports'] for unit in self.machine['units']))

    def test_thunk_imports_string_constant_loader(self):
        args = self.initialized_owner()
        state = self.delta['new_Class_states'][0]
        state['fields'][0].update(constant=42, string_constant=31)
        self.selection['selected_classes'][1] = deepcopy(state)
        label = 'boom_batch_initialize_11'
        self.combined[label] = B.REPLAY.STATE.initialization_body(state) + '\n'
        self.delta['new_original_function_sha256'][label] = B.DIRECTORY.sha(self.combined[label])
        result = self.project(**args)
        self.assertIn('boom_batch_literal_load_11_31', result['batch']['imports'])

    def test_initialized_owner_rejects_missing_or_reordered_storage(self):
        args = self.initialized_owner()
        storage = args['class_storage']
        for key, value in [('provided_data_symbols', ['boom_class11']), ('ordinary_roots_after', 10),
                           ('root_symbols', list(reversed(storage['root_symbols']))), ('added_class_ids', [10]),
                           ('complete_source_inverse', False)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.project(**dict(args, class_storage=dict(storage, **{key: value})))

    def test_initializer_cannot_be_imported_as_a_method(self):
        args = self.initialized_owner()
        self.machine['units'][0]['imports'].append('boom_m1101')
        self.machine['available_imports'].append('boom_m1101')
        with self.assertRaises(ValueError):
            self.project(**args)

    def test_new_constructor_must_match_the_original_record(self):
        args = self.initialized_owner()
        self.methods[1]['access'] = 9
        with self.assertRaises(ValueError):
            self.project(**args)

    def test_static_cell_cannot_already_be_provided(self):
        args = self.initialized_owner()
        self.machine['absent_imports'].remove('boom_s11_0')
        self.machine['available_imports'].append('boom_s11_0')
        with self.assertRaises(ValueError):
            self.project(**args)

    def only_constructor(self):
        sources = self.constructor_sources()
        self.methods.pop(0)
        self.contracts.pop(0)
        del self.selection['selected_methods']['1000']
        for name in self.replayed.pop(1000):
            del self.combined[name], self.selection['selected_function_sha256'][name]
        self.machine['units'].pop(0)
        self.machine.update(assembly_emitted=1, diagnostic_replacements_required=['boom_m1100'])
        self.delta.update(new_method_ids=[1100], removed_diagnostic_symbols=[])
        return sources

    def direct_constructor(self, only=False):
        sources = self.only_constructor() if only else self.constructor_sources()
        sources['pending']['rows'] = []
        sources['pending_source'] = B.PENDING.CANONICAL._canonical_pending([])
        self.delta['removed_diagnostic_symbols'].append('boom_m1100')
        self.diagnostics += stop(1100) + 'boom_diagnostic_row1100 DWORD 1100,1,11,1100,0,0\n'
        return sources

    def test_direct_constructor_retires_from_general_diagnostics(self):
        result = self.project(constructor_sources=self.direct_constructor())
        self.assertEqual(result['batch']['constructor_retired'], [])
        self.assertEqual(result['batch']['retired'], ['boom_m1000', 'boom_m1100'])
        self.assertEqual(result['constructors']['ordinary_stops'], ['boom_m1100'])
        self.assertEqual(result['constructors']['update']['added_ready_indices'], [0])
        self.assertEqual(result['directory']['row_counts']['ready'], 1)

    def test_direct_constructor_only_keeps_method_handle_directory(self):
        result = self.project(constructor_sources=self.direct_constructor(only=True))
        self.assertIsNone(result['promotion'])
        self.assertEqual(result['batch']['retired'], ['boom_m1100'])
        self.assertNotIn('boom_m1100 PROC', result['diagnostics'])
        self.assertIn('boom_m1000 PROC', result['diagnostics'])

    def test_direct_constructor_needs_frontier_and_matching_row(self):
        sources = self.direct_constructor()
        original = self.diagnostics
        for changed in ('', '1100,1,12,1100,0,0', '1100,1,11,1101,0,0'):
            self.diagnostics = original.replace('1100,1,11,1100,0,0', changed)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.project(constructor_sources=sources)
        self.diagnostics = original
        self.delta['removed_diagnostic_symbols'].remove('boom_m1100')
        with self.assertRaisesRegex(ValueError, 'direct constructor diagnostic'):
            self.project(constructor_sources=sources)

    def test_constructor_only_preserves_ordinary_directory_and_stops(self):
        sources = self.only_constructor()
        before = deepcopy(self.directory)
        result = self.project(constructor_sources=sources)
        self.assertIsNone(result['promotion'])
        self.assertEqual(result['directory'], before)
        self.assertEqual(result['directory_source'], B.DIRECTORY.M.render(before)[0])
        self.assertEqual(result['diagnostics'], self.diagnostics)
        self.assertEqual(result['retirement']['retired'], [])
        self.assertEqual(result['batch']['constructor_retired'], ['boom_m1100'])
        self.assertEqual(result['constructors']['update']['added_ready_indices'], [0])
        self.assertEqual([r['uid'] for r in result['records']], [1100])

    def test_constructor_only_rejects_missing_owner_class(self):
        sources = self.only_constructor()
        self.selection['selected_classes'].pop()
        with self.assertRaisesRegex(ValueError, 'selected Class state'):
            self.project(constructor_sources=sources)

    def test_constructor_only_rejects_duplicate_ordinary_stop(self):
        sources = self.only_constructor()
        self.diagnostics += stop(1100)
        with self.assertRaisesRegex(ValueError, 'Diagnostic bank'):
            self.project(constructor_sources=sources)

    def test_constructor_only_requires_unchanged_method_directory(self):
        sources = self.only_constructor()
        with self.assertRaisesRegex(ValueError, 'existing call-target row'):
            B.project(self.delta, self.machine, self.methods, self.selection, self.replayed,
                      self.combined, directory_source=B.DIRECTORY.M.render(self.directory)[0] + '\n',
                      directory=self.directory, diagnostics=self.diagnostics,
                      frame_unit=self.frame_unit, contracts=self.contracts, constructor_sources=sources)

    def test_constructor_needs_pending_and_directory_proof(self):
        self.constructor_sources()
        with self.assertRaisesRegex(ValueError, 'constructor evidence'):
            self.project()

    def test_constructor_slot_must_be_the_same_in_both_sources(self):
        sources = self.constructor_sources()
        sources['directory']['records'][0]['slot'] = 1
        with self.assertRaisesRegex(ValueError, 'Constructor source'):
            self.project(constructor_sources=sources)

    def test_constructor_must_replace_its_pending_symbol(self):
        sources = self.constructor_sources()
        self.machine['diagnostic_replacements_required'].remove('boom_m1100')
        with self.assertRaisesRegex(ValueError, 'constructor replacement'):
            self.project(constructor_sources=sources)

    def new_table(self):
        proof = self.with_retained_site()
        table = proof['retained_tables'][0]['original_table']
        additions = self.delta['source_map_additions']
        additions['selected_dispatch_tables'] = {'12': table}
        text = B.DISPATCH.table_source(table)
        additions['selected_dispatch_data_sha256']['boom_batch_vtable12'] = sha256(text.encode()).hexdigest()
        proof['assembly'] += text
        proof['exports'].append('boom_batch_vtable12')
        del proof['complete_retained_table_Source_replayed']
        proof.update(mode='new', retained_whole_owner_PE_required=False, retained_tables=[], retained_sites=[],
                     tables=['12'], new_tables=1, generated_receiver_count=0, linked_receiver_check_required=True,
                     target_Code_selection=[dict(UID=1100, original_Code_selected=True)],
                     unselected_target_UIDs=[], imports=['boom_m1100'])
        return proof

    def with_pending_table(self):
        proof = self.new_table()
        proof.update(unselected_target_UIDs=[1100], target_Code_selection=[
            dict(UID=1100, original_Code_selected=False)])
        label, = proof['sites']
        self.methods[0]['emitted_PCs'] = [0, 1, 6]
        methods, units = self.methods[:1], self.machine['units'][:1]
        _, positions = B.ADAPTERS.requests(methods, [label])
        body = B.ADAPTERS._dispatch_body(label, 12)
        changes = self.delta['source_map_additions']
        changes['selected_function_sha256'] = {label: sha256(body.encode()).hexdigest()}
        adapters = dict(dispatch_data=proof, additions=changes, positions=positions, concat_data=None,
                        procedures={label: body}, retained_tables=[])
        pending = dict(verified=True, diagnostic_only=True, whole_source_inverse=True, receiver_pruning=False,
                       provided_methods_added=0, added=[], append=None, retained={'boom_m1100': 31}, retired=[])
        return adapters, methods, units, pending

    def test_pending_table_is_not_a_ready_batch(self):
        adapters, methods, units, _ = self.with_pending_table()
        with self.assertRaisesRegex(ValueError, 'Incomplete receiver'):
            B.adapter_assembly(adapters, methods, units)

    def test_existing_stop_keeps_the_original_table_call(self):
        adapters, methods, units, pending = self.with_pending_table()
        result = B.retained_adapter_assembly(adapters, methods, units, selected={'1000': {}}, pending=pending)
        self.assertIn('lea r8,boom_batch_vtable12', result['assembly'])
        self.assertIn('jmp boom_batch_virtual_invoke', result['assembly'])
        self.assertNotIn('boom_m1100', result['assembly'])
        self.assertEqual(result['pending_sites'], adapters['dispatch_data']['sites'])
        self.assertEqual(result['retained_diagnostics'], pending['retained'])
        self.assertFalse(result['full_game_ready'] or result['linked'] or result['executed'])

    def test_new_or_unverified_diagnostics_cannot_supply_receiver_entries(self):
        adapters, methods, units, pending = self.with_pending_table()
        for update in (dict(verified=False), dict(whole_source_inverse=False), dict(added=['boom_m1100']),
                       dict(provided_methods_added=1), dict(receiver_pruning=True), dict(append={'rows': 1}),
                       dict(retired=['boom_m1100']), dict(retained={'boom_m1100': -1}), dict(retained={})):
            with self.subTest(update=update), self.assertRaises(ValueError):
                B.retained_adapter_assembly(adapters, methods, units, selected={'1000': {}},
                                            pending=dict(pending, **update))

    def test_pending_dispatch_must_match_actual_selection(self):
        adapters, methods, units, pending = self.with_pending_table()
        with self.assertRaises(ValueError):
            B.retained_adapter_assembly(adapters, methods, units, selected=self.selection['selected_methods'],
                                        pending=pending)
        adapters['dispatch_data']['target_Code_selection'][0]['original_Code_selected'] = True
        with self.assertRaisesRegex(ValueError, 'Code selection'):
            B.retained_adapter_assembly(adapters, methods, units, selected={'1000': {}}, pending=pending)

    def test_pending_receiver_cannot_disappear_from_data(self):
        adapters, methods, units, pending = self.with_pending_table()
        for update in (dict(imports=[]), dict(receiver_pruning=True), dict(tables=[]), dict(writable_data=True)):
            changed = dict(adapters, dispatch_data=dict(adapters['dispatch_data'], **update))
            with self.subTest(update=update), self.assertRaises(ValueError):
                B.retained_adapter_assembly(changed, methods, units, selected={'1000': {}}, pending=pending)

    def test_new_only_tables_require_no_retained_owner(self):
        result = self.project(retained_dispatch=self.new_table())
        self.assertIn('boom_batch_vtable12', result['batch']['imports'])
        self.assertIn('boom_batch_virtual_invoke', result['batch']['imports'])
        self.assertEqual(result['replay']['dispatch_sites'], 1)

    def test_new_only_tables_require_all_target_and_link_evidence(self):
        proof = self.new_table()
        for field, value in [('mode', 'mixed'), ('retained_sites', proof['sites']),
                             ('retained_whole_owner_PE_required', True), ('generated_receiver_count', 1),
                             ('unselected_target_UIDs', [1100]), ('linked_receiver_check_required', False),
                             ('target_Code_selection', []), ('imports', []), ('assembly', proof['assembly'] * 2)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.project(retained_dispatch=dict(proof, **{field: value}))

    def test_new_only_table_must_be_in_the_selection(self):
        proof = self.new_table()
        self.selection['selected_dispatch_tables'].clear()
        with self.assertRaisesRegex(ValueError, 'Selected new table'):
            self.project(retained_dispatch=proof)


if __name__ == '__main__':
    unittest.main()
