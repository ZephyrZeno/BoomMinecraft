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


if __name__ == '__main__':
    unittest.main()
