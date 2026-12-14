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


if __name__ == '__main__':
    unittest.main()
