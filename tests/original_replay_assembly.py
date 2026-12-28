"""Regression tests for paired assembly of a partitioned original Java replay."""
from pathlib import Path
from unittest import TestCase, mock
import hashlib
import importlib.util
import json
import tempfile
import unittest


spec = importlib.util.spec_from_file_location(
    'original_replay_assembly', Path(__file__).resolve().parents[1] / 'scripts/original-replay-assembly.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def artifact(path):
    return dict(path=str(path), sha=hashlib.sha256(path.read_bytes()).hexdigest())


def checked(ref):
    path = Path(ref['path'])
    if artifact(path) != ref:
        raise ValueError('Different bytes')
    return path


class ReplayAssembly(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).absolute()
        self.tool = self.root / 'ml64.exe'
        self.tool.write_bytes(b'test tool')
        self.replay = dict(verified=True, Source_only=True, nominal_ids_unchanged=True, failed_methods=[],
                           method_machine_admitted=False, actual_graph_installed=False, full_game_ready=False,
                           original_methods=[])
        self.reports = []
        for uid in (24, 37, 90):
            path = self.root / f'method-{uid}.asm'
            path.write_bytes(f'body {uid}\r\n'.encode())
            sha = hashlib.sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
            self.replay['original_methods'].append(
                dict(UID=uid, Class=9, Class_SHA256='class', Code_SHA256=str(uid), name='run', descriptor='()V',
                     assembly_SHA256=sha, Code_hex='b1', emitted_PCs=[0]))
            row = dict(class_id=9, class_sha256='class', assembly=artifact(path),
                       method=dict(id=uid, code_sha256=str(uid), name='run', descriptor='()V',
                                   operand_verified=True, assembly_emitted=True))
            self.reports.append(dict(requests=1, assembly_emitted=1, failed_methods=0,
                                     runtime_admission_complete=False, methods=[row]))

    def sources(self):
        return M._sources(self.replay, self.reports, checked)

    def test_discovery_prefetch_pairs_only_emitted_methods_and_retains_diagnostics(self):
        failure = dict(UID=47, diagnostic='Missing definition')
        self.replay['failed_methods'] = [failure]
        report = self.reports[1]
        report.update(requests=2, failed_methods=1)
        report['methods'].append(dict(assembly=None, method=dict(id=47, assembly_emitted=False,
                                                              diagnostic=failure['diagnostic'])))
        self.assertRaises(ValueError, self.sources)
        with mock.patch.object(M, '_run', side_effect=self.emit):
            result = M.assemble_prefetch(self.replay, self.reports, assembler=artifact(self.tool),
                                         work=self.root / 'objects', known={'external'}, diagnostics={'pending'},
                                         checked=checked, artifact=artifact, read_coff=self.coff)
        self.assertEqual(result['failed_methods'], [failure])
        self.assertEqual([u['UID'] for u in result['paired_candidates']['units']], [24, 37, 90])
        self.assertNotIn('units', result)
        self.assertFalse(result['runtime_admission_complete'] or result['linked'] or result['executed'])
        self.assertRaises(ValueError, self.sources)
        for change in (dict(diagnostic='changed'), dict(id=37), dict(assembly_emitted=True)):
            row = report['methods'][-1]
            with self.subTest(change=change), mock.patch.dict(row['method'], change), self.assertRaises(ValueError):
                M._sources(self.replay, self.reports, checked, prefetch=True)
        report['methods'][-1]['assembly'] = report['methods'][0]['assembly']
        self.assertRaises(ValueError, M._sources, self.replay, self.reports, checked, prefetch=True)

    @staticmethod
    def coff(path):
        name = 'boom_m' + path.stem.split('-')[1]
        dependencies = dict(boom_m24=['boom_m37', 'external'], boom_m37=['pending'], boom_m90=['missing'])
        return dict(exports=[name, name + '_body'], imports=dependencies[name], sections=path.read_bytes())

    def run_pair(self, run):
        with mock.patch.object(M, '_run', side_effect=run):
            return M.assemble(self.replay, self.reports, assembler=artifact(self.tool), work=self.root / 'objects',
                              known={'external'}, diagnostics={'pending', 'boom_m37'}, artifact=artifact,
                              checked=checked, read_coff=self.coff)

    @staticmethod
    def emit(tool, paths, directory):
        directory.mkdir()
        log = directory.with_suffix('.log')
        log.write_bytes(b'assembled')
        for path in paths:
            (directory / (path.stem + '.obj')).write_bytes(path.read_bytes())
        return dict(log=log, exit_code=0)

    def demand_inputs(self, order=(24, 37, 90), count=1):
        demand, batch = self.entry_inputs(order, count)
        return demand, batch, self.run_pair(self.emit)

    def entry_inputs(self, order=(24, 37, 90), count=1):
        rows = [dict(method_id=uid, class_id=9, class_sha256='class', code_sha256=str(uid),
                     name='run', descriptor='()V') for uid in order]
        demand = dict(verified=True, entry='entry', actual_build='build', actual_PE='image',
                      dispatch_rows_pruned=False, linked=False, executed=False,
                      calls=[dict(PC=1)], compiler_requests=rows[:count])
        batch = dict(demand, compiler_requests=rows, demand_count=count, prefetched_method_ids=list(order[count:]))
        return demand, batch

    def fresh_entry(self, count=1):
        demand, batch = self.entry_inputs(count=count)
        stop = dict(actual_build='build', actual_PE='image', actual_observation='entry')
        route = dict(kind='bytecode', stop=stop, request=self.entry_inputs()[0])
        report = dict(self.reports[0], methods=[r['methods'][0] for r in self.reports],
                      requests=3, assembly_emitted=3)
        path = self.root / 'report.json'
        path.write_text(json.dumps(report))
        requests = self.root / 'requests.json'
        requests.write_text(json.dumps(batch['compiler_requests']))
        compiled = dict(candidate=self.replay, report=path, requests=requests)
        return dict(route=route, batch=batch, demand=demand, compilation=compiled)

    def pair_entry(self, entry, run=None):
        with mock.patch.object(M, '_run', side_effect=run or self.emit):
            return M.assemble_entry(entry, assembler=artifact(self.tool), work=self.root / 'objects',
                                    known={'external'}, diagnostics={'pending', 'boom_m37'},
                                    artifact=artifact, checked=checked, read_coff=self.coff)

    def test_entry_pair_separates_prefetch_from_demand(self):
        result = self.pair_entry(self.fresh_entry())
        self.assertEqual(result['machine']['assembly_emitted'], 3)
        self.assertEqual(result['demand_objects']['diagnostic_imports'], ['boom_m37'])
        self.assertEqual(result['demand_objects']['prefetched_method_ids'], [37, 90])
        self.assertFalse(result['demand_objects']['linked'] or result['machine']['executed'])

    def test_entry_pair_keeps_initializers_in_demand(self):
        result = self.pair_entry(self.fresh_entry(2))
        self.assertEqual([u['UID'] for u in result['demand_objects']['units']], [24, 37])
        self.assertEqual(result['demand_objects']['diagnostic_imports'], ['pending'])

    def test_entry_pair_callback_has_separate_admission(self):
        entry = self.fresh_entry(3)
        entry['route']['kind'] = 'static-lambda'
        del entry['demand']
        result = self.pair_entry(entry)
        self.assertIsNone(result['demand_objects'])
        self.assertEqual(result['machine']['assembly_emitted'], 3)

    def test_entry_pair_rejects_wrong_image_or_report_before_assembly(self):
        for key in ['actual_build', 'actual_PE', 'actual_observation']:
            entry = self.fresh_entry()
            entry['route']['stop'][key] = 'different'
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'observed entry'):
                self.pair_entry(entry)
        self.assertFalse((self.root / 'objects').exists())

    def test_entry_pair_rejects_changed_call_or_method_order(self):
        for key in ['calls', 'compiler_requests']:
            entry = self.fresh_entry(2)
            entry['route']['request'][key] = [dict(PC=0)]
            with self.assertRaisesRegex(ValueError, 'observed entry'):
                self.pair_entry(entry)

    def test_entry_pair_checks_request_file_and_original_code(self):
        entry = self.fresh_entry()
        entry['compilation']['requests'].write_text('[]')
        with self.assertRaisesRegex(ValueError, 'request file'):
            self.pair_entry(entry)
        entry = self.fresh_entry()
        self.replay['original_methods'][2]['Code_SHA256'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'original Code'):
            self.pair_entry(entry)
        self.assertFalse((self.root / 'objects').exists())

    def test_entry_pair_rechecks_report_after_assembly(self):
        entry = self.fresh_entry()
        def changed(tool, paths, directory):
            entry['compilation']['report'].write_text('{}')
            return self.emit(tool, paths, directory)
        with self.assertRaisesRegex(ValueError, 'Different bytes'):
            self.pair_entry(entry, changed)

    def test_entry_pair_rejects_partial_cache_hit(self):
        entry = self.fresh_entry()
        entry['compilation']['reused_method_ids'] = [24]
        with self.assertRaisesRegex(ValueError, 'fresh compiler'):
            self.pair_entry(entry)

    def select(self, demand, batch, machine):
        return M.demand_objects(demand, batch, self.replay, self.reports, machine,
                                known={'external'}, diagnostics={'pending', 'boom_m37'},
                                artifact=artifact, checked=checked, read_coff=self.coff)

    def callback_inputs(self, order=(90, 37)):
        request, batch, machine = self.demand_inputs()
        batch.update(actual_graph_installed=False)
        self.replay.update(actual_build='build', actual_PE='image')
        machine.update(actual_build='build', actual_PE='image', qualified_source='old replay')
        methods = {m['UID']: m for m in self.replay['original_methods']}
        sources = {u['UID']: u['assembly'] for u in machine['units']}
        rows = {row['method_id']: row for row in batch['compiler_requests']}
        request.update(actual_graph_installed=False, actual_build='next', actual_PE='next image',
                       entry='later', implementation_ids=list(order), compiler_requests=[rows[i] for i in order])
        hit = dict(candidate=dict(self.replay, original_methods=[methods[i] for i in order]),
                   reused_method_ids=list(order), implementation_ids=list(order), source='old replay',
                   compiler_invocations=0, factories_installed=False, dispatch_emitted=False,
                   implementation_observed=False, assemblies=[sources[i] for i in order])
        return request, hit, batch, machine

    def callbacks(self, request, hit, batch, machine):
        return M.callback_objects(request, hit, batch, self.replay, self.reports, machine,
                                  known={'missing'}, diagnostics={'boom_m37', 'pending'},
                                  artifact=artifact, checked=checked, read_coff=self.coff)

    def test_callback_reuses_new_order_and_current_imports(self):
        result = self.callbacks(*self.callback_inputs())
        self.assertEqual([u['UID'] for u in result['units']], [90, 37])
        self.assertEqual(result['available_imports'], ['missing'])
        self.assertEqual(result['diagnostic_imports'], ['pending'])
        self.assertEqual(result['diagnostic_replacements_required'], ['boom_m37'])
        self.assertEqual(result['assembler_invocations'], 0)
        self.assertFalse(result['factories_installed'] or result['implementation_observed'])

    def test_callback_subset_excludes_previous_demand(self):
        result = self.callbacks(*self.callback_inputs((90,)))
        self.assertEqual(result['prefetched_method_ids'], [37])
        self.assertTrue(result['all_imports_resolved'])
        self.assertEqual(result['reused_method_ids'], [90])

    def test_callback_rejects_original_demand_duplicate_or_wrong_order(self):
        request, hit, batch, machine = self.callback_inputs()
        for ids in ([24], [37, 37], [37, 90], []):
            self.assertRaises(ValueError, self.callbacks, request, dict(hit, reused_method_ids=ids), batch, machine)
        self.assertRaises(ValueError, self.callbacks, request, hit, dict(batch, demand_count=2), machine)

    def test_callback_rejects_wrong_image_or_prior_execution(self):
        request, hit, batch, machine = self.callback_inputs()
        for edit in (dict(actual_PE='changed'), dict(actual_build='changed'),
                     dict(qualified_source='other'), dict(executed=True)):
            self.assertRaises(ValueError, self.callbacks, request, hit, batch, dict(machine, **edit))
        for edit in (dict(factories_installed=True), dict(implementation_observed=True),
                     dict(compiler_invocations=1), dict(dispatch_emitted=True)):
            self.assertRaises(ValueError, self.callbacks, request, dict(hit, **edit), batch, machine)
        self.assertRaises(ValueError, self.callbacks, dict(request, dispatch_rows_pruned=True), hit, batch, machine)

    def test_callback_rejects_changed_code_or_assembly(self):
        request, hit, batch, machine = self.callback_inputs()
        changed = dict(hit['candidate'], original_methods=hit['candidate']['original_methods'][::-1])
        self.assertRaises(ValueError, self.callbacks, request, dict(hit, candidate=changed), batch, machine)
        self.assertRaises(ValueError, self.callbacks, request, dict(hit, assemblies=hit['assemblies'][::-1]),
                          batch, machine)
        request['compiler_requests'][0] = dict(request['compiler_requests'][0], code_sha256='different')
        self.assertRaises(ValueError, self.callbacks, request, hit, batch, machine)

    def test_callback_rechecks_object_bytes(self):
        request, hit, batch, machine = self.callback_inputs()
        unit, = [u for u in machine['units'] if u['UID'] == 90]
        checked(unit['canonical_object']).write_bytes(b'changed')
        self.assertRaises(ValueError, self.callbacks, request, hit, batch, machine)

    def virtual_inputs(self, count=1):
        request, hit, batch, machine = self.callback_inputs()
        del request['implementation_ids'], hit['implementation_ids']
        ids = hit['reused_method_ids']
        request.update(compiled=False, execution_inferred=False, demand_count=count,
                       prefetched_method_ids=ids[count:])
        site = dict(caller=9, PC=14, label='boom_batch_call_2_9_185', table=6, target=90)
        hit.update(virtual_site=site, entry=request['entry'], actual_build=request['actual_build'],
                   actual_PE=request['actual_PE'], demand_count=count)
        batch['virtual_lookahead_sites'] = [dict(observed=False, table=6, label=site['label'], target=90,
                                                  occurrences=[dict(caller=9, PC=14)])]
        return request, hit, batch, machine

    def virtual(self, request, hit, batch, machine):
        return M.virtual_objects(request, hit, batch, self.replay, self.reports, machine,
                                 known={'missing'}, diagnostics={'boom_m37', 'pending'},
                                 artifact=artifact, checked=checked, read_coff=self.coff)

    def pin(self, name, value):
        path = self.root / (name + '.json')
        path.write_text(json.dumps(value))
        return artifact(path)

    def cached_entry(self, count=1):
        request, hit, plan, machine = self.virtual_inputs(count)
        report = dict(self.reports[0], methods=[r['methods'][0] for r in self.reports],
                      requests=3, assembly_emitted=3)
        replay = dict(self.replay, plan=self.pin('plan', plan), report=self.pin('report', report),
                      prefetched_method_ids=plan['prefetched_method_ids'], linked=False, executed=False)
        hit['source'] = self.pin('source', replay)
        machine.update(qualified_source=hit['source'], plan=plan)
        demand = dict(request, compiler_requests=request['compiler_requests'][:count])
        stop = dict(actual_build='next', actual_PE='next image', actual_observation='later')
        route = dict(kind='bytecode', request=dict(demand, compiler_requests=demand['compiler_requests'][:1]),
                     stop=stop)
        return dict(route=route, demand=demand, batch=request, compilation=hit), self.pin('machine', machine)

    def reuse_entry(self, result, machine):
        return M.reuse_entry(result, machine, known={'missing'}, diagnostics={'boom_m37', 'pending'},
                             artifact=artifact, checked=checked, read_coff=self.coff)

    def test_pinned_entry_rechecks_only_current_objects(self):
        entry, machine = self.cached_entry()
        with mock.patch.object(M, '_run') as assembler:
            selected = self.reuse_entry(entry, machine)
            assembler.assert_not_called()
        self.assertEqual(selected['reused_method_ids'], [90])
        self.assertEqual(selected['prefetched_method_ids'], [37])
        self.assertEqual(selected['available_imports'], ['missing'])
        self.assertEqual(selected['assembler_invocations'], 0)

    def test_pinned_entry_keeps_class_dependencies_in_demand(self):
        selected = self.reuse_entry(*self.cached_entry(2))
        self.assertEqual(selected['reused_method_ids'], [90, 37])
        self.assertEqual(selected['diagnostic_imports'], ['pending'])

    def test_pinned_entry_rejects_a_different_replay_or_plan(self):
        entry, ref = self.cached_entry()
        machine = json.loads(checked(ref).read_bytes())
        for edit in (dict(qualified_source='different'), dict(plan={})):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                self.reuse_entry(entry, self.pin('other', dict(machine, **edit)))

    def test_pinned_entry_rejects_a_changed_observation(self):
        entry, ref = self.cached_entry()
        entry['route']['stop']['actual_observation'] = 'other'
        with self.assertRaisesRegex(ValueError, 'observed entry'):
            self.reuse_entry(entry, ref)

    def test_pinned_entry_rechecks_archive_bytes(self):
        entry, ref = self.cached_entry()
        for name in ('machine', 'source', 'plan', 'report'):
            path = self.root / (name + '.json')
            data = path.read_bytes()
            path.write_bytes(b'{}')
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Different bytes'):
                self.reuse_entry(entry, ref)
            path.write_bytes(data)

    def test_virtual_only_admits_the_current_demand(self):
        result = self.virtual(*self.virtual_inputs())
        self.assertEqual(result['reused_method_ids'], [90])
        self.assertEqual([u['UID'] for u in result['units']], [90])
        self.assertEqual(result['prefetched_method_ids'], [37])
        self.assertEqual(result['assembler_invocations'], 0)
        self.assertFalse(result['linked'] or result['executed'] or result['implementation_observed'])

    def test_virtual_reclassifies_imports_for_the_current_image(self):
        result = self.virtual(*self.virtual_inputs(count=2))
        self.assertEqual(result['reused_method_ids'], [90, 37])
        self.assertEqual(result['available_imports'], ['missing'])
        self.assertEqual(result['diagnostic_imports'], ['pending'])
        self.assertEqual(result['diagnostic_replacements_required'], ['boom_m37'])

    def test_virtual_rejects_stale_entry_or_boundary(self):
        request, hit, batch, machine = self.virtual_inputs()
        for edit in (dict(entry='other'), dict(actual_build='old'), dict(actual_PE='old'),
                     dict(demand_count=True), dict(demand_count=2), dict(prefetched_method_ids=[]),
                     dict(execution_inferred=True), dict(compiled=True)):
            self.assertRaises(ValueError, self.virtual, dict(request, **edit), hit, batch, machine)

    def test_virtual_rejects_changed_binding(self):
        request, hit, batch, machine = self.virtual_inputs()
        for edit in (dict(caller=8), dict(PC=15), dict(label='other'), dict(table=7), dict(target=37)):
            altered = dict(hit, virtual_site=dict(hit['virtual_site'], **edit))
            self.assertRaises(ValueError, self.virtual, request, altered, batch, machine)

    def test_virtual_checks_canonical_object_again(self):
        request, hit, batch, machine = self.virtual_inputs()
        unit, = [u for u in machine['units'] if u['UID'] == 90]
        checked(unit['canonical_object']).write_bytes(b'changed')
        self.assertRaises(ValueError, self.virtual, request, hit, batch, machine)

    def test_demand_separates_speculative_dependencies(self):
        result = self.select(*self.demand_inputs())
        self.assertEqual([u['UID'] for u in result['units']], [24])
        self.assertEqual([m['UID'] for m in result['original_methods']], [24])
        self.assertEqual(result['diagnostic_imports'], ['boom_m37'])
        self.assertEqual(result['diagnostic_replacements_required'], [])
        self.assertEqual(result['prefetched_method_ids'], [37, 90])
        self.assertEqual(result['available_imports'], ['external'])
        self.assertFalse(result['all_imports_resolved'])
        self.assertEqual((result['assembly_emitted'], result['Code_bytes'], result['original_PCs']), (1, 1, 1))

    def test_demand_follows_request_order_across_object_order(self):
        result = self.select(*self.demand_inputs((37, 24, 90), 2))
        self.assertEqual([u['UID'] for u in result['units']], [37, 24])
        self.assertEqual(result['diagnostic_replacements_required'], ['boom_m37'])
        self.assertEqual(result['diagnostic_imports'], ['pending'])
        self.assertEqual(result['absent_imports'], [])
        self.assertFalse(result['linked'] or result['executed'] or result['actual_graph_installed'])

    def test_demand_full_batch_preserves_classification(self):
        demand, batch, machine = self.demand_inputs(count=3)
        result = self.select(demand, batch, machine)
        for key in ('assembly_emitted', 'units', 'diagnostic_imports', 'available_imports',
                    'absent_imports', 'original_PCs', 'Code_bytes', 'diagnostic_replacements_required'):
            self.assertEqual(result[key], machine[key])
        self.assertEqual(result['prefetched_method_ids'], [])

    def test_demand_rejects_different_entry_or_image(self):
        demand, batch, machine = self.demand_inputs()
        for changes in (dict(entry='other'), dict(actual_build='other'), dict(actual_PE='other'),
                        dict(dispatch_rows_pruned=True), dict(linked=True), dict(executed=True)):
            self.assertRaises(ValueError, self.select, demand, dict(batch, **changes), machine)

    def test_demand_rejects_changed_boundary(self):
        demand, batch, machine = self.demand_inputs()
        for changes in (dict(demand_count=True), dict(demand_count=0), dict(demand_count=2),
                        dict(prefetched_method_ids=[90, 37]), dict(calls=[]),
                        dict(compiler_requests=batch['compiler_requests'][::-1])):
            self.assertRaises(ValueError, self.select, demand, dict(batch, **changes), machine)

    def test_demand_checks_prefetched_code_identity(self):
        demand, batch, machine = self.demand_inputs()
        batch['compiler_requests'][1]['code_sha256'] = 'different'
        self.assertRaisesRegex(ValueError, 'original Code', self.select, demand, batch, machine)

    def test_demand_refuses_missing_or_duplicated_objects(self):
        demand, batch, machine = self.demand_inputs()
        units = machine['units']
        for rows in (units[:-1], units[:2] + units[:1]):
            self.assertRaises(ValueError, self.select, demand, batch, dict(machine, units=rows))

    def test_demand_rechecks_imports_and_canonical_bytes(self):
        demand, batch, machine = self.demand_inputs()
        unit = machine['units'][0]
        with mock.patch.dict(unit, imports=[]):
            self.assertRaisesRegex(ValueError, 'changed since assembly', self.select, demand, batch, machine)
        Path(unit['canonical_object']['path']).write_bytes(b'changed')
        self.assertRaisesRegex(ValueError, 'Different bytes', self.select, demand, batch, machine)

    def test_both_orders_and_import_boundaries(self):
        with mock.patch.object(M, 'MAX_FILES', 2):
            proof = self.run_pair(self.emit)
        self.assertEqual([run['methods'] for run in proof['runs']], [[24, 37], [37, 24], [90], [90]])
        self.assertEqual(proof['assembly_emitted'], 3)
        self.assertEqual(proof['original_PCs'], 3)
        self.assertEqual(proof['Code_bytes'], 3)
        self.assertEqual(proof['available_imports'], ['external'])
        self.assertEqual(proof['absent_imports'], ['missing'])
        self.assertEqual(proof['diagnostic_imports'], ['pending'])
        self.assertEqual(proof['diagnostic_replacements_required'], ['boom_m37'])
        self.assertFalse(proof['all_imports_resolved'] or proof['linked'] or proof['executed'])
        for unit in proof['units']:
            self.assertFalse(checked(unit['object']).samefile(checked(unit['canonical_object'])))

    def test_command_budget_includes_quotes_surrogate_pairs_and_terminator(self):
        names = [Path('a b') / f'\U0001f310-{uid}.asm' for uid in range(3)]
        limit = M._length(self.tool, names[:2])
        self.assertEqual(limit, len(M.subprocess.list2cmdline(M._arguments(self.tool, names[:2]))) + 3)
        with mock.patch.object(M, 'MAX_COMMAND_UNITS', limit):
            self.assertEqual(list(M._groups(self.tool, names)), [names[:2], names[2:]])
            with self.assertRaisesRegex(ValueError, 'budget'):
                list(M._groups(self.tool, [Path('x' * (limit + 1))]))

    def test_failed_or_admitted_method_rejected_before_launch(self):
        for key, value in (('failed_methods', [37]), ('method_machine_admitted', True),
                           ('actual_graph_installed', True), ('nominal_ids_unchanged', False)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                M._sources(dict(self.replay, **{key: value}), self.reports, checked)

    def test_repeat_or_gap_between_reports(self):
        for batch in (self.reports[:-1], self.reports + self.reports[:1]):
            with self.assertRaises(ValueError):
                M._sources(self.replay, batch, checked)

    def test_method_must_match_class_and_code(self):
        row = self.reports[0]['methods'][0]
        for item, key, value in ((row, 'class_id', 10), (row['method'], 'code_sha256', 'wrong'),
                                  (row['method'], 'descriptor', '(D)V'), (row['method'], 'operand_verified', False)):
            with mock.patch.dict(item, {key: value}), self.assertRaises(ValueError):
                self.sources()

    def test_method_path_and_source_bytes_are_pinned(self):
        row = self.reports[0]['methods'][0]
        with mock.patch.dict(row, assembly=self.reports[1]['methods'][0]['assembly']), self.assertRaises(ValueError):
            self.sources()
        path = checked(row['assembly'])
        path.write_bytes(b'changed')
        row['assembly'] = artifact(path)
        with self.assertRaisesRegex(ValueError, 'assembly changed'):
            self.sources()

    def test_second_object_must_be_independent_and_identical(self):
        def changed(tool, paths, directory):
            result = self.emit(tool, paths, directory)
            if directory.name == 'canonical':
                (directory / 'method-24.obj').write_bytes(b'different')
            return result
        with self.assertRaisesRegex(ValueError, 'COFF'):
            self.run_pair(changed)
        ref = self.reports[0]['methods'][0]['assembly']
        path = checked(ref)
        with self.assertRaisesRegex(ValueError, 'Independent'):
            M._pair(24, ref, path, path, artifact=artifact, checked=checked, read_coff=self.coff)

    def test_input_changed_while_assembler_was_running(self):
        def change(tool, paths, directory):
            result = self.emit(tool, paths, directory)
            if directory.name == 'canonical':
                paths[0].write_bytes(b'changed in flight')
            return result
        with self.assertRaisesRegex(ValueError, 'Different bytes'):
            self.run_pair(change)

    def test_symbol_collisions_and_partial_pairs(self):
        proof = self.run_pair(self.emit)
        units = proof['units']
        for known, diagnostics in (({'boom_m37'}, set()), ({'pending'}, {'pending'})):
            with self.assertRaises(ValueError):
                M.classify(units, known, diagnostics)
        for rows in (units + units[:1], [dict(units[0], complete_COFF_equal=False)], []):
            with self.assertRaises(ValueError):
                M.classify(rows, set(), set())


if __name__ == '__main__':
    unittest.main()
