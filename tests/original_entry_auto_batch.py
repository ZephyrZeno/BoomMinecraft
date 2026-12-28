"""Replay ordinary and dynamic call sites through the same batch entry point."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import original_entry_lambda_batch as lambdas
import original_entry_interface_batch as interfaces
import original_entry_next_batch as entries
import original_int_getter_batch as getters
import original_class_return_batch as returns
import original_release_batch as releases


spec = spec_from_file_location(
    'entry_auto', Path(__file__).resolve().parents[1] / 'scripts/original-entry-auto-batch.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Routing(unittest.TestCase):
    def setUp(self):
        self.fx = lambdas.LambdaEntry()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.owner = dict(role='remaining-original-diagnostics')
        self.runs = {tag: entries.run(tag, 0xb001, 54, []) for tag in 'abc'}

    def prepare(self, **options):
        with patch.object(M, 'LAMBDA', lambdas.M):
            return M.prepare(self.fx, self.fx.selection, self.runs, self.owner,
                             self.fx.text, self.fx.raw, **options)

    def callback_objects(self, text=None):
        owner = dict(self.owner, assembly_sha256=sha256(self.fx.text.encode('ascii')).hexdigest())
        with patch.object(M, 'LAMBDA', lambdas.M):
            return M.callback_objects(self.fx, self.fx.selection, self.runs, owner,
                                      self.fx.text if text is None else text, self.fx.raw, batches=(),
                                      known=set(), diagnostic_symbols=set(), read_assembly=None, save_data=None)

    def test_callback_imports_replays_original_evidence_before_loading_code(self):
        self.owner['assembly_sha256'] = sha256(self.fx.text.encode('ascii')).hexdigest()
        stop = self.prepare()['stop']
        with patch.object(M, '_load') as load:
            out = self.callback_objects()
        load.assert_called_once_with('original-callback-imports')
        project = load.return_value.project
        self.assertIs(out, project.return_value)
        self.assertEqual(project.call_args.args, (lambdas.M, self.fx, self.fx.selection, stop, ()))
        self.assertEqual(project.call_args.kwargs['diagnostics'], self.fx.text)
        self.assertEqual(set(stop['corroboration']), set(self.runs))

    def test_callback_imports_rejects_stale_bank_or_different_image_before_projection(self):
        with patch.object(M, '_load') as load:
            with self.assertRaises(ValueError):
                self.callback_objects(self.fx.text + '\n')
            self.runs['c']['observation']['actual_PE'] = 'changed'
            with self.assertRaises(ValueError):
                self.callback_objects()
        load.assert_not_called()

    def test_cold_start_replays_all_reports_then_compiles_original_dependencies(self):
        with patch.object(M, 'LAMBDA', lambdas.M), \
                patch.object(lambdas.M.D.REPLAY, '_compile_rows', return_value=dict(candidate={})) as compile_rows:
            result = M.compile_entry(self.fx, self.fx.selection, self.runs, self.owner, self.fx.text, self.fx.raw,
                                     compiler=None, lock=None, jdk=None, ir=None, work=None,
                                     classes=self.fx.classes, workers=2, max_methods=8)
        compile_rows.assert_called_once()
        self.assertEqual(compile_rows.call_args.args, (result['batch']['compiler_requests'],))
        self.assertEqual(compile_rows.call_args.kwargs['workers'], 2)
        self.assertEqual(result['compilation']['implementation_ids'], [11])
        self.assertEqual(result['compilation']['compiler_invocations'], 1)
        self.assertEqual(result['compilation']['reused_method_ids'], [])
        self.assertFalse(result['compilation']['factories_installed'])
        self.assertFalse(result['compilation']['dispatch_emitted'])
        self.assertFalse(result['compilation']['implementation_observed'])

    def test_replay_does_not_compile_a_changed_batch(self):
        route = self.prepare()
        route['request']['compiler_requests'][0]['method_id'] += 1
        with patch.object(M, 'LAMBDA', lambdas.M), patch.object(M, 'prepare', return_value=route), \
                patch.object(lambdas.M.D.REPLAY, '_compile_rows') as compile_rows:
            with self.assertRaises(ValueError):
                M.compile_entry(self.fx, self.fx.selection, self.runs, self.owner, self.fx.text, self.fx.raw,
                                compiler=None, lock=None, jdk=None, ir=None, work=None, classes=self.fx.classes)
        compile_rows.assert_not_called()

    def test_discovery_prefix_compiles_only_new_code_and_cannot_admit_objects(self):
        rows = self.prepare()['request']['compiler_requests']
        args = self.fx, self.fx.selection, self.runs, self.owner, self.fx.text, self.fx.raw
        with patch.object(M, 'LAMBDA', lambdas.M), patch.object(lambdas.M.D.REPLAY, '_compile_rows') as run:
            single = M.precompile_lambda(*args, workers=1)
            run.assert_called_once_with(rows, read_class=self.fx.raw, workers=1)
            self.assertEqual(single['compiler_requests'], rows)
            self.assertEqual(single['layers'], [1])
            self.assertFalse(single['linked'] or single['executed'] or single['runtime_admission_complete'])
            hit = M.precompile_lambda(*args, previously_requested=rows)
            self.assertIsNone(hit['compilation'])
            self.assertEqual(hit['previous_method_ids'], [11])
            for wrong in (rows * 2, [dict(rows[0], code_sha256='0' * 64)], [dict(rows[0], method_id=12)]):
                with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                    M.precompile_lambda(*args, previously_requested=wrong)
            run.assert_called_once()

    def test_resolution_walk_large_prefix_preserves_order_and_partition_failures(self):
        compiler = M.LAMBDA.D.REPLAY
        rows = [dict(method_id=i) for i in range(4100)]

        def limited(*args, on_lambda_methods, **options):
            on_lambda_methods(rows[:6])
            on_lambda_methods(rows[6:])
            raise M.LAMBDA.DependencyLimit([4200])

        def compile_rows(requests, **options):
            emitted = [dict(UID=r['method_id']) for r in requests if r['method_id'] != 4098]
            failures = [dict(UID=4098, diagnostic='absent')] if len(emitted) < len(requests) else []
            return dict(candidate=dict(verified=True, Source_only=True, nominal_ids_unchanged=True,
                        method_machine_admitted=False, actual_graph_installed=False, full_game_ready=False,
                        original_methods=emitted, failed_methods=failures, missing_class_call_sites=[]))

        with TemporaryDirectory() as directory, patch.object(M, 'prepare', side_effect=limited), \
                patch.object(compiler, '_compile_rows', side_effect=compile_rows) as run:
            result = M.precompile_lambda(self.fx, self.fx.selection, self.runs, self.owner,
                                         self.fx.text, self.fx.raw, max_methods=4100, work=Path(directory) / 'parts')
        self.assertEqual([call.args[0] for call in run.call_args_list], [rows[:4096], rows[4096:]])
        self.assertEqual(result['compiler_invocations'], 2)
        self.assertEqual(result['scheduled_method_ids'], list(range(4100)))
        self.assertEqual(result['deferred_UIDs'], [4200])
        self.assertEqual(result['compilation']['candidate']['failed_methods'], [dict(UID=4098, diagnostic='absent')])
        self.assertFalse(result['actual_graph_installed'] or result['runtime_admission_complete'])

    def test_resolution_walk_source_limit_is_independent_of_the_executable_limit(self):
        args = self.fx, self.fx.selection, self.runs, self.owner, self.fx.text, self.fx.raw
        with patch.object(M, 'LAMBDA', lambdas.M):
            plan = M.lambda_schedule(*args, max_methods=8192)
            self.assertEqual(plan['scheduled_method_ids'], [11])
            self.assertEqual(plan['deferred_UIDs'], [])
            self.assertRaises(ValueError, M.prepare, *args, max_methods=8192)
            self.assertRaises(ValueError, M.lambda_schedule, *args, max_methods=1_000_001)
            self.assertRaises(ValueError, M.lambda_schedule, *args, paired_batches=[({}, {})])
            self.assertRaisesRegex(ValueError, 'another entry image', M.lambda_schedule, *args,
                                   paired_batches=[(dict(actual_build='wrong', actual_PE='wrong'), {})],
                                   read_assembly=lambda ref: b'')

    def test_resolution_walk_validates_each_pair_before_reusing_a_generator(self):
        args = self.fx, self.fx.selection, self.runs, self.owner, self.fx.text, self.fx.raw
        observed = next(iter(self.runs.values()))['observation']
        paired = [(dict(actual_build=observed['actual_build'], actual_PE=observed['actual_PE']), {})]
        # Missing compilation evidence must still fail when the first pass
        # through the pairs has already checked the entry image.
        with patch.object(M, 'LAMBDA', lambdas.M):
            with self.assertRaises((KeyError, ValueError)):
                M.lambda_schedule(*args, paired_batches=iter(paired), read_assembly=lambda ref: b'')
            empty = self.fx, self.fx.selection, {}, self.owner, self.fx.text, self.fx.raw
            self.assertRaises(ValueError, M.lambda_schedule, *empty, paired_batches=paired,
                              read_assembly=lambda ref: b'')
        route = self.prepare()
        batch = dict(route['request'], prefetch_only=True)
        verified = lambdas.M.D.REPLAY._verified_rows
        self.assertRaisesRegex(ValueError, 'cannot admit', verified, route['stop'], batch)
        self.assertEqual(verified(route['stop'], batch, prefetch=True), batch['compiler_requests'])

    def test_resolution_walk_class_stop_retains_only_staged_requests(self):
        rows = self.prepare()['request']['compiler_requests']
        args = self.fx, self.fx.selection, self.runs, self.owner, self.fx.text, self.fx.raw
        obs = next(iter(self.runs.values()))['observation']
        pairs = [(dict(actual_build=obs['actual_build'], actual_PE=obs['actual_PE']), {})]
        reach = M._load('original-replay-reachability')
        state = dict(class_id=4, name='demo/Child', source_sha256='b' * 64,
                     diagnostic='Definition required: demo/Parent')

        def pending(*args, on_lambda_methods, **options):
            on_lambda_methods(rows)
            raise reach.PendingDefinition(state, 'demo/Parent')

        replay = SimpleNamespace(failed=[14], scheduled=lambda requests: [])
        with patch.object(M, '_load', return_value=reach), patch.object(reach, 'Replay', return_value=replay), \
                patch.object(M, 'prepare', side_effect=pending) as prepare, \
                patch.object(M.LAMBDA.D.REPLAY, '_compile_rows') as run:
            result = M.precompile_lambda(*args, paired_batches=pairs, read_assembly=lambda ref: b'')
            self.assertEqual(result['unresolved_class']['missing'], 'demo/Parent')
            self.assertEqual(result['prior_failures'], [14])
            self.assertFalse(result['dependency_walk_complete'] or result['runtime_admission_complete'])
            self.assertEqual(result['deferred_UIDs'], [])
            self.assertRaises(ValueError, M.precompile_lambda, *args)
            prepare.side_effect = ValueError('identity failure')
            self.assertRaisesRegex(ValueError, 'identity failure', M.precompile_lambda, *args,
                                   paired_batches=pairs, read_assembly=lambda ref: b'')
            run.assert_called_once_with(rows, read_class=self.fx.raw)

    def test_resolution_walk_partition_limit_checks_encoded_bytes(self):
        compiler = M.LAMBDA.D.REPLAY
        rows = [dict(method_id=i, name='名称') for i in (7, 8)]
        with patch.object(compiler, 'MAX_REQUEST_BYTES', len(compiler._encoded(rows)) - 1), \
                patch.object(compiler, '_compile_rows') as run:
            self.assertEqual(compiler._partitions(rows), [[rows[0]], [rows[1]]])
            self.assertRaises(ValueError, compiler.compile_partitions, [rows], work=None, plan={})
            self.assertRaises(ValueError, compiler.compile_partitions, [[rows[0]], [rows[0]]], work=None, plan={})
            run.assert_not_called()

    def test_discovery_prefix_keeps_budget_and_propagates_other_failures(self):
        rows = self.prepare()['request']['compiler_requests']
        next_row = dict(rows[0], method_id=12)

        def limited(*args, on_lambda_methods, **options):
            on_lambda_methods(rows)
            on_lambda_methods([next_row])
            raise M.LAMBDA.DependencyLimit([13, 14])

        args = self.fx, self.fx.selection, self.runs, self.owner, self.fx.text, self.fx.raw
        with patch.object(M, 'prepare', side_effect=limited) as prepare, \
                patch.object(M.LAMBDA.D.REPLAY, '_compile_rows') as run:
            result = M.precompile_lambda(*args, previously_requested=rows, max_methods=2)
            self.assertEqual(result['deferred_UIDs'], [13, 14])
            self.assertEqual(result['layers'], [1, 1])
            self.assertEqual(result['previous_method_ids'], [11])
            run.assert_called_once_with([next_row], read_class=self.fx.raw)
            self.assertRaises(ValueError, M.precompile_lambda, *args, max_methods=1)
            prepare.side_effect = ValueError('changed input')
            with self.assertRaisesRegex(ValueError, 'changed input'):
                M.precompile_lambda(*args)
            run.assert_called_once()

    def test_static_lambda_uses_one_original_body_and_three_reports(self):
        with patch.object(M.ENTRY, 'prepare', side_effect=AssertionError('method route')):
            result = self.prepare()
        self.assertEqual(result['kind'], 'static-lambda')
        self.assertEqual(result['request']['implementation_ids'], [11])
        self.assertEqual(result['stop']['corroboration'], {k: 'entry-' + k for k in 'abc'})
        self.assertFalse(result['stop']['implementation_observed'])
        self.assertFalse(result['request']['factories_installed'])
        self.assertEqual([f['observed'] for f in result['stop']['factories']], [True, False])

    def test_serializable_comparator_keeps_corroboration_without_recompiling_the_body(self):
        comparator = M._load('original-comparator-factory-source')
        dynamic = dict(bootstrap=comparator.ALT, descriptor=comparator.INT_FACTORY)
        raw = SimpleNamespace(symbol=lambda cp: {'InvokeDynamic': dynamic})
        self.fx.classes[0]['name'] = comparator.OWNER
        load = M._load

        def module(name):
            return comparator if name == 'original-comparator-factory-source' else load(name)

        with patch.object(M, '_load', side_effect=module), patch.object(self.fx, 'raw', return_value=raw), \
                patch.object(comparator, 'resolve', return_value={'routing': {}}) as resolve, \
                patch.object(lambdas.M, 'prepare', side_effect=AssertionError('ordinary lambda')):
            result = self.prepare()
            self.assertEqual(result['kind'], 'serializable-comparator')
            self.assertIsNone(result['request'])
            self.assertEqual(result['stop']['corroboration'], {k: 'entry-' + k for k in 'abc'})
            resolve.assert_called_once()
            self.runs['c'] = entries.run('c', 0xb001, 55, [])
            self.assertRaises(ValueError, self.prepare)

    def test_different_image_or_execution(self):
        for key, value in [('actual_build', 'stale'), ('actual_PE', 'other'), ('execution', 'execution-a')]:
            with self.subTest(key=key), patch.dict(self.runs['b']['observation'], {key: value}):
                self.assertRaises(ValueError, self.prepare)

    def test_different_diagnostic_or_initializer_failure(self):
        self.runs['c'] = entries.run('c', 0xb001, 55, [])
        self.assertRaises(ValueError, self.prepare)
        self.runs['c'] = entries.run('c', 0xb001, 54, [dict(kind=0xb001, class_id=3)])
        self.assertRaises(ValueError, self.prepare)

    def test_missing_or_ambiguous_source_row(self):
        original = self.fx.text
        for changed in (original + lambdas.stub(54, 8), lambdas.stub(55, 9),
                        original.replace('54,3,0,10,8,186', '54,3,0,10,9,186')):
            with self.subTest(text=changed):
                self.fx.text = changed
                self.assertRaises(ValueError, self.prepare)

    def test_rejects_bad_bootstrap_without_retrying_as_method(self):
        with patch.object(lambdas.M.STATIC, 'site', side_effect=ValueError('bad bootstrap')), \
                patch.object(M.ENTRY, 'prepare', side_effect=AssertionError('method route')):
            self.assertRaisesRegex(ValueError, 'bad bootstrap', self.prepare)

    def test_honours_batch_limits(self):
        self.assertRaises(ValueError, self.prepare, max_methods=0)

    def test_original_method_uses_existing_resolver(self):
        fixture = entries.NextBatch()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        with patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value={}):
            result = M.prepare(fixture.fx, fixture.fx.selection, fixture.runs, fixture.owner,
                               fixture.fx.text, lambda row: fixture.fx.blobs[row['id']])
        self.assertEqual(result['kind'], 'bytecode')
        self.assertEqual(result['request']['direct_method_ids'], [11])

    def test_runtime_context_does_not_read_a_method_row(self):
        runs = {'a': entries.run('a', 20, 0, [])}
        with patch.object(M.ENTRY, 'prepare', return_value='runtime') as resolver:
            self.assertEqual(M.prepare(self.fx, self.fx.selection, runs, self.owner, '', self.fx.raw), 'runtime')
            resolver.assert_called_once()


class InitializerFactory(unittest.TestCase):
    """Use real ABI reports and bytecode walking with the small lambda symbol fixture."""
    def setUp(self):
        self.fx = fx = lambdas.LambdaEntry()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        # Main reports getstatic at 0. The failed class records a call at 6
        # in a different class, the owner of the invokedynamic instruction.
        fx.code = b'\xb2\x00\x01\x57\x00\x00' + fx.code[6:]
        fx.select_caller()
        self.blob = b'factory caller fixture'
        digest = lambdas.sha256(self.blob).hexdigest()
        fx.classes[0]['origin']['sha256'] = digest
        fx.selection['selected_methods']['10']['source_sha256'] = digest
        self.runs = {tag: entries.run(tag, 0xb001, 55, [
            dict(kind=0xb001, class_id=3, UID=10, PC=6, depth=2)]) for tag in 'abc'}
        self.owner = dict(role='remaining-original-diagnostics')

    def prepare(self):
        with patch.object(M, 'LAMBDA', lambdas.M), patch.object(
                M.ENTRY.DIAG.CODE.IR, 'Source', return_value=self.fx.raw(self.fx.classes[0])):
            return M.prepare(self.fx, self.fx.selection, self.runs, self.owner, self.fx.text,
                             lambda cls: self.blob)

    def shared_initializer(self):
        fx = self.fx
        fx.symbol['bootstrap']['owner'] = lambdas.M.STATIC.C.BOOTSTRAP
        fx.classes.append(dict(id=1, name='p/Child', method_ids=[], origin=dict(fx.classes[0]['origin'])))
        fx.selection['selected_methods']['10']['name'] = '<clinit>'
        fx.methods[0].update(name='<clinit>', access=8)
        raw = fx.raw(fx.classes[0])
        raw.parent = None
        raw.text = lambda _: '(Ljava/lang/Object;)Ljava/lang/Object;'
        raw.code = lambda method: dict(bytes=fx.code if method['name'] == '<clinit>' else fx.impl)
        self.child = SimpleNamespace(name='p/Child', parent='p/Host')
        fx.raw = lambda cls: [raw, self.child][cls['id']]
        fx.lookup = lambda loader, name: next((cls for cls in fx.classes if cls['name'] == name
                                               and cls['origin']['loader'] == loader), None)

        def site(*args):
            contract = fx.site(*args)
            contract['source_instruction']['name'] = '<clinit>'
            return contract

        lambdas.M.STATIC.site = site
        for tag, run in self.runs.items():
            rows = run['observation']['class_failures']['rows']
            rows[:] = [dict(rows[0], class_id=cid) for cid in ([0, 1] if tag == 'b' else [1, 0])]
            run['observation']['class_failures']['failed'] = 2

    def test_shared_initializer_keeps_each_failure_and_selects_owner(self):
        self.shared_initializer()
        before = deepcopy(self.runs)
        result = self.prepare()
        stop = result['stop']
        self.assertEqual(stop['site']['class_id'], 0)
        self.assertEqual(stop['site']['PC'], 6)
        self.assertEqual([row['class_id'] for row in stop['failures']], [0, 1])
        self.assertEqual(stop['class_failure_locations'][0], stop['class_failure_locations'][1])
        self.assertEqual(stop['original_Context']['PC'], 0)
        self.assertEqual(result['request']['implementation_ids'], [11])
        self.assertFalse(stop['implementation_observed'])
        self.assertEqual(self.runs, before)

    def test_shared_initializer_requires_direct_ancestry(self):
        self.shared_initializer()
        self.child.parent = 'p/Other'
        self.assertRaisesRegex(ValueError, 'Disconnected', self.prepare)

    def test_shared_initializer_rejects_loader_change(self):
        self.shared_initializer()
        self.fx.classes[1]['origin']['loader'] = 'different'
        self.assertRaisesRegex(ValueError, 'loader', self.prepare)

    def test_shared_initializer_rejects_normal_method(self):
        self.shared_initializer()
        self.fx.selection['selected_methods']['10']['name'] = 'run'
        self.assertRaisesRegex(ValueError, 'static initializer', self.prepare)

    def test_shared_initializer_rechecks_instruction_in_every_run(self):
        self.shared_initializer()
        self.runs['c']['observation']['class_failures']['rows'][0]['PC'] += 1
        self.assertRaisesRegex(ValueError, 'Conflicting factory locations', self.prepare)

    def test_shared_initializer_requires_same_chain_across_runs(self):
        self.shared_initializer()
        failures = self.runs['b']['observation']['class_failures']
        failures['rows'].pop()
        failures['failed'] = 1
        self.assertRaisesRegex(ValueError, 'evidence differs', self.prepare)

    def test_nested_instruction_selected_with_outer_report_intact(self):
        before = deepcopy(self.runs)
        result = self.prepare()
        stop = result['stop']
        self.assertEqual(result['kind'], 'static-lambda')
        self.assertEqual(stop['original_Context'], before['a']['observation']['original_Context'])
        self.assertEqual(stop['original_Context']['PC'], 0)
        self.assertEqual(stop['site']['PC'], 6)
        self.assertEqual(stop['class_failure_locations'][3]['original']['ClassID'], 0)
        self.assertEqual(stop['diagnostic']['DWORDs'], [55, 3, 0, 10, 9, 186])
        self.assertEqual(result['request']['implementation_ids'], [11])
        self.assertFalse(stop['implementation_observed'])
        self.assertEqual(before, self.runs)

    def test_inconsistent_reports(self):
        self.runs['c']['observation']['class_failures']['rows'][0]['PC'] = 0
        self.assertRaises(ValueError, self.prepare)

    def test_ambiguous_deepest_caller(self):
        for run in self.runs.values():
            failures = run['observation']['class_failures']
            failures['rows'].append(dict(failures['rows'][0], class_id=4))
            failures['failed'] = 2
        self.assertRaises(ValueError, self.prepare)

    def test_invalid_failure_cannot_reuse_main(self):
        row = self.runs['a']['observation']['class_failures']['rows'][0]
        for field, value in [('depth', 0), ('UID', 99), ('PC', 1), ('kind', 0), ('class_id', -1)]:
            with self.subTest(field=field), patch.dict(row, {field: value}):
                self.assertRaises(ValueError, self.prepare)

    def test_disagreeing_class_bytes(self):
        self.blob += b'x'
        self.assertRaises(ValueError, self.prepare)

    def test_replay_rejects_changed_site(self):
        result = self.prepare()
        run = self.runs['a']
        stop = result['stop']
        changed = dict(stop, site=dict(stop['site'], depth=3))
        with patch.object(lambdas.M.D.REPLAY, '_compile_rows') as emit:
            with self.assertRaises(ValueError):
                lambdas.M.compile_batch(changed, result['request'], report=run['report'],
                    observation=run['observation'], receipt=run['receipt'], owner=self.owner,
                    assembly=self.fx.text, sources=self.fx, selection=self.fx.selection)
            emit.assert_not_called()


class CapturedConsumers(unittest.TestCase):
    def setUp(self):
        from original_captured_factories import void_consumer
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={})
        self.host = dict(id=0, name='p/Host', access=1, method_ids=[10, 11, 12],
                         origin=dict(loader='vanilla-application', sha256='a' * 64))
        self.classes = [self.host]
        self.bodies = [bytes.fromhex('01 ba00090000 57 b1'), bytes.fromhex('b80018 b1'), b'\xb1']
        self.plan = p = void_consumer(['[Lp/Host;'], ['D'] * 6)
        p.update(constant=9, binding_label='boom_batch_call_0_9_186',
                 source_instruction=dict(method=10, pc=1, name='run', descriptor='()V',
                                         code_sha256=sha256(self.bodies[0]).hexdigest()))
        p['host']['class_id'] = 0
        p['ordinary_target']['class_sha256'] = self.host['origin']['sha256']
        p['implementation_member'].update(class_id=0, method=11, class_sha256='a' * 64,
                                          code_sha256=sha256(self.bodies[1]).hexdigest())
        self.methods = [dict(name='run', descriptor='()V', access=9),
                        dict(name='forward', descriptor=p['implementation']['descriptor'], access=0x100a),
                        dict(name='work', descriptor='()V', access=10)]
        self.symbol = dict(name='consume', descriptor=p['factory_descriptor'], arguments=[1, 2, 1],
                           bootstrap=dict(owner=M.LAMBDA.STATIC.C.BOOTSTRAP, name='metafactory'))
        # The source parser is covered separately. Replay the original method and dependency walkers here.
        for stub in (patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value={}),
                     patch.object(M.LAMBDA.PRIMITIVE, 'site', return_value=p),
                     patch.object(M.LAMBDA.PRIMITIVE, 'verify_contract', return_value=True)):
            stub.start()
            self.addCleanup(stub.stop)
        target = M.ENTRY.DIAG.CODE._method(self, self.host, 0, {})[0]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, diagnostic=dict(canonical_symbol='boom_m10'),
                         target=target, actual_build='build', actual_PE='pe', actual_observation='first')
        seed = M.ENTRY.DIAG.prepare(self, self.selection, self.stop)
        self.result = dict(kind='bytecode', stop=self.stop, request=seed)

    def raw(self, cls):
        work = dict(name='work', owner='p/Host', descriptor='()V', interface=False)
        forward = {k: v for k, v in self.plan['implementation'].items() if k != 'reference_kind'}
        return SimpleNamespace(name=cls['name'], access=1, methods=self.methods,
            symbol=lambda cp: dict(InvokeDynamic=self.symbol), cp=[None, (16, 3), (15, (6, 4))],
            text=lambda _: '(DDDDDD)V', member=lambda cp: work if cp == 24 else forward,
            code=lambda m: dict(bytes=self.bodies[self.methods.index(m)]))

    def lookup(self, loader, name):
        return self.host if (loader, name) == ('vanilla-application', 'p/Host') else None

    def expand(self, limit=3):
        return M._group_methods(self, self.selection, self.result, None, limit)

    def test_consumer_and_its_direct_dependency_are_scheduled_before_link(self):
        before = deepcopy(self.selection)
        result = self.expand()
        self.assertEqual(result['expansion'], 'captured-void-consumers')
        plan = result['request']
        self.assertEqual([row['method_id'] for row in plan['compiler_requests']], [10, 11, 12])
        self.assertEqual(plan['consumer_method_ids'], [11])
        factory, = plan['nested_factories']
        self.assertEqual((factory['caller'], factory['operation']['pc'], factory['operation']['next']), (10, 1, 6))
        self.assertFalse(factory['observed'] or plan['factories_installed'] or plan['execution_inferred'])
        self.assertEqual(self.selection, before)

    def test_one_limit_applies_to_the_consumer_and_its_dependencies(self):
        for limit in (1, 2):
            self.assertIs(self.expand(limit), self.result)

    def test_retained_implementation_is_checked_without_recompiling(self):
        self.selection['selected_methods']['11'] = dict(class_id=0, name='forward',
            descriptor=self.methods[1]['descriptor'], code_sha256=sha256(self.bodies[1]).hexdigest(),
            source_sha256='a' * 64)
        plan = self.expand(1)['request']
        self.assertEqual(plan['consumer_method_ids'], [])
        self.assertEqual(len(plan['nested_factories']), 1)
        self.selection['selected_methods']['11']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.expand)

    def test_stale_code_origin_or_factory_must_not_add_a_method(self):
        for record, key, wrong in [(self.plan['source_instruction'], 'pc', 0),
                                   (self.plan['implementation_member'], 'code_sha256', 'f' * 64),
                                   (self.plan, 'binding_label', 'boom_batch_call_1_9_186')]:
            with self.subTest(key=key), patch.dict(record, {key: wrong}), self.assertRaises(ValueError):
                self.expand()

    def test_different_bootstrap_does_not_expand(self):
        self.symbol['bootstrap']['owner'] = 'java/lang/invoke/StringConcatFactory'
        self.assertIs(self.expand(), self.result)


class CallbackDependencies(unittest.TestCase):
    """Real bytecode walks with independent fixtures for the verified bootstrap contracts."""

    def setUp(self):
        self.host = dict(id=0, name='p/Host', access=0x601, method_ids=[10, 11, 12, 13],
                         origin=dict(loader='vanilla-application', sha256='a' * 64))
        self.classes = [self.host]
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={})
        self.methods = [dict(name=name, descriptor='()V', access=flags) for name, flags in
                        [('entry', 1), ('staticBody', 10), ('boundBody', 2), ('inner', 10)]]
        self.bodies = [bytes.fromhex('ba00090000 57 ba000a0000 57 b1'), b'\xb1', b'\xb1', b'\xb1']
        self.sites = {}
        self.add_site(9, 10, 0, 11, 6)
        self.add_site(10, 10, 6, 12, 9)
        for stub in (patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value={}),
                     patch.object(M.LAMBDA.STATIC, 'site', side_effect=self.site),
                     patch.object(M.LAMBDA.STATIC, 'verify_contract', return_value=True),
                     patch.object(M.LAMBDA.PRIVATE, 'site', side_effect=self.site),
                     patch.object(M.LAMBDA.PRIVATE, 'verify_contract', return_value=True)):
            stub.start()
            self.addCleanup(stub.stop)

    def add_site(self, cp, caller, pc, dest, kind):
        self.sites[cp] = (caller, pc, dest, kind)

    def site(self, sources, host, cp):
        caller, pc, dest, kind = self.sites[cp]
        method = self.methods[dest - 10]
        origin = dict(method=caller, pc=pc, name=self.methods[caller - 10]['name'],
                      descriptor='()V', code_sha256=sha256(self.bodies[caller - 10]).hexdigest())
        handle = dict(reference_kind=kind, owner=host['name'], interface=True,
                      name=method['name'], descriptor=method['descriptor'])
        member = dict(class_id=0, method=dest, class_sha256=host['origin']['sha256'], owner=host['name'],
                      code_sha256=sha256(self.bodies[dest - 10]).hexdigest(), **method)
        return dict(rule='test-reference', host=dict(class_id=host['id']), source_instruction=origin,
                    implementation_member=member, implementation=handle, constant=cp,
                    invocation=dict(receiver_source='capture0', virtual_override_selection_required=False),
                    binding_label=f'boom_batch_call_0_{cp}_186')

    def raw(self, cls):
        cp = [None, (16, 0)] + [None] * 15
        for index, (_, _, _, kind) in self.sites.items():
            cp[index] = (15, (kind, index))

        def member(index):
            item = self.methods[self.sites[index][2] - 10]
            return dict(owner=cls['name'], name=item['name'], descriptor=item['descriptor'], interface=True)

        def symbol(index):
            return dict(InvokeDynamic=dict(name='apply', descriptor='()Ljava/util/function/Function;',
                        arguments=[1, index, 1], bootstrap=dict(owner=M.LAMBDA.STATIC.C.BOOTSTRAP,
                                                              name='metafactory')))

        return SimpleNamespace(name=cls['name'], access=cls['access'], methods=self.methods, cp=cp,
                               member=member, symbol=symbol, text=lambda _: '()Ljava/lang/Object;',
                               code=lambda m: dict(bytes=self.bodies[self.methods.index(m)]))

    def lookup(self, loader, name):
        return self.host if (loader, name) == ('vanilla-application', self.host['name']) else None

    def run_batch(self, limit=8):
        target = M.ENTRY.DIAG.CODE._method(self, self.host, 0, {})[0]
        stop = dict(verified=True, next_is_original_Java_Code_gap=True, diagnostic=dict(canonical_symbol='boom_m10'),
                    target=target, actual_build='build', actual_PE='pe', actual_observation='first')
        seed = M.ENTRY.DIAG.prepare(self, self.selection, stop)
        initial = dict(kind='bytecode', stop=stop, request=seed)
        saved = deepcopy((initial, self.selection))
        result = M._group_methods(self, self.selection, initial, None, limit)
        self.assertEqual((initial, self.selection), saved)
        return result

    def virtual_plan(self):
        self.bodies[0] = b'\xb1'
        self.bodies[1] = bytes.fromhex('ba000b0000 57 b1')
        self.methods[1]['access'] = 1
        self.add_site(11, 11, 0, 13, 6)
        self.selection['selected_classes'] = [dict(class_id=0)]
        diag = M.ENTRY.DIAG
        route = self.run_batch()
        stop = route['stop']
        target = diag.CODE._method(self, self.host, 1, {})[0]
        plan = diag.BATCH.partition(self, self.selection, stop, extra_roots=[target],
                                    reuse_virtual_tables=True, follow_final_calls=True,
                                    include_interfaces=True, reuse_interface_tables=True)
        plan.update(actual_build='build', actual_PE='pe', entry='first', demand_count=1,
                    prefetched_method_ids=[11], virtual_lookahead_sites=[dict(target=11, observed=False)],
                    factories_installed=False)
        plan['compiler_requests'] = diag.REPLAY.requests(stop, plan)
        return stop, plan

    def test_future_callback_expands_prefetch_only(self):
        stop, plan = self.virtual_plan()
        original = deepcopy(plan)
        batch, mode = M._callback_dependencies(self, self.selection, stop, plan, 3, prefetch=True)
        self.assertEqual(mode, 'virtual-callback-prefetch')
        self.assertEqual(plan, original)
        self.assertEqual(batch['compiler_requests'][:2], plan['compiler_requests'])
        self.assertEqual(batch['demand_count'], 1)
        self.assertEqual(batch['prefetched_method_ids'], [11, 13])
        self.assertEqual(batch['virtual_lookahead_sites'], plan['virtual_lookahead_sites'])
        factory, = batch['prefetched_factories']
        self.assertEqual(factory['caller'], 11)
        self.assertFalse(factory['observed'] or batch['factories_installed'] or batch['execution_inferred'])
        self.assertNotIn('nested_factories', batch)
        self.assertNotIn('callback_method_ids', batch)
        reader = M._load('original-entry-callback-lookahead')
        self.assertTrue(reader._prefetched_rows(batch['compiler_requests'][1:], batch))
        self.assertFalse(reader._prefetched_rows(batch['compiler_requests'][1:], original))

    def test_future_callback_budget_keeps_prior_virtual_batch(self):
        stop, plan = self.virtual_plan()
        saved = deepcopy(plan)
        self.assertIsNone(M._callback_dependencies(self, self.selection, stop, plan, 2, prefetch=True))
        with patch.object(M.ENTRY.DIAG.REPLAY, '_partitions', return_value=[[], []]):
            self.assertIsNone(M._callback_dependencies(self, self.selection, stop, plan, 3, prefetch=True))
        self.assertEqual(plan, saved)

    def test_future_callback_requires_installed_class_and_active_uses(self):
        stop, plan = self.virtual_plan()
        self.selection['selected_classes'][0]['diagnostic'] = 8
        self.assertIsNone(M._callback_dependencies(self, self.selection, stop, plan, 3, prefetch=True))
        self.selection['selected_classes'][0]['diagnostic'] = None
        with patch.object(M, '_load', return_value=SimpleNamespace(_active_uses=lambda *_: {9})):
            self.assertIsNone(M._callback_dependencies(self, self.selection, stop, plan, 3, prefetch=True))

    def test_future_callback_preserves_exact_request_identity(self):
        stop, plan = self.virtual_plan()
        plan['compiler_requests'][1]['code_sha256'] = 'b' * 64
        with self.assertRaisesRegex(ValueError, 'Callback prefetch changed'):
            M._callback_dependencies(self, self.selection, stop, plan, 3, prefetch=True)

    def test_future_callback_cannot_reclassify_demand_factories(self):
        stop, plan = self.virtual_plan()
        plan['demand_count'] = 2
        plan['prefetched_method_ids'] = []
        self.assertIsNone(M._callback_dependencies(self, self.selection, stop, plan, 3, prefetch=True))

    def test_future_callback_recursion_does_not_duplicate_the_method(self):
        stop, plan = self.virtual_plan()
        self.bodies[3] = bytes.fromhex('ba000c0000 57 b1')
        self.add_site(12, 13, 0, 13, 6)
        batch, _ = M._callback_dependencies(self, self.selection, stop, plan, 3, prefetch=True)
        self.assertEqual(batch['prefetched_method_ids'], [11, 13])
        self.assertEqual([r['caller'] for r in batch['prefetched_factories']], [11, 13])

    def test_static_and_bound_targets_share_one_compiler_batch(self):
        result = self.run_batch()
        self.assertEqual(result['expansion'], 'callback-dependencies')
        request = result['request']
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [10, 11, 12])
        self.assertEqual(request['callback_method_ids'], [11, 12])
        self.assertFalse(request['execution_inferred'] or request['factories_installed'])
        self.assertEqual([r['operation']['pc'] for r in request['nested_factories']], [0, 6])
        self.assertTrue(all(not r['observed'] for r in request['nested_factories']))

    def test_nested_callbacks_are_discovered_without_another_stop(self):
        self.bodies[1] = bytes.fromhex('ba000b0000 57 b1')
        self.add_site(11, 11, 0, 13, 6)
        request = self.run_batch()['request']
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [10, 11, 12, 13])
        self.assertEqual([r['caller'] for r in request['nested_factories']], [10, 10, 11])

    def test_recursive_callback_is_visited_once(self):
        self.bodies[1] = bytes.fromhex('ba000b0000 57 b1')
        self.add_site(11, 11, 0, 11, 6)
        request = self.run_batch()['request']
        self.assertEqual(request['callback_method_ids'], [11, 12])
        self.assertEqual(len(request['nested_factories']), 3)

    def test_distinct_factories_deduplicate_body(self):
        self.add_site(10, 10, 6, 11, 6)
        request = self.run_batch()['request']
        self.assertEqual(request['callback_method_ids'], [11])
        self.assertEqual(len(request['nested_factories']), 2)

    def test_already_selected_private_target_is_not_recompiled(self):
        self.selection['selected_methods']['12'] = dict(class_id=0, name='boundBody', descriptor='()V',
            code_sha256=sha256(self.bodies[2]).hexdigest(), source_sha256='a' * 64)
        request = self.run_batch()['request']
        self.assertEqual(request['retained_callback_method_ids'], [12])
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [10, 11])

    def test_public_interface_target_stays_dynamic(self):
        self.methods[2]['access'] = 1
        request = self.run_batch()['request']
        self.assertEqual(request['callback_method_ids'], [11])
        self.assertEqual(len(request['calls']), 2)
        self.assertFalse(request['dispatch_rows_pruned'])

    def test_nested_batch_limit_preserves_seed(self):
        self.bodies[1] = bytes.fromhex('ba000b0000 57 b1')
        self.add_site(11, 11, 0, 13, 6)
        for limit in (1, 2, 3):
            result = self.run_batch(limit)
            self.assertNotIn('expansion', result)
            self.assertEqual(len(result['request']['compiler_requests']), 1)

    def test_mismatched_origin_fails(self):
        self.add_site(9, 10, 6, 11, 6)
        self.assertRaises(ValueError, self.run_batch)

    def test_absent_static_profile_keeps_independent_edges(self):
        with patch.object(M.LAMBDA.STATIC, 'site', side_effect=ValueError('unsupported adaptation')):
            request = self.run_batch()['request']
        self.assertEqual(request['callback_method_ids'], [12])
        self.assertEqual([e['PC'] for e in request['calls']], [0, 6])

    def test_rejected_contract_cannot_add_implementation(self):
        with patch.object(M.LAMBDA.STATIC, 'verify_contract', side_effect=ValueError('stale Code')):
            self.assertRaises(ValueError, self.run_batch)


class CachedCallback(unittest.TestCase):
    def setUp(self):
        self.reader = M._load('original-entry-callback-lookahead')
        self.request = dict(method_id=9, class_id=5, code_sha256='a' * 64, class_sha256='b' * 64,
                            name='convert', descriptor='()I')
        self.site = dict(label='boom_batch_call_5_4_186', observed=False,
                         target=dict(UID=9, already_selected_Code=False))
        self.plan = dict(compiler_requests=[dict(method_id=7), dict(self.request)], demand_count=1,
                         lookahead_sites=[self.site], prefetched_method_ids=[9])
        contract = dict(binding_label=self.site['label'], implementation_member=dict(method=9))
        self.factory = dict(observed=True, contract=contract)

    def matches(self):
        return self.reader._matching_rows([self.request], self.plan, [self.factory])

    def test_same_factory_matches_an_earlier_body(self):
        self.assertTrue(self.matches())

    def test_different_class_or_code(self):
        for name in ('code_sha256', 'class_sha256', 'name', 'descriptor', 'class_id', 'method_id'):
            with self.subTest(name=name):
                changed = dict(self.request, **{name: None})
                self.assertFalse(self.reader._matching_rows([changed], self.plan, [self.factory]))

    def test_different_factory_does_not_claim_a_hit(self):
        self.factory['contract']['binding_label'] += '_other'
        self.assertFalse(self.matches())

    def test_unobserved_or_previously_installed_target(self):
        self.factory['observed'] = False
        self.assertFalse(self.matches())
        self.factory['observed'] = True
        self.site['target']['already_selected_Code'] = True
        self.assertFalse(self.matches())

    def test_demand_body_is_not_speculative(self):
        self.plan.update(demand_count=2, prefetched_method_ids=[])
        self.assertFalse(self.matches())

    def test_partial_batch_miss(self):
        rows = [self.request, dict(self.request, method_id=11)]
        self.assertFalse(self.reader._matching_rows(rows, self.plan, [self.factory]))

    def test_duplicate_speculative_entry(self):
        self.plan['compiler_requests'].append(self.request)
        self.assertFalse(self.matches())

    def test_hit_keeps_new_route_and_skips_the_compiler(self):
        route = dict(kind='integer-function', request=dict(compiler_requests=[self.request]))
        result = dict(compiler_invocations=0, factories_installed=False, reused_method_ids=[9])
        with patch.object(M, 'prepare', return_value=route), patch.object(M, '_load', return_value=self.reader), \
                patch.object(self.reader, 'reuse', return_value=result) as reuse, \
                patch.object(M.ENTRY.DIAG.REPLAY, 'compile_batch') as compile_batch:
            actual = M.compile_entry(None, None, {}, None, None, None, classes=[], compiler=None, lock=None,
                                     jdk=None, ir=None, work=None, prefetch=object())
        self.assertEqual(actual, dict(route=route, batch=route['request'], compilation=result))
        reuse.assert_called_once()
        compile_batch.assert_not_called()

    def test_cache_miss_compiles_the_complete_callback_batch_once(self):
        batch = dict(compiler_requests=[self.request, dict(method_id=10)])
        run = dict(report=b'report', observation='observed', receipt='proof')
        for kind in ('integer-function', 'static-lambda', 'private-interface-lambda'):
            route = dict(kind=kind, request=batch, stop=dict(verified=True))
            with self.subTest(kind=kind), patch.object(M, 'prepare', return_value=route), \
                    patch.object(M, '_load', return_value=self.reader), \
                    patch.object(self.reader, 'reuse', return_value=None), \
                    patch.object(M.LAMBDA, 'compile_batch', return_value=dict(factories_installed=False)) as emit:
                result = M.compile_entry(None, None, {'a': run}, None, None, None, classes=[], compiler=None,
                                         lock=None, jdk=None, ir=None, work=None, prefetch=object(),
                                         workers=2, max_methods=12)
            self.assertIs(result['route'], route)
            self.assertIs(result['batch'], batch)
            self.assertEqual(result['compilation'], dict(compiler_invocations=1, reused_method_ids=[],
                                                         factories_installed=False))
            emit.assert_called_once_with(route['stop'], batch, **run, sources=None, selection=None, owner=None,
                                        assembly=None, compiler=None, lock=None, jdk=None, ir=None, work=None,
                                        classes=[], read_class=None, max_methods=12, workers=2,
                                        prefetch_initializers=True)

    def test_invalid_prefetch_is_not_a_cache_miss(self):
        route = dict(kind='integer-function', request=dict(compiler_requests=[self.request]))
        with patch.object(M, 'prepare', return_value=route), patch.object(M, '_load', return_value=self.reader), \
                patch.object(self.reader, 'reuse', side_effect=ValueError('stale prefetch')), \
                patch.object(M.LAMBDA, 'compile_batch') as emit:
            with self.assertRaisesRegex(ValueError, 'stale prefetch'):
                M.compile_entry(None, None, {}, None, None, None, classes=[], compiler=None,
                                lock=None, jdk=None, ir=None, work=None, prefetch=object())
        emit.assert_not_called()

    def test_retained_method_leaves_only_factory_work(self):
        route = dict(kind='integer-function-factory', request=dict(factory_only=True))
        with patch.object(M, 'prepare', return_value=route), patch.object(M.LAMBDA, 'compile_batch') as emit:
            actual = M.compile_entry(None, None, {}, None, None, None, classes=[], compiler=None, lock=None,
                                     jdk=None, ir=None, work=None, prefetch=object())
        self.assertEqual(actual, dict(route=route, batch=None, compilation=None))
        emit.assert_not_called()


class ClassDependencies(unittest.TestCase):
    def setUp(self):
        self.diag = M.ENTRY.DIAG
        path = TemporaryDirectory()
        self.addCleanup(path.cleanup)
        self.index = Path(path.name) / 'states.zip'
        self.classes, self.parsed, self.states = [], [], []
        self.selection = dict(selected_methods={}, selected_classes=[], dispatch_rows_pruned=False)
        self.add('Reader', [(10, 'read', 'b20001 57 b1')])
        self.add('Child', [], parent=2)
        self.add('Parent', [(20, '<clinit>', 'b80002 b1')], field=True)
        self.add('Helper', [(30, 'work', 'b1'), (31, '<clinit>', 'bb0003 57 b1')])
        self.add('Allocated', [(40, '<clinit>', 'b1')])
        self.parsed[0].member = lambda cp: dict(owner='Child', name='flag', descriptor='I', interface=False)
        self.parsed[2].member = lambda cp: dict(owner='Helper', name='work', descriptor='()V', interface=False)
        self.parsed[3].class_name = lambda cp: 'Allocated'
        self.write_index()
        tables = patch.object(self.diag.BATCH.Q.V.I, '_cache', return_value={})
        tables.start()
        self.addCleanup(tables.stop)

    def add(self, name, members, parent=None, field=False):
        cid = len(self.classes)
        origin = dict(loader='vanilla-application', sha256=f'{cid:064x}')
        self.classes.append(dict(id=cid, name=name, access=1, origin=origin,
                                 method_ids=[uid for uid, _, _ in members]))
        methods = [dict(name=n, access=8, descriptor='()V', body=bytes.fromhex(code)) for _, n, code in members]
        clinit = next((dict(method=i, code_sha256=sha256(bytes.fromhex(code)).hexdigest(),
                            assembly_emitted=True) for i, n, code in members if n == '<clinit>'), None)
        fields = [dict(name='flag', descriptor='I', access=8, constant_value=None)] if field else []
        self.parsed.append(SimpleNamespace(name=name, access=1, fields=fields, methods=methods, interfaces=[],
                                           parent='Parent' if parent is not None else None,
                                           code=lambda m: dict(bytes=m['body'])))
        static = [dict(index=0, name='flag', descriptor='I', access=8, reference=False, declared_storage_bytes=4,
                       constant=None, initial_bits=0, string_constant=None)] if field else []
        self.states.append(dict(class_id=cid, source_sha256=origin['sha256'], name=name, access=1,
                                initializer=clinit, diagnostic=None, fields=static,
                                dependencies=[] if parent is None else [parent]))

    def write_index(self):
        with ZipFile(self.index, 'w') as archive:
            archive.writestr('classes.jsonl', '\n'.join(json.dumps(row) for row in self.states))
        data = self.index.read_bytes()
        self.summary = dict(class_state=dict(index=dict(path=str(self.index),
                            digest=dict(size=len(data), sha256=sha256(data).hexdigest()))))

    def raw(self, cls):
        return self.parsed[cls['id']]

    def lookup(self, loader, name):
        return next((c for c in self.classes if (c['origin']['loader'], c['name']) == (loader, name)), None)

    def compile(self, limit=8):
        target = self.diag.CODE._method(self, self.classes[0], 0, {})[0]
        stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                    diagnostic=dict(canonical_symbol='boom_m10'), actual_build='build',
                    actual_PE='pe', actual_observation='first')
        route = dict(kind='bytecode', stop=stop, request=self.diag.prepare(self, self.selection, stop))
        before = deepcopy((route, self.selection))
        with patch.object(M, 'prepare', return_value=route), patch.object(self.diag.REPLAY, 'compile_batch') as run:
            result = M.compile_entry(self, self.selection, {}, None, None, None, compiler=None, lock=None,
                                     jdk=None, ir=None, work=None, classes=self.classes, max_methods=limit)
            run.assert_called_once()
            self.assertEqual(run.call_args.args, (stop, result['batch']))
        self.assertEqual(before, (route, self.selection))
        return result['batch']

    def interface_batch(self, limit=8):
        # Start after the bootstrap has identified the implementation method.
        api = M.LAMBDA
        method = api.D.CODE._method(self, self.classes[0], 0, {})[0]
        contract = dict(host_initializer=dict(method=99), sam_result='LResult;',
                        implementation_member=dict(method=10))
        stop = dict(factories=[dict(contract=contract)], actual_build='build', actual_PE='pe',
                    actual_observation='first', implementation_observed=False)
        with patch.object(api, '_implementations', return_value={10: method}), \
                patch.object(api.Q.V.I, '_cache', return_value={}):
            return api.prepare(self, self.selection, stop, max_methods=limit)

    def test_interface_dependencies_follow_fields_static_calls_and_allocations(self):
        before = deepcopy(self.selection)
        batch = self.interface_batch()
        self.assertEqual(batch['implementation_ids'], [10])
        self.assertEqual(batch['additional_virtual_ids'], [])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [10, 20, 31, 40, 30])
        self.assertEqual(batch['required_initializers'], [20, 31, 40])
        self.assertEqual([r['class_id'] for r in batch['required_class_states']], [0, 2, 3, 4])
        self.assertEqual(self.selection, before)
        self.assertFalse(batch['factories_installed'] or batch['linked'] or batch['executed'])

    def test_interface_dependencies_share_budget_with_implementation(self):
        with self.assertRaisesRegex(ValueError, 'method budget'):
            self.interface_batch(limit=1)

    def test_interface_dependencies_preserve_installed_state_without_index(self):
        self.selection['selected_classes'] = self.states
        self.index.unlink()
        batch = self.interface_batch()
        self.assertNotIn('required_class_states', batch)
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [10])

    def test_interface_dependencies_reject_changed_initializer(self):
        self.states[2]['initializer']['code_sha256'] = 'e' * 64
        self.write_index()
        with self.assertRaisesRegex(ValueError, 'clinit'):
            self.interface_batch()

    def test_interface_dependencies_require_selection(self):
        del self.selection['selected_classes']
        with self.assertRaisesRegex(ValueError, 'installed class states'):
            self.interface_batch()

    def test_static_declaration_then_initializer_calls_and_new(self):
        batch = self.compile()
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [10, 20, 30, 31, 40])
        self.assertEqual([r['class_id'] for r in batch['required_class_states']], [0, 2, 3, 4])
        self.assertEqual(batch['required_initializers'], [20, 31, 40])
        self.assertEqual(batch['demand_count'], 5)
        self.assertFalse(batch['prefetched_method_ids'] or batch['linked'] or batch['executed'])

    def test_putstatic_and_getstatic_share_initializer(self):
        self.parsed[0].methods[0]['body'] = bytes.fromhex('b20001 b30001 b1')
        self.assertEqual(self.compile()['required_initializers'], [20, 31, 40])

    def test_installed_states_do_not_need_an_index_read(self):
        self.selection['selected_classes'] = self.states
        self.index.unlink()
        batch = self.compile()
        self.assertEqual(batch['demand_count'], 1)
        self.assertNotIn('required_class_states', batch)

    def test_state_with_no_initializer_still_keeps_parent(self):
        self.parsed[0].methods[0]['body'] = bytes.fromhex('bb0001 57 b1')
        self.parsed[0].class_name = lambda cp: 'Child'
        self.assertEqual(self.compile()['required_class_states'], self.states)

    def test_method_limit_rejects_partial_initializer_chain(self):
        with self.assertRaises(self.diag.BATCH.Q.BatchLimitExceeded):
            self.compile(limit=4)

    def test_changed_index_stops_before_compilation(self):
        self.index.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'Changed original class state index'):
            self.compile()

    def test_reordered_class_state_is_rejected(self):
        self.states.reverse()
        self.write_index()
        with self.assertRaisesRegex(ValueError, 'ID order'):
            self.compile()

    def test_initializer_code_must_match_original_class(self):
        self.states[3]['initializer']['code_sha256'] = 'e' * 64
        self.write_index()
        with self.assertRaisesRegex(ValueError, 'clinit'):
            self.compile()


class AdjacentOperator(unittest.TestCase):
    def setUp(self):
        self.module = M._load('original-entry-callback-lookahead')
        self.diag = M.LAMBDA.D
        self.constants = M.LAMBDA.STATIC.C
        origin = dict(loader='vanilla-application', source_id='app.jar', sha256='a' * 64)
        self.host = dict(id=0, name='p/Host', access=1, method_ids=[10, 11], origin=origin)
        self.peer = dict(id=1, name='p/Box', access=1, method_ids=[20], origin=dict(origin, sha256='b' * 64))
        self.classes = [self.host, self.peer]
        self.code = bytes.fromhex('ba00080000 ba00090000 57 57 b1')
        bootstrap = dict(reference_kind=6, owner=self.constants.BOOTSTRAP, name='metafactory',
                         descriptor=self.constants.DESCRIPTOR, interface=False)
        self.symbol = dict(name='apply', descriptor='()Ljava/util/function/BinaryOperator;',
                           bootstrap=bootstrap, arguments=[1, 2, 3])
        self.member = dict(owner='p/Box', name='merge', descriptor='(Lp/Box;)Lp/Box;', interface=False)
        self.decl = dict(name='merge', descriptor=self.member['descriptor'], access=0)
        self.types = {6: '(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;', 7: '(Lp/Box;Lp/Box;)Lp/Box;'}
        self.cp = [None, (16, 6), (15, (5, 4)), (16, 7), (10, (5, 6))]
        self.label = 'boom_batch_call_0_9_186'
        self.assembly = lambdas.stub(55, 9)
        selected = {'10': dict(class_id=0, name='run', descriptor='()V', source_sha256='a' * 64,
                               code_sha256=sha256(self.code).hexdigest())}
        self.selection = dict(unprovided_diagnostic_symbols=[self.label], selected_function_sha256={},
                              selected_methods=selected)
        caller = self.diag.CODE._method(self, self.host, 0, selected)[0]
        site = dict(class_id=0, UID=10, PC=0, depth=3)
        instruction = next(iter(self.diag.CODE.IR.stream(self.code)))
        self.stop = dict(verified=True, actual_build='image', actual_PE='pe', actual_observation='run',
                         failures=[site], site=site, caller=dict(original=caller, operation=instruction))
        target = self.diag.CODE._method(self, self.host, 1, selected)[0]
        self.request = dict(verified=True, source_only=True, actual_build='image', actual_PE='pe', entry='run',
                            calls=[], deferred_UIDs=[], dispatch_rows_pruned=False, compiled=False, linked=False,
                            executed=False, execution_inferred=False, actual_graph_installed=False,
                            original_method_roots=[dict(target, loader=origin['loader'], owner='p/Host')])
        self.request['compiler_requests'] = self.diag.REPLAY._verified_rows(self.stop, self.request)

    def raw(self, cls):
        methods = ([dict(name='run', descriptor='()V', access=9), dict(name='body', descriptor='()V', access=10)]
                   if cls is self.host else [self.decl])
        return SimpleNamespace(name=cls['name'], access=cls['access'], methods=methods, cp=self.cp,
                               code=lambda m: dict(bytes=self.code if m['name'] == 'run' else
                                                   b'\xb1' if m['name'] == 'body' else b'\x2a\xb0'),
                               member=lambda i: self.member, symbol=lambda i: dict(InvokeDynamic=self.symbol),
                               text=self.types.__getitem__)

    def lookup(self, loader, name):
        return self.peer if name == self.peer['name'] else None

    def expand(self, limit=2):
        before = deepcopy((self.selection, self.request, self.stop))
        result = self.module.initializer_batch(self.diag, self.constants, self, self.selection,
                                               self.stop, self.request, self.assembly, limit)
        self.assertEqual((self.selection, self.request, self.stop), before)
        return result

    def test_prefetches_declaration_without_choosing_receiver(self):
        batch = self.expand()
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11, 20])
        self.assertEqual(batch['demand_count'], 1)
        self.assertEqual(batch['prefetched_method_ids'], [20])
        site, = batch['lookahead_sites']
        self.assertEqual((site['PC'], site['after_PC'], site['label']), (5, 0, self.label))
        self.assertTrue(site['virtual_declaration'] and batch['speculative_methods_only'])
        self.assertFalse(site['dispatch_resolved'] or site['observed'] or batch['execution_inferred'])

    def test_respects_method_and_byte_limits(self):
        self.assertIs(self.expand(limit=1), self.request)
        with patch.object(self.diag.REPLAY, 'MAX_REQUEST_BYTES', 450):
            self.assertIs(self.expand(), self.request)

    def test_requires_pending_canonical_stub(self):
        self.assembly = lambdas.stub(56, 8)
        self.assertIs(self.expand(), self.request)
        self.assembly = lambdas.stub(55, 9)
        self.selection['unprovided_diagnostic_symbols'].clear()
        self.assertIs(self.expand(), self.request)

    def test_checks_original_instruction(self):
        self.stop['caller']['operation']['next'] += 1
        self.assertRaises(ValueError, self.expand)

    def test_skips_selected_method(self):
        self.selection['selected_methods']['20'] = dict(class_id=1, name='merge', descriptor=self.decl['descriptor'],
                                                       source_sha256='b' * 64, code_sha256=sha256(b'\x2a\xb0').hexdigest())
        self.assertIs(self.expand(), self.request)

    def test_unsupported_member_or_handle(self):
        for flags in (2, 8):
            self.decl['access'] = flags
            self.assertIs(self.expand(), self.request)
        self.decl['access'] = 0
        self.cp[2] = (15, (6, 4))
        self.assertIs(self.expand(), self.request)

    def test_rejects_captures_and_other_bootstraps(self):
        self.symbol['descriptor'] = '(Lp/Box;)Ljava/util/function/BinaryOperator;'
        self.assertIs(self.expand(), self.request)
        self.symbol['descriptor'] = '()Ljava/util/function/BinaryOperator;'
        self.symbol['bootstrap']['name'] = 'altMetafactory'
        self.assertIs(self.expand(), self.request)

    def test_requires_matching_method_types(self):
        self.types[7] = '(Lp/Box;)Lp/Box;'
        self.assertIs(self.expand(), self.request)
        self.types[7] = '(Lp/Box;Lp/Box;)Lp/Box;'
        self.types[6] = '(Ljava/lang/Object;)Ljava/lang/Object;'
        self.assertIs(self.expand(), self.request)

    def test_requires_same_package_and_untransformed_source(self):
        origin = self.peer['origin']
        for change in (dict(transformed=True), dict(generated=True), dict(loader='other'), dict(source_id='mod.jar')):
            with patch.dict(origin, change):
                self.assertIs(self.expand(), self.request)
        with patch.dict(self.peer, name='q/Box'), patch.dict(self.member, owner='q/Box', descriptor='(Lq/Box;)Lq/Box;'):
            self.types[7] = '(Lq/Box;Lq/Box;)Lq/Box;'
            self.assertIs(self.expand(), self.request)

    def test_ambiguous_selected_label(self):
        self.selection['selected_function_sha256'][self.label] = 'c' * 64
        self.assertRaises(ValueError, self.expand)


class ObservedOperator(unittest.TestCase):
    def setUp(self):
        self.fx = fx = AdjacentOperator()
        fx.setUp()
        fx.code = bytes.fromhex('ba00090000 57 b1')
        fx.selection['selected_methods']['10']['code_sha256'] = sha256(fx.code).hexdigest()
        fx.selection['dispatch_rows_pruned'] = False
        self.runs = {tag: entries.run(tag, 0xb001, 55, []) for tag in 'abc'}
        self.owner = dict(role='remaining-original-diagnostics')

    def prepare(self):
        fx = self.fx
        with patch.object(M.LAMBDA.Q.V.I, '_cache', return_value={}):
            return M.prepare(fx, fx.selection, self.runs, self.owner, fx.assembly, lambda cls: b'')

    def test_queue_declaration_without_binding_receiver(self):
        before = deepcopy(self.fx.selection)
        route = self.prepare()
        self.assertEqual(route['kind'], 'unbound-binary-operator')
        stop, request = route['stop'], route['request']
        self.assertEqual(stop['corroboration'], {tag: 'entry-' + tag for tag in 'abc'})
        self.assertEqual(request['implementation_ids'], [20])
        self.assertEqual(request['compiler_requests'], self.fx.diag.REPLAY._verified_rows(stop, request))
        self.assertEqual(before, self.fx.selection)
        factory, = stop['factories']
        plan = factory['contract']
        self.assertEqual(plan['implementation']['reference_kind'], 5)
        self.assertEqual(plan['receiver_argument'], 0)
        self.assertEqual(plan['instantiated_arguments'], ['Lp/Box;', 'Lp/Box;'])
        self.assertTrue(factory['observed'] and plan['virtual_declaration'])
        self.assertFalse(plan['dispatch_resolved'] or stop['implementation_observed']
                         or request['dispatch_emitted'] or request['factories_installed'])

    def test_selected_body_still_needs_virtual_factory(self):
        self.fx.selection['selected_methods']['20'] = dict(
            class_id=1, name='merge', descriptor=self.fx.decl['descriptor'],
            source_sha256='b' * 64, code_sha256=sha256(b'\x2a\xb0').hexdigest())
        route = self.prepare()
        self.assertEqual(route['kind'], 'unbound-binary-operator-factory')
        self.assertEqual(route['request']['retained_implementation_ids'], [20])
        self.assertFalse(route['stop']['factories'][0]['contract']['dispatch_resolved'])

    def test_replay_rejects_bound_receiver(self):
        stop = self.prepare()['stop']
        stop['factories'][0]['contract']['dispatch_resolved'] = True
        self.assertRaises(ValueError, M.LAMBDA.prepare, self.fx, self.fx.selection, stop)

    def test_pending_factory_must_not_have_implementation(self):
        self.fx.selection['selected_function_sha256'][self.fx.label] = 'e' * 64
        self.assertRaises(ValueError, self.prepare)

    def test_rejects_other_archive_and_private_member(self):
        with patch.dict(self.fx.peer['origin'], source_id='other.jar'):
            self.assertRaises(ValueError, self.prepare)
        self.fx.decl['access'] = 2
        self.assertRaises(ValueError, self.prepare)

    def test_erased_sam_must_match_binary_operator(self):
        self.fx.types[6] = '(Ljava/lang/Object;)Ljava/lang/Object;'
        self.assertRaises(ValueError, self.prepare)

    def test_disagreeing_entry_cannot_select_a_declaration(self):
        self.runs['c'] = entries.run('c', 0xb001, 54, [])
        self.assertRaises(ValueError, self.prepare)

    def compile_operator(self, *, retain=(), limit=2, change=None):
        package = M._load('original-entry-package-lambda')
        fx = self.fx
        fx.classes.append(dict(fx.peer, id=2, name='p/Child', method_ids=[30],
                               origin=dict(fx.peer['origin'], sha256='c' * 64)))
        fx.lookup = lambda loader, name: next(
            (row for row in fx.classes if row['name'] == name and row['origin']['loader'] == loader), None)
        for uid in retain:
            cls = fx.classes[uid // 10 - 1]
            fx.selection['selected_methods'][str(uid)] = dict(
                class_id=cls['id'], name='merge', descriptor=fx.decl['descriptor'],
                source_sha256=cls['origin']['sha256'], code_sha256=sha256(b'\x2a\xb0').hexdigest())
        route = self.prepare()
        before = deepcopy((route, fx.selection))
        declaration = route['stop']['factories'][0]['contract']
        plan = dict(deepcopy(declaration), host=dict(class_id=0), invocation=dict(receiver_source='SAM0'),
                    source_instruction=declaration['instructions'][0], rule=package.PACKAGE.RULE)
        member = declaration['implementation_member']
        child = dict(member, class_id=2, method=30, class_sha256='c' * 64)
        table = dict(rows=[dict(receiver=1, target=20), dict(receiver=2, target=30)])
        if change:
            change(plan, child)
        tables = {20: dict(table=table, targets=[member, child])}
        # The Class parser and full layout projector have independent fixture
        # tests. Use their output here to exercise selection and compilation.
        with patch.object(M, 'prepare', return_value=route), \
                patch.object(M, '_load', return_value=package), \
                patch.object(package.RUNTIME, 'site', return_value=plan), \
                patch.object(package.RUNTIME, 'selected_callers'), \
                patch.object(package.RUNTIME, 'receiver_tables', return_value=tables), \
                patch.object(package.LAMBDA.Q.V.I, '_cache', return_value={}), \
                patch.object(M.ENTRY.DIAG.REPLAY, '_compile_rows', return_value={}) as compile_rows:
            result = M.compile_entry(fx, fx.selection, self.runs, self.owner, fx.assembly, fx.raw,
                                     compiler=None, lock=None, jdk=None, ir=None, work=None,
                                     classes=fx.classes, max_methods=limit)
        self.assertEqual((route, fx.selection), before)
        batch = result['batch']
        self.assertEqual(batch['factory_dispatch_tables'], [table])
        self.assertFalse(batch['dispatch_emitted'] or batch['implementation_observed'] or batch['factories_installed'])
        if batch.get('factory_only'):
            compile_rows.assert_not_called()
            self.assertIsNone(result['compilation'])
        else:
            compile_rows.assert_called_once()
            self.assertEqual(compile_rows.call_args.args[0], batch['compiler_requests'])
        return batch

    def test_operator_queues_declaration_and_override_together(self):
        batch = self.compile_operator()
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [20, 30])
        self.assertEqual(batch['override_ids'], [30])

    def test_retained_operator_can_still_need_an_override(self):
        batch = self.compile_operator(retain=[20])
        self.assertEqual(batch['retained_implementation_ids'], [20])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [30])

    def test_fully_retained_operator_still_needs_a_factory(self):
        self.assertTrue(self.compile_operator(retain=[20, 30])['factory_only'])

    def test_operator_budget_must_cover_all_receivers(self):
        with self.assertRaisesRegex(ValueError, 'receiver set'):
            self.compile_operator(limit=1)

    def test_operator_rejects_changed_bridge_code(self):
        with self.assertRaisesRegex(ValueError, 'receiver method'):
            self.compile_operator(change=lambda plan, child: child.update(code_sha256='0' * 64))

    def test_operator_rejects_changed_sam_receiver(self):
        with self.assertRaisesRegex(ValueError, 'package operator'):
            self.compile_operator(change=lambda plan, child: plan['invocation'].update(receiver_source='capture0'))


class EnumForwarders(unittest.TestCase):
    def setUp(self):
        self.reader = M._load('original-entry-callback-lookahead')
        self.diag = M.ENTRY.DIAG
        origin = dict(loader='vanilla-application', source_id='game.jar', sha256='a' * 64)
        self.host = dict(name='Point', id=0, method_ids=[10, 11, 12], origin=origin, access=1)
        self.enum = dict(name='Axis', id=1, access=0x4031, origin=dict(origin, sha256='b' * 64))
        self.classes = [self.host, self.enum]
        self.fields = [dict(name=n, descriptor='LAxis;', access=0x4019) for n in 'XYZ']
        self.methods = [dict(name=n, descriptor='(I)LPoint;', access=1) for n in 'xyz']
        self.code = {m['name']: dict(bytes=bytes((42, 178, 0, i, 27, 182, 0, 7, 176)),
                                     handlers=[], max_stack=3, max_locals=2)
                     for i, m in enumerate(self.methods, 1)}
        self.delegate = dict(owner='Point', name='move', descriptor='(LAxis;I)LPoint;', interface=False)
        self.selection = dict(selected_methods={}, selected_classes=[dict(class_id=1, source_sha256='b' * 64)],
                              dispatch_rows_pruned=False)
        target = self.diag.CODE._method(self, self.host, 1, {})[0]
        self.stop = dict(target=target, diagnostic=dict(canonical_symbol='boom_m11'), verified=True,
                         actual_build='build', actual_PE='pe', actual_observation='run',
                         next_is_original_Java_Code_gap=True)
        self.demand = self.plan()
        self.demand['compiler_requests'] = self.diag.REPLAY.requests(self.stop, self.demand)

    def lookup(self, loader, name):
        return self.enum if (loader, name) == ('vanilla-application', 'Axis') else None

    def raw(self, cls):
        if cls is self.enum:
            return SimpleNamespace(name='Axis', access=cls['access'], fields=self.fields)
        return SimpleNamespace(name='Point', access=1, methods=self.methods, code=lambda m: self.code[m['name']],
                               member=lambda i: self.delegate if i == 7 else
                               dict(owner='Point', name='x', descriptor='(I)LPoint;', interface=False) if i == 8 else
                               dict(owner='Axis', name='XYZ'[i - 1], descriptor='LAxis;'))

    def plan(self, *args, extra_roots=(), **kwargs):
        roots = [dict(m, owner='Point', loader='vanilla-application') for m in (self.stop['target'], *extra_roots)]
        calls = [dict(caller=m['UID'], kind='virtual-dispatch', PC=5, member=self.delegate) for m in roots]
        sites = [dict(caller=m['UID'], PC=5, member=self.delegate, table=4,
                      site='boom_batch_call_0_7_182') for m in roots]
        return dict(verified=True, source_only=True, actual_build='build', actual_PE='pe', entry='run',
                    compiled=False, executed=False, execution_inferred=False, linked=False, dispatch_rows_pruned=False,
                    actual_graph_installed=False, calls=calls, virtual_sites=sites, original_method_roots=roots,
                    deferred_UIDs=[])

    def expand(self, limit=8, partition=None):
        with patch.object(self.diag.BATCH, 'partition', side_effect=partition or self.plan):
            return self.reader.expand(self.diag, None, self, self.selection, self.stop, self.demand, limit)

    def test_keeps_observed_method_first_and_distinct_code(self):
        batch = self.expand()
        self.assertEqual(batch['compiler_requests'][:1], self.demand['compiler_requests'])
        self.assertEqual(batch['prefetched_method_ids'], [10, 12])
        self.assertEqual(len({r['code_sha256'] for r in batch['compiler_requests']}), 3)
        self.assertEqual(batch['enum_forwarders']['methods'], [10, 12])
        self.assertFalse(batch['enum_forwarders']['execution_inferred'] or batch['linked'] or batch['executed'])

    def test_respects_budget_and_selected_methods(self):
        self.assertEqual(self.expand(1)['prefetched_method_ids'], [])
        self.assertEqual(self.expand(2)['prefetched_method_ids'], [10])
        self.selection['selected_methods']['10'] = dict(class_id=0, name='x', descriptor='(I)LPoint;',
            source_sha256='a' * 64, code_sha256=sha256(self.code['x']['bytes']).hexdigest())
        self.assertEqual(self.expand(2)['prefetched_method_ids'], [12])

    def test_only_declared_enum_constants(self):
        self.fields[0]['access'] = 0x19
        self.fields[2]['descriptor'] = 'LOther;'
        self.assertEqual(self.expand()['prefetched_method_ids'], [])
        self.fields[0]['access'] = 0x4019
        self.selection['selected_classes'].clear()
        self.assertEqual(self.expand()['prefetched_method_ids'], [])

    def test_isolates_loader_archive_and_transformations(self):
        for change in (dict(loader='platform'), dict(source_id='other.jar'), dict(generated=True),
                       dict(transformed=True)):
            with self.subTest(change=change), patch.dict(self.enum['origin'], change):
                self.assertEqual(self.expand()['prefetched_method_ids'], [])

    def test_rejects_changed_instruction_handlers_and_repeated_field(self):
        for change in (dict(bytes=bytes.fromhex('2a b20001 1b b60008 b0')), dict(handlers=[1]),
                       dict(bytes=self.code['y']['bytes']), dict(bytes=bytes.fromhex('2a b20001 1c b60007 b0'))):
            with self.subTest(change=change), patch.dict(self.code['x'], change):
                self.assertEqual(self.expand()['prefetched_method_ids'], [12])

    def test_changed_source_fails_before_compilation(self):
        self.code['y']['bytes'] = self.code['x']['bytes']
        with self.assertRaisesRegex(ValueError, 'Changed enum forwarder source'):
            self.expand()

    def install_caller(self):
        self.host['method_ids'].append(13)
        method = dict(name='step', descriptor='()LPoint;', access=1)
        self.methods.append(method)
        code = bytes.fromhex('2a 04 b60008 b0')
        self.code['step'] = dict(bytes=code, handlers=[], max_stack=2, max_locals=1)
        self.selection['selected_methods']['13'] = dict(
            class_id=0, name='step', descriptor='()LPoint;', source_sha256='a' * 64,
            code_sha256=sha256(code).hexdigest())
        self.label = 'boom_batch_call_0_8_182'
        self.site = dict(label=self.label, caller_class=0, caller_methods=[13], opcode=182, constant=8,
                         class_sha256='a' * 64, descriptor='(I)LPoint;', table=5, resolved_method=10, diagnostic=None)
        self.table = dict(id=5, resolved_method=10, interface=False, diagnostic=None, array_error=13, array_target=None,
                          rows=[dict(receiver=0, target=10, error=0), dict(receiver=1, target=None, error=14)])
        self.selection.update(selected_dispatch_sites={self.label: self.site}, selected_dispatch_tables={'5': self.table},
                              unprovided_diagnostic_symbols=['boom_m10'])
        self.virtual = M._load('original-entry-virtual-lookahead')
        target, raw, _ = self.diag.CODE._method(self, self.host, 0, {})
        caller = self.diag.CODE._method(self, self.host, 3, self.selection['selected_methods'])[0]
        op = list(self.diag.CODE.IR.stream(code))[2]
        location = dict(original=caller, operation=op, member=raw.member(8))
        self.later = dict(target=target, failures=[dict(UID=13, class_id=0, PC=2)],
                          class_failure_locations={0: location})

    def test_reuse_only_after_observing_incoming_instruction(self):
        self.install_caller()
        before = deepcopy(self.selection)
        batch = self.expand()
        site, = batch['virtual_lookahead_sites']
        self.assertEqual(site['occurrences'], [dict(caller=13, PC=2, after_PC=None, via=dict(enum_forwarder=10))])
        self.assertFalse(site['observed'] or batch['execution_inferred'])
        self.assertEqual(self.virtual.matching_site(self.later, self.selection, batch),
                         dict(caller=13, PC=2, label=self.label, table=5, target=10))
        self.assertIsNone(self.virtual.matching_site(self.stop, self.selection, batch))
        self.assertEqual(self.selection, before)
        self.later['failures'][0]['PC'] = 1
        self.assertIsNone(self.virtual.matching_site(self.later, self.selection, batch))

    def test_reuse_requires_still_pending_receiver(self):
        self.install_caller()
        batch = self.expand()
        self.table['rows'][0]['target'] = 12
        self.assertIsNone(self.virtual.matching_site(self.later, self.selection, batch))
        self.table['rows'][0]['target'] = 10
        self.selection['unprovided_diagnostic_symbols'] = []
        self.assertIsNone(self.virtual.matching_site(self.later, self.selection, batch))
        self.assertNotIn('virtual_lookahead_sites', self.expand())

    def test_pending_override_cannot_reuse_the_declared_body(self):
        self.install_caller()
        self.selection['unprovided_diagnostic_symbols'].append('boom_m12')
        self.table['rows'].append(dict(receiver=2, target=12, error=0))
        batch = self.expand()
        self.assertEqual(batch['prefetched_method_ids'], [10, 12])
        site, = batch['virtual_lookahead_sites']
        self.assertEqual(site['declared_receivers'], [0])
        self.assertFalse(site['observed'] or batch['execution_inferred'])
        self.assertEqual(self.virtual.matching_site(self.later, self.selection, batch)['target'], 10)
        self.later['target']['UID'] = 12
        self.assertIsNone(self.virtual.matching_site(self.later, self.selection, batch))

    def test_changed_receiver_set_misses(self):
        self.install_caller()
        batch = self.expand()
        self.table['rows'][0]['receiver'] = 2
        self.assertIsNone(self.virtual.matching_site(self.later, self.selection, batch))

    def test_rechecks_caller_code_before_recording_site(self):
        self.install_caller()
        self.code['step']['bytes'] = bytes.fromhex('2a 05 b60008 b0')
        with self.assertRaisesRegex(ValueError, 'Existing method selection'):
            self.expand()

    def test_changed_incoming_declaration_rejected(self):
        self.install_caller()
        self.site['resolved_method'] = self.table['resolved_method'] = 12
        with self.assertRaisesRegex(ValueError, 'Different enum forwarder declaration'):
            self.expand()

    def test_rechecks_each_dispatch_table(self):
        def changed(*args, **kwargs):
            plan = self.plan(*args, **kwargs)
            plan['virtual_sites'][-1]['table'] = 9
            return plan
        with self.assertRaisesRegex(ValueError, 'changed virtual dispatch'):
            self.expand(partition=changed)


class InitializerLookahead(unittest.TestCase):
    """An outer initializer refers twice to a later class with a pending factory."""

    def setUp(self):
        self.module = M._load('original-entry-callback-lookahead')
        self.diag = M.LAMBDA.D
        origin = dict(loader='vanilla-application', source_id='server.jar', sha256='a' * 64)
        self.guest = dict(id=0, name='Guest', access=17, method_ids=[10, 11], origin=origin)
        self.host = dict(id=1, name='Host', access=17, method_ids=[20, 21], origin=dict(origin, sha256='b' * 64))
        self.classes = [self.guest, self.host]
        self.outer = bytes.fromhex('bb0001 57 03 57 b20002 57 bb0001 57 b1')
        self.inner = bytes.fromhex('ba00090000 57 ba00090000 57 b1')
        self.label = 'boom_batch_call_0_9_186'
        self.assembly = lambdas.stub(55, 9)
        self.selection = dict(unprovided_diagnostic_symbols=[self.label], selected_function_sha256={},
                              selected_methods={})
        for cls, code in ((self.guest, self.inner), (self.host, self.outer)):
            self.selection['selected_methods'][str(cls['method_ids'][0])] = dict(
                class_id=cls['id'], name='<clinit>', descriptor='()V', source_sha256=cls['origin']['sha256'],
                code_sha256=sha256(code).hexdigest())
        self.outer_failure = dict(class_id=1, UID=20, PC=4, depth=3)
        site = dict(class_id=0, UID=10, PC=0, depth=4)
        self.stop = dict(verified=True, actual_build='image', actual_PE='pe', actual_observation='run',
                         failures=[self.outer_failure, site], site=site)
        target = self.diag.CODE._method(self, self.host, 1, {})[0]
        self.request = dict(verified=True, source_only=True, actual_build='image', actual_PE='pe', entry='run',
                            calls=[], deferred_UIDs=[], dispatch_rows_pruned=False, compiled=False, linked=False,
                            executed=False, execution_inferred=False, actual_graph_installed=False,
                            original_method_roots=[dict(target, loader=origin['loader'], owner='Host')])
        self.request['compiler_requests'] = self.diag.REPLAY._verified_rows(self.stop, self.request)

    def raw(self, cls):
        constants = M.LAMBDA.STATIC.C
        bootstrap = dict(reference_kind=6, owner=constants.BOOTSTRAP, name='metafactory',
                         descriptor=constants.DESCRIPTOR, interface=False)
        methods = [dict(name='<clinit>', descriptor='()V', access=8),
                   dict(name='later', descriptor='()V', access=10)]
        member = dict(owner='Guest', name='later', descriptor='()V', interface=False)
        code = self.outer if cls['id'] else self.inner
        symbol = dict(bootstrap=bootstrap, arguments=[1, 2, 1])
        return SimpleNamespace(name=cls['name'], access=cls['access'], methods=methods,
                               code=lambda m: dict(bytes=code if m is methods[0] else b'\xb1'),
                               cp=[None, (16, 7), (15, (6, 3))], member=lambda cp: member,
                               class_name=lambda cp: 'Guest', symbol=lambda cp: dict(InvokeDynamic=symbol))

    def lookup(self, loader, name):
        self.assertEqual((loader, name), ('vanilla-application', 'Guest'))
        return self.guest

    def expand(self, limit=8):
        before = deepcopy((self.request, self.selection, self.stop))
        result = self.module.initializer_batch(self.diag, M.LAMBDA.STATIC.C, self, self.selection,
                                               self.stop, self.request, self.assembly, limit)
        self.assertEqual((self.request, self.selection, self.stop), before)
        return result

    def test_appends_one_unobserved_method_after_demand(self):
        batch = self.expand()
        self.assertEqual(batch['demand_count'], 1)
        self.assertEqual(batch['prefetched_method_ids'], [11])
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [21, 11])
        site, = batch['lookahead_sites']
        self.assertEqual((site['outer_method'], site['outer_PC'], site['method'], site['PC']), (20, 6, 10, 0))
        self.assertTrue(batch['speculative_methods_only'])
        self.assertFalse(site['observed'] or batch['execution_inferred'] or batch['linked'])

    def test_demand_takes_priority_over_prefetch(self):
        self.assertIs(self.expand(1), self.request)
        with patch.object(self.diag.REPLAY, '_partitions', return_value=[[], []]):
            self.assertIs(self.expand(), self.request)

    def test_past_references_and_retired_stubs_do_not_create_work(self):
        self.outer_failure['PC'] = 13
        self.assertIs(self.expand(), self.request)
        self.outer_failure['PC'] = 4
        self.assembly = lambdas.stub(55, 8)
        self.assertIs(self.expand(), self.request)

    def test_only_selected_initializers_can_supply_work(self):
        del self.selection['selected_methods']['10']
        self.assertIs(self.expand(), self.request)

    def test_already_translated_body_is_skipped(self):
        self.selection['selected_methods']['11'] = dict(
            class_id=0, name='later', descriptor='()V', source_sha256='a' * 64, code_sha256=sha256(b'\xb1').hexdigest())
        self.assertIs(self.expand(), self.request)

    def test_isolates_source_loader_and_transformations(self):
        for change in (dict(loader='platform'), dict(source_id='other.jar'), dict(transformed=True),
                       dict(generated=True)):
            with self.subTest(change=change), patch.dict(self.guest['origin'], change):
                self.assertIs(self.expand(), self.request)

    def test_constructor_in_another_class_is_not_an_initializer(self):
        self.outer_failure['UID'] = 10
        self.assertIs(self.expand(), self.request)

    def test_bad_pc_and_changed_initializer_bytes_stop_replay(self):
        self.outer_failure['PC'] = 1
        with self.assertRaisesRegex(ValueError, 'outer initializer PC'):
            self.expand()
        self.outer_failure['PC'] = 4
        self.inner = b'\xb1'
        with self.assertRaisesRegex(ValueError, 'Existing method selection'):
            self.expand()


class CallbackLookahead(unittest.TestCase):
    def setUp(self):
        self.host = dict(id=0, name='p/Host', access=17, method_ids=[10, 11, 12],
                         origin=dict(loader='vanilla-application', sha256='b' * 64))
        self.classes = [self.host]
        self.methods = [dict(name=name, descriptor='()V', access=access)
                        for name, access in [('needed', 9), ('init', 9), ('later', 1)]]
        self.code = bytes.fromhex('03 57 ba00090000 57 ba00090000 57 b1')
        self.kind = 5
        self.bootstrap = dict(owner=M.LAMBDA.STATIC.C.BOOTSTRAP, name='metafactory', reference_kind=6,
                              descriptor=M.LAMBDA.STATIC.C.DESCRIPTOR, interface=False)
        self.label = 'boom_batch_call_0_9_186'
        self.selection = dict(dispatch_rows_pruned=False, unprovided_diagnostic_symbols=[self.label],
                              selected_function_sha256={}, selected_methods={})
        stub = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value={})
        stub.start()
        self.addCleanup(stub.stop)

    def raw(self, cls):
        ref = dict(owner='p/Host', name='later', descriptor='()V', interface=False)
        shape = dict(bootstrap=self.bootstrap, arguments=[1, 2, 1])
        return SimpleNamespace(name='p/Host', access=cls['access'], methods=self.methods,
                               cp=[None, (16, 7), (15, (self.kind, 3))], member=lambda _: ref,
                               symbol=lambda _: dict(InvokeDynamic=shape),
                               code=lambda m: dict(bytes=self.code if m['name'] == 'init' else b'\xb1'))

    def lookup(self, loader, name):
        return self.host if (loader, name) == ('vanilla-application', self.host['name']) else None

    def route(self, at=0):
        diag = M.ENTRY.DIAG
        selected = self.selection['selected_methods']
        selected['11'] = dict(class_id=0, name='init', descriptor='()V',
                              source_sha256='b' * 64, code_sha256=sha256(self.code).hexdigest())
        target = diag.CODE._method(self, self.host, 0, selected)[0]
        caller = diag.CODE._method(self, self.host, 1, selected)[0]
        op = next(r for r in diag.CODE.IR.stream(self.code) if r['pc'] == at)
        stop = dict(verified=True, next_is_original_Java_Code_gap=True, diagnostic=dict(canonical_symbol='boom_m10'),
                    target=target, actual_build='build', actual_PE='pe', actual_observation='first',
                    failures=[dict(class_id=0, UID=11, PC=at)],
                    class_failure_locations={0: dict(original=caller, operation=op)})
        return dict(kind='bytecode', stop=stop, request=diag.prepare(self, self.selection, stop))

    def compile(self, route, limit=8):
        before = deepcopy((route, self.selection))
        with patch.object(M, 'prepare', return_value=route), patch.object(M.ENTRY.DIAG.REPLAY, 'compile_batch') as run:
            result = M.compile_entry(self, self.selection, {}, None, None, None, compiler=None,
                                     lock=None, jdk=None, ir=None, work=None, classes=self.classes,
                                     max_methods=limit)
            if route['kind'] == 'bytecode':
                run.assert_called_once()
                self.assertEqual(run.call_args.args, (route['stop'], result['batch']))
                self.assertEqual(run.call_args.kwargs['max_methods'], limit)
            else:
                run.assert_not_called()
        self.assertEqual((route, self.selection), before)
        return result['batch']

    def test_repeated_future_site_precompiles_one_body(self):
        result = self.compile(self.route())
        self.assertEqual([r['method_id'] for r in result['compiler_requests']], [10, 12])
        self.assertEqual(result['prefetched_method_ids'], [12])
        self.assertEqual(result['demand_count'], 1)
        site, = result['lookahead_sites']
        self.assertEqual([r['PC'] for r in site['occurrences']], [2, 8])
        self.assertFalse(site['observed'] or result['factories_installed'] or result['execution_inferred'])

    def test_only_scans_after_the_verified_pc(self):
        result = self.compile(self.route(at=7))
        self.assertEqual([r['PC'] for r in result['lookahead_sites'][0]['occurrences']], [8])

    def test_overridable_receiver_is_not_speculated(self):
        self.host['access'] = 1
        self.assertEqual(self.compile(self.route())['prefetched_method_ids'], [])

    def test_nonstandard_bootstrap_is_not_speculated(self):
        self.bootstrap['name'] = 'altMetafactory'
        self.assertEqual(self.compile(self.route())['prefetched_method_ids'], [])

    def test_no_duplicate_translation_of_installed_target(self):
        self.selection['selected_methods']['12'] = dict(class_id=0, name='later', descriptor='()V',
            source_sha256='b' * 64, code_sha256=sha256(b'\xb1').hexdigest())
        self.assertEqual(self.compile(self.route())['prefetched_method_ids'], [])

    def test_budget_is_reserved_for_demand(self):
        self.assertEqual(self.compile(self.route(), limit=1)['prefetched_method_ids'], [])

    def test_changed_program_counter_rejected(self):
        route = self.route()
        route['stop']['failures'][0]['PC'] = 1
        self.assertRaises(ValueError, self.compile, route)

    def test_conflicting_factory_owner_rejected(self):
        self.selection['selected_function_sha256'][self.label] = 'a' * 64
        self.assertRaises(ValueError, self.compile, self.route())

    def test_native_stop_never_calls_the_java_compiler(self):
        self.assertIsNone(self.compile(dict(kind='native', request=None)))


class VirtualLookahead(unittest.TestCase):
    def setUp(self):
        fx = self.fx = CallbackLookahead()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        fx.host['access'] = 1
        fx.methods[1]['access'] = 1
        fx.code = bytes.fromhex('03 57 2a b60007 2a b60007 b1')
        label = 'boom_batch_call_0_7_182'
        self.site = dict(label=label, caller_class=0, class_sha256=fx.host['origin']['sha256'], constant=7,
                         opcode=182, caller_methods=[11], descriptor='()V', table=4,
                         resolved_method=12, diagnostic=None)
        self.table = dict(id=4, interface=False, array_target=None, array_error=13,
                          resolved_method=12, diagnostic=None,
                          rows=[dict(receiver=0, target=12, error=0), dict(receiver=2, target=12, error=0),
                                dict(receiver=3, target=None, error=14)])
        fx.selection.update(selected_classes=[dict(class_id=0, source_sha256=fx.host['origin']['sha256'])],
                            selected_dispatch_tables={'4': self.table}, selected_dispatch_sites={label: self.site},
                            unprovided_diagnostic_symbols=['boom_m12', 'boom_m13'])

    def run_batch(self, at=0, limit=8):
        return self.fx.compile(self.fx.route(at=at), limit=limit)

    def test_shared_target_is_compiled_once_without_dispatch_changes(self):
        result = self.run_batch()
        self.assertEqual(result['prefetched_method_ids'], [12])
        self.assertEqual([r['method_id'] for r in result['compiler_requests']], [10, 12])
        self.assertEqual(result['demand_count'], 1)
        site, = result['virtual_lookahead_sites']
        self.assertEqual([s['PC'] for s in site['occurrences']], [3, 7])
        self.assertFalse(site['observed'] or result['dispatch_rows_pruned'] or result['execution_inferred'])
        self.assertFalse(result['linked'] or result['executed'])

    def test_observed_and_earlier_calls_stay_out_of_lookahead(self):
        site, = self.run_batch(at=3)['virtual_lookahead_sites']
        self.assertEqual([s['PC'] for s in site['occurrences']], [7])
        self.assertEqual(self.run_batch(at=7)['prefetched_method_ids'], [])

    def test_multiple_pending_targets_do_not_select_a_receiver(self):
        self.table['rows'].append(dict(receiver=4, target=13, error=0))
        self.assertEqual(self.run_batch()['prefetched_method_ids'], [])

    def test_array_fallback_is_included_in_ambiguity_check(self):
        self.table.update(array_target=13, array_error=0)
        self.assertEqual(self.run_batch()['prefetched_method_ids'], [])

    def test_only_pending_diagnostics_are_considered(self):
        self.fx.selection['unprovided_diagnostic_symbols'] = []
        self.assertEqual(self.run_batch()['prefetched_method_ids'], [])

    def test_pruned_table_rejected_before_prefetch(self):
        self.fx.selection['dispatch_rows_pruned'] = True
        self.assertRaisesRegex(ValueError, 'Unpruned dispatch', self.run_batch)

    def test_interface_call_uses_the_interface_constant(self):
        self.fx.code = bytes.fromhex('03 57 2a b90007 0100 b1')
        self.site.update(label='boom_batch_call_0_7_185', opcode=185)
        self.table['interface'] = True
        self.fx.selection['selected_dispatch_sites'] = {self.site['label']: self.site}
        self.assertEqual(self.run_batch()['prefetched_method_ids'], [12])

    def test_changed_caller_or_table_rejected(self):
        self.site['caller_methods'] = [99]
        self.assertRaisesRegex(ValueError, 'Retained call', self.run_batch)
        self.site['caller_methods'] = [11]
        self.table['resolved_method'] = 13
        self.assertRaisesRegex(ValueError, 'Retained call', self.run_batch)

    def test_insufficient_budget_preserves_observed_request(self):
        self.assertEqual(self.run_batch(limit=1)['prefetched_method_ids'], [])
        route = self.fx.route()
        queue = M.ENTRY.DIAG.BATCH
        with patch.object(queue, 'partition', side_effect=queue.Q.BatchLimitExceeded('too large')):
            result = self.fx.compile(route)
        self.assertEqual(result['compiler_requests'], route['request']['compiler_requests'])
        self.assertEqual(result['prefetched_method_ids'], [])

    def test_pending_instance_must_match_the_original_member(self):
        self.fx.methods[2]['descriptor'] = '(Z)V'
        self.assertEqual(self.run_batch()['prefetched_method_ids'], [])


class SelectedCalleeLookahead(unittest.TestCase):
    def setUp(self):
        outer = VirtualLookahead()
        outer.setUp()
        self.addCleanup(outer.doCleanups)
        fx = self.fx = outer.fx
        fx.code = bytes.fromhex('03 57 b1')
        fx.methods[0]['access'] = 1
        fx.methods.append(dict(name='forward', descriptor='()V', access=17))
        fx.host['method_ids'].append(14)
        self.body = bytes.fromhex('2a b60008 b1')
        self.forward = bytes.fromhex('2a b60007 b1')
        original = fx.raw

        def raw(cls):
            source = original(cls)
            member, code = source.member, source.code
            source.member = lambda cp: dict(member(cp), name='forward') if cp == 8 else member(cp)
            source.code = lambda m: (dict(bytes=self.body) if m['name'] == 'needed' else
                                     dict(bytes=self.forward) if m['name'] == 'forward' else code(m))
            return source

        fx.raw = raw
        self.site = outer.site
        self.site['caller_methods'] = [14]
        self.record = dict(class_id=0, name='forward', descriptor='()V', source_sha256=fx.host['origin']['sha256'],
                           code_sha256=sha256(self.forward).hexdigest())
        fx.selection['selected_methods']['14'] = self.record

    def test_one_selected_layer_supplies_a_pending_virtual_method(self):
        route = self.fx.route()
        plan = self.fx.compile(route)
        self.assertEqual(plan['prefetched_method_ids'], [12])
        self.assertEqual(plan['compiler_requests'][:1], route['request']['compiler_requests'])
        self.assertEqual(plan['calls'], route['request']['calls'])
        site, = plan['virtual_lookahead_sites']
        self.assertFalse(site['observed'] or plan['execution_inferred'])
        self.assertEqual(site['occurrences'], [dict(caller=14, PC=1, after_PC=None,
                                                  via=dict(caller=10, PC=1, opcode=182, constant=8))])

    def test_repeated_forwarder_is_scanned_once(self):
        self.body = bytes.fromhex('2a b60008 2a b60008 b1')
        plan = self.fx.compile(self.fx.route())
        self.assertEqual(len(plan['calls']), 2)
        self.assertEqual(len(plan['virtual_lookahead_sites'][0]['occurrences']), 1)

    def test_no_rewind_of_the_failed_caller(self):
        route = self.fx.route()
        route['stop']['failures'].append(dict(class_id=1, UID=14, PC=1))
        route['stop']['class_failure_locations'][1] = dict(generated=True)
        self.assertEqual(self.fx.compile(route)['prefetched_method_ids'], [])

    def test_full_demand_budget_keeps_forwarding_out(self):
        route = self.fx.route()
        self.assertEqual(self.fx.compile(route, limit=1)['compiler_requests'], route['request']['compiler_requests'])

    def test_changed_selected_body_is_rejected(self):
        route = self.fx.route()
        self.forward = bytes.fromhex('b1')
        self.assertRaisesRegex(ValueError, 'Existing method selection', self.fx.compile, route)

    def test_later_interface_member_is_checked_in_the_declaring_class(self):
        self.forward = bytes.fromhex('2a b90007 0100 b1')
        self.record['code_sha256'] = sha256(self.forward).hexdigest()
        self.site.update(opcode=185, label='boom_batch_call_0_7_185')
        self.fx.selection['selected_dispatch_sites'] = {self.site['label']: self.site}
        self.fx.selection['selected_dispatch_tables']['4']['interface'] = True
        plan = self.fx.compile(self.fx.route())
        self.assertEqual(plan['prefetched_method_ids'], [12])
        self.assertEqual(plan['virtual_lookahead_sites'][0]['label'], self.site['label'])

    def test_ambiguous_dispatch_inside_selected_callee_is_skipped(self):
        table = self.fx.selection['selected_dispatch_tables']['4']
        table['rows'].append(dict(receiver=7, target=13, error=0))
        self.assertEqual(self.fx.compile(self.fx.route())['prefetched_method_ids'], [])


    def add_direct_dependency(self, body=b'\xb1'):
        fx = self.fx
        fx.host['method_ids'].append(15)
        fx.methods.append(dict(name='detail', descriptor='()V', access=2))
        fx.selection['unprovided_diagnostic_symbols'].append('boom_m15')
        original = fx.raw

        def raw(cls):
            source = original(cls)
            member, code = source.member, source.code
            source.member = lambda cp: dict(member(cp), name='detail') if cp == 9 else member(cp)
            source.code = lambda m: (dict(bytes=bytes.fromhex('2a b70009 b1')) if m['name'] == 'later' else
                                     dict(bytes=body) if m['name'] == 'detail' else code(m))
            source.class_name = lambda _: 'p/Extra'
            return source

        fx.raw = raw

    def test_direct_dependency_is_scheduled_with_virtual_target(self):
        self.add_direct_dependency()
        plan = self.fx.compile(self.fx.route())
        self.assertEqual(plan['prefetched_method_ids'], [12, 15])
        self.assertEqual([s['target'] for s in plan['virtual_lookahead_sites']], [12])
        self.assertEqual([row['method_id'] for row in plan['compiler_requests']], [10, 12, 15])
        self.assertEqual(plan['calls'][-1]['target'], 15)

    def test_no_partial_prefetch_when_direct_dependency_exceeds_limit(self):
        self.add_direct_dependency()
        route = self.fx.route()
        plan = self.fx.compile(route, limit=2)
        self.assertEqual(plan['prefetched_method_ids'], [])
        self.assertEqual(plan['compiler_requests'], route['request']['compiler_requests'])

    def test_new_class_in_dependency_waits_for_demand(self):
        self.add_direct_dependency(bytes.fromhex('bb000a 57 b1'))
        original = self.fx.lookup
        self.fx.lookup = lambda loader, name: dict(id=1) if name == 'p/Extra' else original(loader, name)
        self.assertEqual(self.fx.compile(self.fx.route())['prefetched_method_ids'], [])


class EntryObjects(unittest.TestCase):
    def run_entry(self, compiled, *, machine=None, kind='bytecode'):
        result = dict(route=dict(kind=kind), batch=dict(compiler_requests=[dict(method_id=3)]),
                      compilation=compiled)
        with patch.object(M, 'compile_entry', return_value=result) as compile_entry, patch.object(M, '_load') as load:
            self.assemble = load.return_value.assemble_entry
            self.assemble.return_value = dict(machine='paired', demand_objects='current')
            self.reuse = load.return_value.reuse_entry
            self.reuse.return_value = 'rechecked'
            actual = M.compile_entry_objects(None, None, {}, None, None, None, compiler='tool', workers=1,
                                             assembler='ml64', object_work='output', known={'provider'},
                                             diagnostics={'stop'}, artifact=None, checked=None, read_coff=None,
                                             prefetched_machine=machine)
            compile_entry.assert_called_once()
            self.assertEqual(compile_entry.call_args.kwargs, dict(compiler='tool', workers=1))
        return actual

    def test_one_compiler_and_pairing_step(self):
        result = self.run_entry(dict(compiler_invocations=1, reused_method_ids=[]))
        self.assemble.assert_called_once()
        self.assertEqual(self.assemble.call_args.kwargs['work'], 'output')
        self.assertEqual(self.assemble.call_args.kwargs['diagnostics'], {'stop'})
        self.assertEqual((result['machine'], result['demand_objects']), ('paired', 'current'))

    def test_no_java_code_does_not_launch_the_assembler(self):
        self.assertIsNone(self.run_entry(None)['machine'])
        self.assemble.assert_not_called()

    def test_existing_cache_hit_keeps_its_reuse_route(self):
        hit = dict(compiler_invocations=0, reused_method_ids=[3])
        result = self.run_entry(hit)
        self.assertIs(result['compilation'], hit)
        self.assertIsNone(result['machine'])
        self.assemble.assert_not_called()

    def test_incomplete_cache_hit_cannot_skip_assembly(self):
        with self.assertRaisesRegex(ValueError, 'Partial entry cache'):
            self.run_entry(dict(compiler_invocations=0, reused_method_ids=[4]))

    def test_virtual_hit_uses_pinned_objects_without_assembly(self):
        hit = dict(compiler_invocations=0, reused_method_ids=[3], virtual_site=dict(target=3))
        result = self.run_entry(hit, machine='archive')
        self.assemble.assert_not_called()
        self.reuse.assert_called_once()
        self.assertEqual(self.reuse.call_args.args[1], 'archive')
        self.assertEqual(self.reuse.call_args.kwargs['known'], {'provider'})
        self.assertIsNone(result['machine'])
        self.assertEqual((result['demand_objects'], result['reused_machine']), ('rechecked', 'archive'))

    def test_machine_does_not_override_a_cache_miss(self):
        result = self.run_entry(dict(compiler_invocations=1, reused_method_ids=[]), machine='archive')
        self.reuse.assert_not_called()
        self.assemble.assert_called_once()
        self.assertEqual(result['machine'], 'paired')

    def test_callback_does_not_consume_virtual_archive(self):
        hit = dict(compiler_invocations=0, reused_method_ids=[3])
        result = self.run_entry(hit, machine='archive', kind='static-lambda')
        self.reuse.assert_not_called()
        self.assemble.assert_not_called()
        self.assertIsNone(result['demand_objects'])


class RetainedDependencies(unittest.TestCase):
    def setUp(self):
        import original_direct_virtual_batch as virtual

        nested = virtual.NestedCalls()
        nested.setUp()
        self.sources = f = nested.sources
        f.files['Impl'].bodies[0] = b'\xb1'
        f.table['rows'] = [dict(receiver=i, target=4, error=0) for i in (2, 3)]
        f.table['rows'].append(dict(receiver=7, target=None, error=13))
        self.selection = f.selection
        self.selection.update(selected_classes=[dict(class_id=c['id']) for c in f.classes],
                              unprovided_diagnostic_symbols=['boom_m4', 'boom_m5'])
        self.stop = dict(nested.stop, actual_build='image', actual_PE='pe', actual_observation='run')
        reader = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value=f.reader)
        reader.start()
        self.addCleanup(reader.stop)
        self.selection['selected_dispatch_tables']['8'] = deepcopy(f.table)
        self.seed = M.ENTRY.DIAG.prepare(f, self.selection, self.stop)

    def group(self, limit=4):
        result = dict(kind='bytecode', request=self.seed, stop=self.stop)
        return M._group_methods(self.sources, self.selection, result, None, limit)

    def test_dependency_with_shared_implementation_and_error_row(self):
        selection, seed = deepcopy(self.selection), deepcopy(self.seed)
        route = self.group(3)
        self.assertEqual(route['expansion'], 'retained-dependencies')
        self.assertEqual(route['initial_request'], seed)
        self.assertEqual(self.selection, selection)
        batch = route['request']
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [8, 9, 4])
        self.assertEqual(batch['retained_dependencies']['method_ids'], [4])
        self.assertEqual(batch['retained_dependencies']['sites'][0]['occurrences'], [dict(caller=9, PC=1)])
        self.assertFalse(batch['dispatch_rows_pruned'] or batch['execution_inferred'] or batch['executed'])
        self.assertEqual(batch['virtual_sites'], seed['virtual_sites'])
        self.assertEqual(batch['dispatch_sources'][0]['receivers'], [2, 3])

    def test_keep_demand_when_batch_is_full_or_class_is_missing(self):
        self.assertIs(self.group(2)['request'], self.seed)
        self.selection['selected_classes'].remove(dict(class_id=2))
        self.assertIs(self.group()['request'], self.seed)

    def test_skip_changed_or_incomplete_receiver_set(self):
        table = self.selection['selected_dispatch_tables']['8']
        table['rows'][1]['target'] = 5
        self.assertIs(self.group()['request'], self.seed)
        table['rows'][1]['target'] = 4
        self.seed['dispatch_sources'][0]['receivers'].pop()
        self.assertIs(self.group()['request'], self.seed)

    def test_skip_array_target_and_diagnostic_table(self):
        table = self.selection['selected_dispatch_tables']['8']
        table['array_target'] = 5
        self.assertIs(self.group()['request'], self.seed)
        table.update(array_target=None, diagnostic=8)
        self.assertIs(self.group()['request'], self.seed)

    def test_require_pending_symbol_and_unpruned_table(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m4')
        self.assertIs(self.group()['request'], self.seed)
        self.selection['unprovided_diagnostic_symbols'].append('boom_m4')
        self.selection['dispatch_rows_pruned'] = True
        self.assertIs(self.group()['request'], self.seed)


    def nested(self, body='2a b60002 b1'):
        """Root.enter -> a new Base.step table -> an installed Base.read table."""
        f = self.sources
        base, impl = f.files['Base'], f.files['Impl']
        for owner, uid, access, code in ((base, 10, 0x401, None), (impl, 11, 1, bytes.fromhex(body))):
            owner.cls['method_ids'].append(uid)
            owner.methods.append(dict(name='step', descriptor='()V', access=access))
            owner.bodies.append(code)
        root = f.files['Root']
        root.bodies[0] = bytes.fromhex('2a b60001 b1')
        root.refs[1] = dict(impl.refs[2], name='step')
        f.sites[f.inner]['caller_methods'] = [11]
        label = 'boom_batch_call_6_1_182'
        f.sites[label] = dict(f.sites[f.inner], label=label, caller_class=6, constant=1, table=9,
                              class_sha256=root.cls['origin']['sha256'], caller_methods=[8],
                              dispatch=dict(f.sites[f.inner]['dispatch'], resolved_index=1),
                              resolved_method=10)
        table = dict(f.table, id=9, resolved_method=10, rows=[dict(receiver=2, target=11, error=0)])
        f.reader.table = {8: f.table, 9: table}.__getitem__
        self.stop['target'] = M.ENTRY.DIAG.CODE._method(f, root.cls, 0, self.selection['selected_methods'])[0]
        self.seed = M.ENTRY.DIAG.prepare(f, self.selection, self.stop)
        self.assertEqual(self.seed['direct_method_ids'], [8])
        self.assertEqual(self.seed['additional_virtual_ids'], [11])

    def test_nested_retained_chain_preserves_virtual_origin(self):
        self.nested()
        seed, selection = deepcopy(self.seed), deepcopy(self.selection)
        route = self.group(3)
        self.assertEqual(route['expansion'], 'retained-dependencies')
        batch = route['request']
        self.assertEqual(batch['compiler_requests'][:2], seed['compiler_requests'])
        self.assertEqual(batch['direct_method_ids'], [8])
        self.assertEqual(batch['additional_virtual_ids'], [11, 4])
        self.assertEqual(batch['retained_dependencies']['method_ids'], [4])
        self.assertEqual(batch['virtual_sites'], seed['virtual_sites'])
        self.assertEqual(batch['dispatch_sources'], [dict(row, status='request') for row in seed['dispatch_sources']])
        self.assertEqual(batch['virtual_sites'][1]['error_rows'], [dict(receiver=7, target=None, error=13)])
        self.assertEqual(batch['dispatch_sources'][1]['receivers'], [2, 3])
        self.assertFalse(batch['dispatch_rows_pruned'] or batch['execution_inferred'] or batch['executed'])
        self.assertEqual((self.seed, self.selection), (seed, selection))

    def test_nested_retained_repeated_caller_compiles_once(self):
        self.nested('2a b60002 2a b60002 b1')
        batch = self.group(3)['request']
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [8, 11, 4])
        site, = batch['retained_dependencies']['sites']
        self.assertEqual(site['occurrences'], [dict(caller=11, PC=1), dict(caller=11, PC=5)])
        self.assertFalse(site['observed'])

    def test_nested_retained_limit_and_missing_owner(self):
        self.nested()
        self.assertIs(self.group(2)['request'], self.seed)
        self.selection['selected_classes'].remove(dict(class_id=2))
        self.assertIs(self.group()['request'], self.seed)

    def test_nested_retained_missing_symbol_and_changed_table(self):
        self.nested()
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m4')
        self.assertIs(self.group()['request'], self.seed)
        self.selection['unprovided_diagnostic_symbols'].append('boom_m4')
        self.selection['selected_dispatch_tables']['8']['rows'][1]['target'] = 5
        self.assertIs(self.group()['request'], self.seed)

    def test_nested_retained_direct_dependency_is_atomic(self):
        f = self.sources
        impl = f.files['Impl']
        impl.bodies[0] = bytes.fromhex('2a b70004 b1')
        impl.refs[4] = dict(owner='Impl', name='detail', descriptor='()V', interface=False)
        impl.cls['method_ids'].append(12)
        impl.methods.append(dict(name='detail', descriptor='()V', access=2))
        impl.bodies.append(b'\xb1')
        self.nested()
        self.assertIs(self.group(3)['request'], self.seed)
        batch = self.group(4)['request']
        self.assertEqual(batch['retained_dependencies']['method_ids'], [4, 12])
        self.assertEqual([m['method_id'] for m in batch['compiler_requests']], [8, 11, 4, 12])
        self.assertEqual(batch['calls'][-1]['target'], 12)

    def test_nested_retained_wrong_location_or_target_fails_closed(self):
        self.nested()
        for pos in ((11, 0, 8, 4), (11, 1, 9, 4), (11, 1, 8, 5), (8, 1, 9, 11)):
            with self.subTest(position=pos), self.assertRaises(ValueError):
                M.ENTRY.DIAG.BATCH.partition(self.sources, self.selection, self.stop,
                                             reuse_virtual_tables=True, follow_retained=[pos])

    def test_nested_retained_replay_rechecks_original_error_rows(self):
        self.nested()
        self.sources.table['rows'][-1]['error'] += 1
        with self.assertRaisesRegex(ValueError, 'Retained dispatch differs'):
            self.group()


class VirtualReuse(unittest.TestCase):
    def setUp(self):
        fixture = VirtualLookahead()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx, self.site, self.table = fixture.fx, fixture.site, fixture.table
        self.plan = fixture.run_batch()
        self.virtual = M._load('original-entry-virtual-lookahead')
        self.reader = M._load('original-entry-callback-lookahead')
        self.stop = self.fx.route(at=3)['stop']
        self.location = self.stop['class_failure_locations'][0]
        self.location['member'] = self.fx.raw(self.fx.host).member(7)
        self.stop['target'] = M.ENTRY.DIAG.CODE._method(self.fx, self.fx.host, 2,
                                                       self.fx.selection['selected_methods'])[0]
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m12'

    def match(self):
        return self.virtual.matching_site(self.stop, self.fx.selection, self.plan)

    def test_exact_original_call_site(self):
        before = deepcopy((self.stop, self.fx.selection, self.plan))
        self.assertEqual(self.match(), dict(caller=11, PC=3, label=self.site['label'], table=4, target=12))
        self.assertEqual(before, (self.stop, self.fx.selection, self.plan))

    def test_only_the_observed_caller_and_pc_match(self):
        old = self.plan['virtual_lookahead_sites'][0]
        for edits in (dict(caller=9, PC=3), dict(caller=11, PC=7)):
            old['occurrences'] = [edits]
            self.assertIsNone(self.match())

    def test_changed_site_identity_misses(self):
        for edit in (dict(table=5), dict(label='other'), dict(observed=True), dict(target=13),
                     dict(member=dict(self.location['member'], name='different'))):
            with self.subTest(edit=edit):
                plan = deepcopy(self.plan)
                plan['virtual_lookahead_sites'][0].update(edit)
                self.assertIsNone(self.virtual.matching_site(self.stop, self.fx.selection, plan))

    def test_generated_frame_or_pruned_table_misses(self):
        self.location['generated'] = True
        self.assertIsNone(self.match())
        del self.location['generated']
        self.fx.selection['dispatch_rows_pruned'] = True
        self.assertIsNone(self.match())

    def test_target_is_still_a_real_pending_dispatch_row(self):
        self.fx.selection['selected_methods']['12'] = {}
        self.assertIsNone(self.match())
        del self.fx.selection['selected_methods']['12']
        self.fx.selection['unprovided_diagnostic_symbols'].remove('boom_m12')
        self.assertIsNone(self.match())
        self.fx.selection['unprovided_diagnostic_symbols'].append('boom_m12')
        for row in self.table['rows']:
            row['error'] = 13
        self.assertIsNone(self.match())

    def test_original_method_identity_and_boundary(self):
        first, row = self.plan['compiler_requests']
        matches = self.reader._prefetched_rows
        self.assertTrue(matches([row], self.plan))
        for wanted in ([], [row, row], [first], [row, first], [dict(row, code_sha256='different')]):
            self.assertFalse(matches(wanted, self.plan))
        for count in (0, True, -1, 2):
            self.assertFalse(matches([row], dict(self.plan, demand_count=count)))
        duplicate = dict(self.plan, compiler_requests=[row, row])
        self.assertFalse(matches([row], duplicate))

    def compile(self, hit):
        diag = M.ENTRY.DIAG
        route = dict(kind='bytecode', stop=self.stop, request=diag.prepare(self.fx, self.fx.selection, self.stop))
        load = M._load

        def module(name):
            return self.reader if name == 'original-entry-callback-lookahead' else load(name)

        with patch.object(M, 'prepare', return_value=route), patch.object(M, '_load', side_effect=module), \
                patch.object(self.reader, 'reuse', return_value=hit) as reuse, \
                patch.object(diag.REPLAY, 'compile_batch') as fresh:
            result = M.compile_entry(self.fx, self.fx.selection, {}, None, None, None, classes=self.fx.classes,
                                     compiler=None, lock=None, jdk=None, ir=None, work=None, prefetch=('old', None))
            self.assertIs(result['route'], route)
            self.assertIs(reuse.call_args.kwargs['selection'], self.fx.selection)
            self.assertIs(reuse.call_args.args[1]['request'], result['batch'])
            if hit is None:
                fresh.assert_called_once()
                self.assertEqual(fresh.call_args.args, (self.stop, result['batch']))
            else:
                fresh.assert_not_called()
                self.assertIs(result['compilation'], hit)
                self.assertEqual(result['demand']['compiler_requests'], route['request']['compiler_requests'])

    def test_hit_keeps_current_request_and_skips_compiler(self):
        self.compile(dict(compiler_invocations=0, reused_method_ids=[12]))

    def test_miss_compiles_the_full_current_request(self):
        self.compile(None)


class ForwardedInterface(unittest.TestCase):
    def setUp(self):
        fx = self.fx = interfaces.InterfaceBatch()
        fx.setUp()
        self.selection = fx.selection
        impl = fx.files['Observed']
        impl.refs[2] = dict(fx.files['Host'].refs[1])
        impl.bodies[0] = bytes.fromhex('2a b40003 b90002 0100 b1')
        fx.site['dispatch'].update(resolved_owner=1, resolved_index=0, receiver_constraint=1)
        self.incoming = deepcopy(fx.site)
        self.outgoing = dict(deepcopy(fx.site), label='boom_batch_call_3_2_185', caller_class=3,
                             caller_methods=[4], constant=2, class_sha256=impl.cls['origin']['sha256'])
        self.cache = {r['label']: r for r in (self.incoming, self.outgoing)}
        self.tables = {7: deepcopy(fx.table)}
        reader = SimpleNamespace(site=self.cache.__getitem__, table=self.tables.__getitem__)
        patcher = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value=reader)
        patcher.start()
        self.addCleanup(patcher.stop)
        diag = M.ENTRY.DIAG
        target = diag.CODE._method(fx, impl.cls, 0, self.selection['selected_methods'])[0]
        self.stop = dict(fx.stop, actual_build='build', actual_PE='pe', actual_observation='first',
                         context_location=fx.stop['caller'], caller=None, target=target)
        seed = diag.prepare(fx, self.selection, self.stop)
        self.result = dict(kind='bytecode', stop=self.stop, request=seed)

    def expand(self, limit=32):
        return M._group_methods(self.fx, self.selection, self.result, None, limit)

    def test_forwarded_providers_retain_inherited_native_and_failure_rows(self):
        before = deepcopy(self.selection)
        result = self.expand()
        self.assertEqual(result['expansion'], 'forwarded-interface')
        plan = result['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [4, 3])
        self.assertEqual(plan['compiler_requests'][:1], result['initial_request']['compiler_requests'])
        self.assertEqual(plan['required_interface_sites'], [self.outgoing['label']])
        self.assertEqual(plan['incoming_interface']['groups'], {3: [2, 6], 4: [3], 5: [4], 6: [5]})
        self.assertEqual(plan['verified_interface_calls'][0]['error_rows'], self.fx.table['rows'][-1:])
        self.assertEqual({r['UID']: r['status'] for r in plan['dispatch_sources']},
                         {3: 'request', 4: 'direct', 5: 'native', 6: 'selected'})
        self.assertEqual(self.selection, before)
        self.assertFalse(plan['execution_inferred'] or plan['link_ready'] or plan['dispatch_rows_pruned'])

    def test_secondary_provider_contributes_direct_calls(self):
        first = self.fx.files['First']
        first.refs[1] = dict(owner='First', name='work', descriptor='()V', interface=False)
        first.bodies[0] = bytes.fromhex('b80001 b1')
        first.cls['method_ids'].append(17)
        first.methods.append(dict(name='work', descriptor='()V', access=10))
        first.bodies.append(bytes.fromhex('b1'))
        plan = self.expand()['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [4, 3, 17])
        self.assertEqual([(r['caller'], r['PC']) for r in plan['calls']], [(4, 4), (3, 0)])

    def check_retained(self, limit, reason):
        seed = deepcopy(self.result['request'])
        result = self.expand(limit)
        self.assertEqual(result['expansion'], 'forwarded-interface-retained')
        self.assertEqual(result['initial_request'], seed)
        plan = result['request']
        self.assertEqual(plan['forwarded_work'], dict(reason=reason, limit=limit, complete_expansion=False,
                                                     retained_targets=[3], native_targets=[5]))
        self.assertEqual(plan['compiler_requests'], seed['compiler_requests'])
        self.assertEqual(plan['verified_interface_calls'], seed['verified_interface_calls'])
        self.assertEqual(plan['incoming_interface']['error_rows'], self.fx.table['rows'][-1:])
        self.assertEqual({r['UID']: r['receivers'] for r in plan['dispatch_sources']},
                         {3: [2, 6], 4: [3], 5: [4], 6: [5]})
        self.assertEqual({r['UID']: r['status'] for r in plan['dispatch_sources']},
                         {3: 'retained', 4: 'direct', 5: 'native', 6: 'selected'})
        self.assertFalse(plan['link_ready'] or plan['execution_inferred'] or plan['dispatch_rows_pruned'])

    def test_large_retained_table_keeps_every_target(self):
        self.check_retained(2, 'target-limit')

    def test_forwarding_dependency_overflow_preserves_installed_table(self):
        first = self.fx.files['First']
        for uid in (17, 18):
            first.refs[uid] = dict(owner='First', name=f'work{uid}', descriptor='()V', interface=False)
            first.cls['method_ids'].append(uid)
            first.methods.append(dict(name=f'work{uid}', descriptor='()V', access=10))
            first.bodies.append(bytes.fromhex('b1'))
        first.bodies[0] = bytes.fromhex('b80011 b80012 b1')
        self.check_retained(3, 'dependency-limit')
        self.assertEqual([r['method_id'] for r in self.expand(4)['request']['compiler_requests']],
                         [4, 3, 17, 18])

    def test_invalid_implementation_is_never_treated_as_overflow(self):
        self.fx.files['First'].methods[0]['descriptor'] = '()I'
        for limit in (2, 3):
            with self.subTest(limit=limit):
                self.assertRaisesRegex(ValueError, 'Incompatible', self.expand, limit)

    def test_retained_forwarding_rejects_changed_receiver_evidence(self):
        batch = M.ENTRY.DIAG.BATCH
        partition = batch.partition

        def incomplete(*args, **kwargs):
            plan = partition(*args, **kwargs)
            plan['dispatch_sources'][0]['receivers'] = []
            return plan

        with patch.object(batch, 'partition', side_effect=incomplete):
            self.assertRaisesRegex(ValueError, 'Incomplete retained', self.expand, 2)

    def test_unrelated_interface_or_small_budget_stays_single(self):
        self.assertIs(self.expand(1), self.result)
        self.tables[8] = dict(self.tables[7], id=8)
        self.outgoing['table'] = 8
        self.assertIs(self.expand(), self.result)

    def test_changed_incoming_call_or_cache_rejected(self):
        for row, key, value in [(self.stop['original_Context'], 'PC', 2),
                                (self.incoming, 'caller_methods', [9]),
                                (self.tables[7], 'rows', self.fx.table['rows'][:-1]),
                                (self.outgoing, 'class_sha256', 'c' * 64)]:
            with self.subTest(key=key), patch.dict(row, {key: value}):
                self.assertRaises(ValueError, self.expand)

    def test_forwarded_seed_identity_rechecked(self):
        self.result['request']['compiler_requests'][0]['code_sha256'] = 'a' * 64
        self.assertRaises(ValueError, self.expand)


class InterfaceLoop(unittest.TestCase):
    def setUp(self):
        base = self.base = ForwardedInterface()
        base.setUp()
        self.addCleanup(base.doCleanups)
        files = base.fx.files
        self.host = files['Host']
        self.host.methods[0]['descriptor'] = '(LI;LConsumer;)V'
        self.host.refs[1]['descriptor'] = '()Z'
        self.host.refs[4] = dict(owner='I', name='read', descriptor='()Ljava/lang/Object;', interface=True)
        self.host.refs[5] = dict(owner='Consumer', name='use', descriptor='(Ljava/lang/Object;)V', interface=True)
        self.host.bodies[0] = bytes.fromhex('2a b90001 0100 990012 2b 2a b90004 0100 b90005 0200 a7ffeb b1')
        for name in ('I', 'First', 'Observed', 'Native', 'Old'):
            cls = files[name]
            cls.methods[0]['descriptor'] = '()Z'
            if cls.bodies[0]:
                cls.bodies[0] = bytes.fromhex('03 ac')
        obs = self.obs = files['Observed']
        obs.refs[2] = dict(self.host.refs[1])
        obs.bodies[0] = bytes.fromhex('2a b40003 b90002 0100 ac')
        for cls, uid, access, body in [(files['I'], 10, 1025, None),
                                       (obs, 11, 0x1041, bytes.fromhex('01 b0'))]:
            cls.cls['method_ids'].append(uid)
            cls.methods.append(dict(name='read', descriptor='()Ljava/lang/Object;', access=access))
            cls.bodies.append(body)
        base.incoming['descriptor'] = base.outgoing['descriptor'] = base.fx.site['descriptor'] = '()Z'
        peer = dict(deepcopy(base.incoming), label='boom_batch_call_0_4_185', constant=4,
                    descriptor='()Ljava/lang/Object;', table=8, resolved_method=10)
        peer['dispatch']['resolved_index'] = 1
        self.peer = peer
        base.cache[peer['label']] = peer
        rows = [dict(receiver=3, target=11, error=0), dict(receiver=7, target=None, error=13)]
        base.tables[8] = dict(base.tables[7], id=8, resolved_method=10, rows=rows)
        base.selection['selected_dispatch_sites'][peer['label']] = deepcopy(peer)
        base.selection['selected_dispatch_tables']['8'] = deepcopy(base.tables[8])
        base.selection['unprovided_diagnostic_symbols'] = ['boom_m4', 'boom_m3', 'boom_m11']
        self.selected = base.selection['selected_methods']
        self.selected['6'] = files['Old'].selection(0)
        self.refresh()

    def refresh(self):
        base = self.base
        self.selected['1'] = self.host.selection(0)
        diag = M.ENTRY.DIAG
        caller, raw, body = diag.CODE._method(base.fx, self.host.cls, 0, self.selected)
        op = next(i for i in diag.CODE.IR.stream(body['bytes']) if i['pc'] == 1)
        base.stop.update(context_location=dict(original=caller, operation=op, member=raw.member(1)),
                         target=diag.CODE._method(base.fx, self.obs.cls, 0, self.selected)[0])
        base.result['request'] = diag.prepare(base.fx, base.selection, base.stop)

    def test_loop_peers_keep_both_receiver_tables_and_the_original_stop(self):
        before = deepcopy(self.base.selection)
        result = self.base.expand(2)
        self.assertEqual(result['expansion'], 'interface-loop')
        plan = result['request']
        self.assertEqual([row['method_id'] for row in plan['compiler_requests']], [4, 11])
        self.assertEqual(plan['compiler_requests'][:1], result['initial_request']['compiler_requests'])
        loop = plan['loop_companion']
        self.assertEqual((loop['predicate_PC'], loop['read_PC'], loop['local']), (1, 11, 0))
        self.assertEqual((loop['receivers'], loop['target']), ([3], 11))
        self.assertEqual(loop['dispatch']['error_rows'], self.base.tables[8]['rows'][-1:])
        self.assertEqual(len(plan['dispatch_sources']), 4)
        self.assertEqual(self.base.selection, before)
        self.assertFalse(loop['execution_inferred'] or plan['dispatch_rows_pruned'] or plan['link_ready'])
        self.assertIs(self.base.expand(1), self.base.result)

    def test_unrelated_receiver_or_wrong_loop_shape_does_not_expand(self):
        code = self.host.bodies[0]
        for at, byte in [(10, 43), (8, 15), (23, 0xf4), (6, 154)]:
            with self.subTest(at=at):
                self.host.bodies[0] = code[:at] + bytes([byte]) + code[at+1:]
                self.refresh()
                self.assertNotIn('loop_companion', self.base.expand(2)['request'])

    def test_shared_predicate_requires_agreement_from_all_receivers(self):
        for table in (self.base.tables[7], self.base.selection['selected_dispatch_tables']['7']):
            table['rows'][4]['target'] = 4
        self.refresh()
        self.assertNotIn('loop_companion', self.base.expand(2)['request'])
        for table in (self.base.tables[8], self.base.selection['selected_dispatch_tables']['8']):
            table['rows'].append(dict(receiver=6, target=11, error=0))
        self.assertEqual(self.base.expand(2)['request']['loop_companion']['receivers'], [3, 6])

    def test_selected_or_uninstalled_companion_is_not_requested(self):
        self.selected['11'] = self.obs.selection(1)
        self.assertNotIn('loop_companion', self.base.expand(2)['request'])
        del self.selected['11']
        del self.base.selection['selected_dispatch_sites'][self.peer['label']]
        self.assertNotIn('loop_companion', self.base.expand(2)['request'])

    def test_changed_table_and_implementation_are_rejected(self):
        with patch.dict(self.base.tables[8], rows=[]):
            self.assertRaises(ValueError, self.base.expand, 2)
        with patch.dict(self.obs.methods[1], descriptor='()I'):
            self.assertRaisesRegex(ValueError, 'loop companion implementation', self.base.expand, 2)

    def test_budget_cannot_cut_the_companion_dependency_chain(self):
        self.obs.refs[6] = dict(owner='Observed', name='make', descriptor='()Ljava/lang/Object;', interface=False)
        self.obs.cls['method_ids'].append(12)
        self.obs.methods.append(dict(name='make', descriptor='()Ljava/lang/Object;', access=10))
        self.obs.bodies[1] = bytes.fromhex('b80006 b0')
        self.obs.bodies.append(bytes.fromhex('01 b0'))
        self.assertEqual(self.base.expand(2)['expansion'], 'forwarded-interface-retained')
        plan = self.base.expand(3)['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [4, 11, 12])


class IteratorLoop(unittest.TestCase):
    def setUp(self):
        fx = self.loop = InterfaceLoop()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        self.base = fx.base
        files = self.base.fx.files
        owner = 'java/util/Iterator'
        api = files.pop('I')
        api.name = api.cls['name'] = owner
        files[owner] = api
        for name in (owner, 'First', 'Observed', 'Native', 'Old'):
            files[name].methods[0]['name'] = 'hasNext'
        api.methods[1]['name'] = fx.obs.methods[1]['name'] = 'next'
        fx.host.refs[1].update(owner=owner, name='hasNext')
        fx.host.refs[4].update(owner=owner, name='next')
        fx.host.methods[0]['descriptor'] = '(Ljava/util/Iterator;)V'
        fx.obs.bodies[0] = bytes.fromhex('03 ac')
        fx.selected['6'] = files['Old'].selection(0)
        self.code = bytes.fromhex('2a b90001 0100 990010 2a b90004 0100 c00006 4c a7ffed b1')
        fx.host.bodies[0] = self.code
        fx.refresh()

    def test_initializer_uses_the_deepest_caller_and_keeps_both_tables(self):
        before = deepcopy(self.base.selection)
        stop = self.base.stop
        failure = dict(class_id=19, depth=8, kind=0xb001, PC=1, UID=1)
        stop.update(failures=[dict(failure, depth=2, class_id=18, PC=0), failure],
                    class_failure_locations={'19': stop['context_location']},
                    original_Context=dict(UID=99, PC=0), context_location=None)
        result = self.base.expand(2)
        self.assertEqual(result['expansion'], 'iterator-loop')
        plan = result['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [4, 11])
        self.assertEqual(plan['incoming_interface']['table'], 7)
        loop = plan['loop_companion']
        self.assertEqual((loop['predicate_PC'], loop['read_PC'], loop['local']), (1, 10, 0))
        self.assertEqual(loop['dispatch']['table'], 8)
        self.assertEqual(loop['receivers'], [3])
        self.assertFalse(loop['execution_inferred'] or plan['dispatch_rows_pruned'] or plan['link_ready'])
        self.assertEqual(self.base.selection, before)
        self.assertIs(self.base.expand(1), self.base.result)

    def test_iteration_without_cast(self):
        self.loop.host.bodies[0] = bytes.fromhex('2a b90001 0100 99000d 2a b90004 0100 4c a7fff0 b1')
        self.loop.refresh()
        self.assertEqual(self.base.expand()['expansion'], 'iterator-loop')

    def test_changed_loop_keeps_the_original_request(self):
        for at, byte in ((6, 154), (8, 15), (9, 43), (18, 87), (21, 238)):
            with self.subTest(at=at):
                self.loop.host.bodies[0] = self.code[:at] + bytes([byte]) + self.code[at+1:]
                self.loop.refresh()
                self.assertIs(self.base.expand(), self.base.result)

    def test_changed_receiver_set_and_already_available_read(self):
        self.loop.selected['11'] = self.loop.obs.selection(1)
        self.assertIs(self.base.expand(), self.base.result)
        del self.loop.selected['11']
        for table in (self.base.tables[7], self.base.selection['selected_dispatch_tables']['7']):
            table['rows'][4]['target'] = 4
        self.assertIs(self.base.expand(), self.base.result)

    def test_different_position_is_not_accepted(self):
        self.base.stop['original_Context'] = dict(UID=1, PC=0)
        self.assertRaises(ValueError, self.base.expand)


class DelegatedIterator(unittest.TestCase):
    def setUp(self):
        fixture = IteratorLoop()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.loop, self.base = fixture.loop, fixture.base
        self.loop.obs.refs[2] = dict(self.loop.host.refs[1])
        self.loop.obs.bodies[0] = bytes.fromhex('2a b40003 b90002 0100 ac')
        self.loop.refresh()

    def extend(self, limit=2):
        return M._iterator_extension(self.base.fx, self.base.selection, self.base.result, limit)

    def test_keep_delegated_predicate_and_append_read(self):
        before = deepcopy(self.base.result)
        result = self.base.expand(2)
        self.assertEqual(result['expansion'], 'iterator-loop')
        self.assertEqual(self.base.result, before)
        self.assertEqual(result['initial_request'], before['request'])
        request = result['request']
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [4, 11])
        self.assertEqual(request['calls'], before['request']['calls'])
        self.assertEqual(request['verified_interface_calls'], before['request']['verified_interface_calls'])
        self.assertEqual(request['loop_companion']['receivers'], [3])
        self.assertFalse(request['loop_companion']['execution_inferred'])
        self.assertFalse(request['linked'] or request['executed'] or request['dispatch_rows_pruned'])

    def test_no_room_keeps_the_original_walk(self):
        self.assertIsNone(self.extend(1))

    def test_branch_must_read_the_same_iterator(self):
        code = self.loop.host.bodies[0]
        self.loop.host.bodies[0] = code[:9] + b'\x2b' + code[10:]
        self.loop.refresh()
        self.assertIsNone(self.extend())

    def test_pending_interface_cannot_be_bypassed(self):
        self.base.result['request']['pending_interface_targets'] = [12]
        self.assertIsNone(self.extend())

    def test_unfinished_dependency_walk_cannot_expand(self):
        self.base.result['request']['deferred_UIDs'] = [12]
        self.assertIsNone(self.extend())

    def test_changed_original_invocation_is_rejected(self):
        self.base.result['request']['calls'][0]['PC'] += 1
        self.assertIsNone(self.extend())

    def test_changed_receiver_rows_are_rejected(self):
        self.base.result['request']['verified_interface_calls'][0]['groups'][4] = [3, 4]
        self.assertIsNone(self.extend())

    def test_already_installed_read_is_not_scheduled_again(self):
        self.loop.selected['11'] = self.loop.obs.selection(1)
        self.assertIsNone(self.extend())

    def test_read_may_not_introduce_unverified_virtual_tables(self):
        plan = self.extend()['request']
        plan['virtual_sites'].append(dict(caller=11, table_selected=False))
        with patch.object(M, '_iterator_companion', return_value=plan):
            self.assertIsNone(self.extend())

    def test_lost_predicate_dependency_is_rejected(self):
        plan = self.extend()['request']
        plan['calls'] = []
        with patch.object(M, '_iterator_companion', return_value=plan):
            self.assertIsNone(self.extend())


class IntForwarders(unittest.TestCase):
    def setUp(self):
        self.batch = M.ENTRY.DIAG.BATCH
        self.source = SimpleNamespace(classes={}, types={})
        self.sel = dict(selected_methods={}, selected_classes=[], unprovided_diagnostic_symbols=[])
        self.items, self.members = {}, {}
        self.code = dict(bytes=bytes.fromhex('2ab40001b60002ac'), handlers=[])
        for cid, uid in [(1, 11), (5, 17), (6, 18)]:
            name, owner = f'Class{cid}', f'Delegate{cid}'
            self.source.classes[cid] = dict(id=cid, name=name, method_ids=[uid],
                                            origin=dict(loader='app', sha256=name))
            self.source.types[cid] = dict(id=cid, name=name, ancestors=[2], defining_loader='app',
                                          source_sha256=name, kind=1)
            self.sel['selected_classes'].append(dict(class_id=cid, name=name, diagnostic=None, source_sha256=name))
            self.sel['unprovided_diagnostic_symbols'].append(f'boom_m{uid}')
            self.members[cid] = {1: dict(owner=name, descriptor=f'L{owner};'),
                                 2: dict(owner=owner, name='count', descriptor='()I', interface=False)}
            item = dict(UID=uid, ClassID=cid, Code_length=8, access=1, name='count', descriptor='()I')
            raw = SimpleNamespace(name=name, member=self.members[cid].__getitem__)
            self.items[cid] = item, raw, deepcopy(self.code)
        self.site = dict(site='query', member=self.members[1][2], inherited=dict(symbolic_owner=2),
                         table_selected=True, error_rows=[dict(receiver=9, error=14)])
        self.seed = dict(virtual_sites=[self.site], dispatch_sources=[
            dict(UID=18, status='retained', receivers=[6]), dict(UID=17, status='retained', receivers=[5])])
        self.stop = dict(target=self.items[1][0], actual_build='program', actual_PE='image', actual_observation='run')

    def expand(self, limit=3, *, modify=None):
        def partition(*args, extra_roots, **kwargs):
            roots = [self.stop['target'], *extra_roots]
            ids = [r['UID'] for r in roots]
            out = deepcopy(self.seed)
            for group in out['dispatch_sources']:
                if group['UID'] in ids:
                    group['status'] = 'direct'
            out.update(direct_method_ids=ids, additional_virtual_ids=[], deferred_UIDs=[], dispatch_rows_pruned=False,
                       calls=[dict(caller=r['UID'], PC=4, opcode=182, member=self.members[r['ClassID']][2])
                              for r in roots])
            if modify:
                modify(out)
            return out

        with patch.object(self.batch.Q.B, '_method', side_effect=lambda _, cls, *args: self.items[cls['id']]), \
                patch.object(self.batch, 'partition', side_effect=partition), \
                patch.object(M.ENTRY.DIAG.REPLAY, 'requests', side_effect=lambda _, p: p['direct_method_ids']):
            return M._int_forwarders(self.source, self.sel, self.stop, self.seed, limit)

    def test_retains_receivers_and_uses_stable_method_order(self):
        before = deepcopy(self.seed)
        plan = self.expand()
        self.assertEqual(plan['compiler_requests'], [11, 17, 18])
        self.assertEqual(plan['int_forwarders'], dict(site='query', methods=[17, 18], execution_inferred=False))
        self.assertEqual(plan['virtual_sites'], [self.site])
        self.assertEqual(before, self.seed)

    def test_budget_preserves_remaining_diagnostics(self):
        self.assertIsNone(self.expand(limit=1))
        plan = self.expand(limit=2)
        self.assertEqual(plan['compiler_requests'], [11, 17])
        self.assertEqual(plan['dispatch_sources'][0], self.seed['dispatch_sources'][0])

    def test_skips_complex_and_synchronized_implementations(self):
        self.items[5][2]['bytes'] = bytes.fromhex('2ab40001b60002b60003ac')
        self.items[6][0]['access'] |= 0x20
        self.assertIsNone(self.expand())

    def test_requires_exact_instance_field_and_query(self):
        self.members[5][1]['owner'] = 'Other'
        self.members[6][1]['descriptor'] = 'LWrong;'
        self.assertIsNone(self.expand())
        self.members[5][1]['owner'] = 'Class5'
        self.members[5][2]['name'] = 'different'
        self.assertIsNone(self.expand())

    def test_anchor_requires_original_instructions_without_handlers(self):
        self.items[1][2]['handlers'] = [{}]
        self.assertIsNone(self.expand())
        self.items[1][2].update(bytes=bytes.fromhex('2ab40001b80002ac'), handlers=[])
        self.assertIsNone(self.expand())

    def test_skips_unrelated_and_already_selected_methods(self):
        self.source.types[5]['ancestors'] = [4]
        self.sel['selected_methods']['18'] = {}
        self.assertIsNone(self.expand())

    def test_new_virtual_table_or_dependency_preserves_single_request(self):
        self.assertIsNone(self.expand(modify=lambda p: p['virtual_sites'].append(dict(table_selected=False))))
        self.assertIsNone(self.expand(modify=lambda p: p['additional_virtual_ids'].append(12)))

    def test_rejects_changed_receivers_and_call_position(self):
        with self.assertRaises(ValueError):
            self.expand(modify=lambda p: p['dispatch_sources'][0]['receivers'].clear())
        with self.assertRaises(ValueError):
            self.expand(modify=lambda p: p['calls'][1].update(PC=5))


class IndexedReads(unittest.TestCase):
    def setUp(self):
        self.batch = M.ENTRY.DIAG.BATCH
        self.calls = self.batch.Q.B
        self.signature = '(I)Ljava/lang/Object;'
        self.method = dict(UID=17, name='get', descriptor=self.signature, access=1)
        self.members = {2: dict(owner='Holder', descriptor='[Ljava/lang/Object;'),
                        3: dict(owner='Holder', descriptor='Ljava/lang/Object;'),
                        4: dict(owner='Bounds', descriptor='(II)I', interface=False)}
        self.raw = SimpleNamespace(name='Holder', member=self.members.__getitem__)
        self.array = dict(handlers=[], bytes=bytes.fromhex('2ab400021b32b0'))
        self.single = dict(handlers=[], bytes=bytes.fromhex('1b04b80004572ab40003b0'))
        self.source = SimpleNamespace(
            classes={5: dict(id=5, name='Holder', origin=dict(loader='app', sha256='a'), method_ids=[17])},
            types={5: dict(id=5, name='Holder', defining_loader='app', kind=1, ancestors=[2], source_sha256='a')})
        self.selection = dict(selected_methods={'99': {}}, unprovided_diagnostic_symbols=['boom_m17'],
                              selected_classes=[dict(class_id=5, name='Holder', diagnostic=None, source_sha256='a')])
        self.site = dict(site='read', table_selected=True, inherited=dict(symbolic_owner=2),
                         member=dict(name='get', descriptor=self.signature, interface=False))
        self.seed = dict(virtual_sites=[self.site], dispatch_sources=[
            dict(UID=17, receivers=[5, 6], status='retained'), dict(UID=18, receivers=[8], status='retained')])
        self.stop = dict(target=dict(UID=11), actual_build='build', actual_PE='image', actual_observation='entry')

    def accepts(self, body):
        return M._indexed_reader(self.source, self.selection['selected_methods'], self.method, self.raw, body)

    def expand(self, limit=2, **changes):
        out = deepcopy(self.seed)
        out['dispatch_sources'][0]['status'] = 'direct'
        out.update(direct_method_ids=[11, 17], additional_virtual_ids=[], dispatch_rows_pruned=False)
        out.update(changes)
        with patch.object(self.calls, '_method', return_value=(self.method, self.raw, self.array)), \
                patch.object(self.batch, 'partition', return_value=out) as partition, \
                patch.object(M.ENTRY.DIAG.REPLAY, 'requests', return_value=[11, 17]):
            result = M._indexed_readers(self.source, self.selection, self.stop, self.seed, limit)
            if result:
                self.assertEqual(partition.call_args.kwargs['extra_roots'], [self.method])
                self.assertEqual(partition.call_args.kwargs['max_methods'], limit)
        return result

    def test_array_read_requires_original_index_and_array_field(self):
        self.assertTrue(self.accepts(self.array))
        self.assertFalse(self.accepts(dict(self.array, bytes=bytes.fromhex('2ab400020332b0'))))
        self.members[2]['descriptor'] = '[I'
        self.assertFalse(self.accepts(self.array))

    def test_singleton_requires_existing_static_call(self):
        with patch.object(self.calls, '_resolve', return_value=(dict(kind='selected', target=99), None)):
            self.assertTrue(self.accepts(self.single))
            self.selection['selected_methods'].clear()
            self.assertFalse(self.accepts(self.single))
        with patch.object(self.calls, '_resolve', return_value=(dict(kind='native'), None)):
            self.assertFalse(self.accepts(self.single))

    def test_incompatible_instruction_or_field_does_not_expand(self):
        self.assertFalse(self.accepts(dict(self.single, bytes=bytes.fromhex('1b04b80004592ab40003b0'))))
        self.members[4]['descriptor'] = '(II)V'
        self.assertFalse(self.accepts(self.single))
        self.members[2]['owner'] = 'Other'
        self.assertFalse(self.accepts(self.array))

    def test_handler_and_synchronized_methods_are_excluded(self):
        self.assertFalse(self.accepts(dict(self.array, handlers=[{}])))
        self.method['access'] |= 0x20
        self.assertFalse(self.accepts(self.array))

    def test_schedules_whole_group_without_asserting_execution(self):
        original = deepcopy(self.seed)
        plan = self.expand()
        self.assertEqual(plan['dispatch_sources'][0], dict(UID=17, receivers=[5, 6], status='direct'))
        self.assertEqual(plan['dispatch_sources'][1], original['dispatch_sources'][1])
        self.assertEqual(plan['indexed_readers'], dict(site='read', methods=[17], execution_inferred=False))
        self.assertEqual(self.seed, original)

    def test_method_budget_and_existing_table_are_required(self):
        self.assertIsNone(self.expand(limit=1))
        self.site['table_selected'] = False
        self.assertIsNone(self.expand())

    def test_unrelated_receiver_or_missing_diagnostic_stays_pending(self):
        self.source.types[5]['ancestors'] = [3]
        self.assertIsNone(self.expand())
        self.source.types[5]['ancestors'] = [2]
        self.selection['unprovided_diagnostic_symbols'].clear()
        self.assertIsNone(self.expand())

    def test_wrong_loader_or_source_is_rejected(self):
        self.source.types[5]['defining_loader'] = 'other'
        self.assertRaises(ValueError, self.expand)
        self.source.types[5]['defining_loader'] = 'app'
        self.selection['selected_classes'][0]['source_sha256'] = 'other'
        self.assertRaises(ValueError, self.expand)

    def test_changed_group_or_missing_error_rows_is_rejected(self):
        self.assertRaises(ValueError, self.expand, dispatch_sources=[])
        self.assertRaises(ValueError, self.expand, virtual_sites=[dict(self.site, error_rows=[{}])])
        self.assertRaises(ValueError, self.expand, dispatch_rows_pruned=True)


class ForwardedReaders(unittest.TestCase):
    def setUp(self):
        loop = InterfaceLoop()
        loop.setUp()
        self.addCleanup(loop.doCleanups)
        base = self.base = loop.base
        # A delegated predicate with no loop. Two receivers inherit the same field reader.
        loop.host.bodies[0] = bytes.fromhex('2a b90001 0100 57 b1')
        first = self.first = base.fx.files['First']
        first.bodies[0] = bytes.fromhex('2a b40001 ac')
        first.refs[1] = dict(owner='First', name='flag', descriptor='Z')
        first.fields = [dict(name='flag', descriptor='Z', access=2)]
        first.code = lambda m: dict(bytes=first.bodies[first.methods.index(m)],
                                    max_locals=1, max_stack=1, handlers=[])
        self.state = dict(class_id=first.cls['id'], source_sha256=first.cls['origin']['sha256'])
        base.selection['selected_classes'] = [self.state]
        loop.refresh()

    def test_overflow_groups_reader_once_and_preserves_native_and_error_rows(self):
        before = deepcopy(self.base.selection)
        result = self.base.expand(2)
        plan = result['request']
        self.assertEqual(result['expansion'], 'forwarded-interface-retained')
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [4, 3])
        self.assertEqual(plan['calls'], result['initial_request']['calls'])
        self.assertEqual(plan['forwarded_work']['field_readers'], [3])
        self.assertEqual(plan['forwarded_work']['native_targets'], [5])
        self.assertEqual(plan['incoming_interface']['groups'][3], [2, 6])
        self.assertEqual(plan['verified_interface_calls'][0]['error_rows'], self.base.fx.table['rows'][-1:])
        self.assertFalse(plan['execution_inferred'] or plan['dispatch_rows_pruned'])
        self.assertEqual(self.base.selection, before)
        self.assertIs(self.base.expand(1), self.base.result)

    def test_only_ready_classes_and_pending_nonvolatile_fields_are_candidates(self):
        for row, update in ((self.base.selection, dict(selected_classes=[])),
                            (self.base.selection, dict(unprovided_diagnostic_symbols=['boom_m4'])),
                            (self.state, dict(diagnostic=7)), (self.first.fields[0], dict(access=0x42)),
                            (self.first.refs[1], dict(owner='Other'))):
            with self.subTest(update=update), patch.dict(row, update):
                self.base.check_retained(2, 'target-limit')

    def test_mismatched_declaring_class_cannot_supply_a_reader(self):
        self.state['source_sha256'] = 'b' * 64
        self.assertRaisesRegex(ValueError, 'Different retained Class', self.base.expand, 2)

    def test_complete_expansion_keeps_existing_order(self):
        result = self.base.expand(32)
        self.assertEqual(result['expansion'], 'forwarded-interface')
        self.assertNotIn('forwarded_work', result['request'])
        self.assertEqual([r['method_id'] for r in result['request']['compiler_requests']], [4, 3])


class NewInterface(unittest.TestCase):
    def setUp(self):
        fx = self.fx = interfaces.InterfaceBatch()
        fx.setUp()
        self.selection = fx.selection
        del self.selection['selected_methods']['1']
        self.selection['selected_dispatch_sites'].clear()
        self.selection['selected_dispatch_tables'].clear()
        fx.reader.site(fx.site['label'])['dispatch'].update(resolved_owner=1, resolved_index=0,
                                                           receiver_constraint=1)
        patcher = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value=fx.reader)
        patcher.start()
        self.addCleanup(patcher.stop)
        diag = M.ENTRY.DIAG
        target = diag.CODE._method(fx, fx.classes[0], 0, self.selection['selected_methods'])[0]
        stop = dict(fx.stop, actual_build='build', actual_PE='pe', actual_observation='first',
                    original_Context=dict(UID=88, PC=15), context_location=dict(operation=dict(opcode=178)),
                    caller=None, diagnostic=dict(canonical_symbol='boom_m1'), target=target)
        self.seed = diag.prepare(fx, self.selection, stop)
        self.result = dict(kind='bytecode', stop=stop, request=self.seed)

    def expand(self, limit=32):
        return M._group_methods(self.fx, self.selection, self.result, None, limit)

    def mixed_interfaces(self):
        fx = self.fx
        host = fx.files['Host']
        host.bodies[0] = bytes.fromhex('2a b90001 0100 2a b90002 0100 b1')
        host.refs[2] = dict(owner='I', name='check', descriptor='()V', interface=True)
        for name, uid, flags, code in [('I', 7, 1025, None), ('First', 8, 1, b'\xb1')]:
            owner = fx.files[name]
            owner.methods.append(dict(name='check', descriptor='()V', access=flags))
            owner.bodies.append(code)
            owner.cls['method_ids'].append(uid)
        first = fx.reader.site(fx.site['label'])
        second = dict(first, label='boom_batch_call_0_2_185', constant=2, table=8,
                      resolved_method=7, dispatch=dict(first['dispatch'], resolved_index=1))
        rows = [dict(receiver=r, target=8, error=0) for r in (2, 6)] + [fx.table['rows'][-1]]
        table = dict(fx.table, id=8, rows=rows, resolved_method=7)
        fx.reader.site = {s['label']: s for s in (first, second)}.__getitem__
        fx.reader.table = {7: fx.table, 8: table}.__getitem__
        self.selection['selected_dispatch_tables']['8'] = deepcopy(table)
        stop = self.result['stop']
        diag = M.ENTRY.DIAG
        stop['target'] = diag.CODE._method(fx, fx.classes[0], 0, self.selection['selected_methods'])[0]
        self.result['request'] = self.seed = diag.prepare(fx, self.selection, stop)

    def nested_interface(self):
        fx = self.fx
        host = fx.files['Host']
        host.refs[17] = dict(owner='Host', name='work', descriptor='()V', interface=False)
        host.cls['method_ids'].append(17)
        host.methods.append(dict(name='work', descriptor='()V', access=10))
        host.bodies.append(host.bodies[0])
        host.bodies[0] = bytes.fromhex('b80011 b1')
        fx.reader.site(fx.site['label'])['caller_methods'] = [17]
        stop = self.result['stop']
        diag = M.ENTRY.DIAG
        stop['target'] = diag.CODE._method(fx, fx.classes[0], 0, self.selection['selected_methods'])[0]
        self.result['request'] = self.seed = diag.prepare(fx, self.selection, stop)

    def callback_interface(self, *, nested=False):
        fx = self.fx
        host = fx.files['Host']
        host.cls['method_ids'].append(17)
        host.methods.append(dict(name='work', descriptor='(LI;)V', access=10))
        host.bodies.append(host.bodies[0])
        host.bodies[0] = bytes.fromhex('ba00090000 57 b1')
        fx.reader.site(fx.site['label'])['caller_methods'] = [17]
        if nested:
            fx.files['First'].bodies[0] = bytes.fromhex('ba000a0000 57 b1')
            host.cls['method_ids'].append(18)
            host.methods.append(dict(name='inner', descriptor='()V', access=10))
            host.bodies.append(b'\xb1')
        diag = M.ENTRY.DIAG
        stop = self.result['stop']
        stop['target'] = diag.CODE._method(fx, host.cls, 0, self.selection['selected_methods'])[0]
        self.result['request'] = self.seed = diag.prepare(fx, self.selection, stop)

        def contract(sources, cls, raw, cp):
            uid, slot = {9: (1, 1), 10: (3, 2)}[cp]
            source = raw.methods[0]
            origin = dict(method=uid, pc=0, name=source['name'], descriptor=source['descriptor'],
                          code_sha256=sha256(raw.bodies[0]).hexdigest())
            member = dict(class_id=0, method=host.cls['method_ids'][slot], owner=host.name,
                          class_sha256=host.cls['origin']['sha256'],
                          code_sha256=sha256(host.bodies[slot]).hexdigest(), **host.methods[slot])
            return 'static', dict(rule='test-reference', host=dict(class_id=cls['id']), constant=cp,
                                  source_instruction=origin,
                                  binding_label=f"boom_batch_call_{cls['id']}_{cp}_186",
                                  implementation_member=member)

        stub = patch.object(M, '_callback_contract', side_effect=contract)
        stub.start()
        self.addCleanup(stub.stop)

    def test_callback_interface_follows_targets_and_keeps_error_rows(self):
        self.callback_interface()
        saved = deepcopy((self.seed, self.selection))
        result = self.expand(4)
        plan = result['request']
        self.assertEqual(result['expansion'], 'callback-dependencies')
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [1, 17, 3, 4])
        self.assertEqual(plan['callback_method_ids'], [17])
        self.assertEqual(plan['pending_interface_targets'], [5])
        self.assertEqual(plan['required_interface_tables'], [7])
        site, = plan['verified_interface_calls']
        self.assertEqual(site['caller'], 17)
        self.assertEqual(site['error_rows'], self.fx.table['rows'][-1:])
        self.assertFalse(plan['dispatch_rows_pruned'] or plan['factories_installed'] or plan['execution_inferred'])
        self.assertEqual((self.seed, self.selection), saved)

    def test_callback_interface_over_budget_retains_entire_callback_prefix(self):
        self.callback_interface()
        large = self.expand(4)['request']
        for limit in (2, 3):
            plan = self.expand(limit)['request']
            self.assertEqual(plan['compiler_requests'], large['compiler_requests'][:2])
            self.assertEqual(plan['callback_method_ids'], [17])
            self.assertEqual(plan['nested_factories'], large['nested_factories'])
            self.assertEqual(plan['verified_interface_calls'], large['verified_interface_calls'])
            self.assertEqual(plan['pending_interface_targets'], [3, 4, 5])

    def test_callback_interface_walks_a_second_factory_in_an_implementation(self):
        self.callback_interface(nested=True)
        plan = self.expand(5)['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [1, 17, 3, 4, 18])
        self.assertEqual(plan['callback_method_ids'], [17, 18])
        self.assertEqual([f['caller'] for f in plan['nested_factories']], [1, 3])
        self.assertTrue(all(not f['observed'] for f in plan['nested_factories']))
        self.assertEqual(plan['pending_interface_targets'], [5])

    def test_callback_interface_rejects_changed_call_prefix(self):
        self.callback_interface()
        walk = M._new_interface

        def changed(*args):
            result = walk(*args)
            result['calls'][0]['PC'] += 1
            return result

        with patch.object(M, '_new_interface', side_effect=changed):
            self.assertRaisesRegex(ValueError, 'changed the callback prefix', self.expand)

    def test_nested_interface_in_direct_dependency_preserves_original_prefix(self):
        self.nested_interface()
        before, selection = deepcopy(self.seed), deepcopy(self.selection)
        result = self.expand(4)
        self.assertEqual(result['expansion'], 'new-interface')
        plan = result['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [1, 17, 3, 4])
        self.assertEqual(plan['compiler_requests'][:2], before['compiler_requests'])
        self.assertEqual(plan['calls'][:len(before['calls'])], before['calls'])
        self.assertEqual(plan['verified_interface_calls'], before['verified_interface_calls'])
        self.assertEqual(plan['verified_interface_calls'][0]['error_rows'], self.fx.table['rows'][-1:])
        self.assertEqual(plan['pending_interface_targets'], [5])
        self.assertFalse(plan['link_ready'] or plan['dispatch_rows_pruned'])
        self.assertEqual(self.seed, before)
        self.assertEqual(self.selection, selection)

    def test_nested_interface_over_budget_keeps_original_batch_intact(self):
        self.nested_interface()
        before = deepcopy(self.seed)
        for limit in (2, 3):
            self.assertIs(self.expand(limit), self.result)
            self.assertEqual(self.seed, before)

    def test_nested_interface_rejects_changed_sources_and_inventory(self):
        self.nested_interface()
        with patch.dict(self.seed, pending_interface_targets=[3]):
            self.assertRaisesRegex(ValueError, 'interface inventory', self.expand)
        self.seed['compiler_requests'][1]['code_sha256'] = 'f' * 64
        self.assertRaisesRegex(ValueError, 'Changed original request', self.expand)

    def test_new_and_retained_interface_tables_in_one_method(self):
        self.mixed_interfaces()
        before = deepcopy(self.selection)
        plan = self.expand()['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [1, 3, 4])
        self.assertEqual(plan['required_interface_tables'], [7])
        self.assertEqual(plan['required_interface_sites'], ['boom_batch_call_0_1_185', 'boom_batch_call_0_2_185'])
        self.assertEqual(plan['pending_interface_targets'], [5])
        self.assertEqual(plan['verified_interface_calls'], self.seed['verified_interface_calls'])
        retained, = [r for r in plan['dispatch_sources'] if r['table'] == 8]
        self.assertEqual((retained['UID'], retained['status'], retained['receivers']), (8, 'retained', [2, 6]))
        self.assertEqual(plan['verified_interface_calls'][1]['error_rows'], self.fx.table['rows'][-1:])
        self.assertEqual(self.selection, before)

    def test_shared_new_table_deduplicates_targets_and_keeps_both_calls(self):
        fx = self.fx
        fx.files['Host'].bodies[0] = bytes.fromhex('2a b90001 0100 2a b90001 0100 b1')
        stop = self.result['stop']
        diag = M.ENTRY.DIAG
        stop['target'] = diag.CODE._method(fx, fx.classes[0], 0, self.selection['selected_methods'])[0]
        self.result['request'] = self.seed = diag.prepare(fx, self.selection, stop)
        self.assertIs(self.expand(2), self.result)
        plan = self.expand()['request']
        self.assertEqual(plan['additional_virtual_ids'], [3, 4])
        self.assertEqual(plan['required_interface_sites'], ['boom_batch_call_0_1_185'])
        self.assertEqual([r['PC'] for r in plan['verified_interface_calls']], [1, 7])

    def test_mixed_interface_rejects_changed_retained_rows(self):
        self.mixed_interfaces()
        self.selection['selected_dispatch_tables']['8']['rows'].pop()
        self.assertRaisesRegex(ValueError, 'Retained interface dispatch differs', self.expand)

    def test_mixed_interface_requires_all_pending_targets_and_sites(self):
        self.mixed_interfaces()
        for key in ('pending_interface_targets', 'required_interface_sites', 'verified_interface_calls'):
            with self.subTest(key=key), patch.dict(self.seed, {key: self.seed[key][:-1]}):
                self.assertRaisesRegex(ValueError, 'interface inventory', self.expand)

    def test_nested_initialization_expands_all_new_interface_receivers(self):
        before = deepcopy(self.selection)
        result = self.expand()
        self.assertEqual(result['expansion'], 'new-interface')
        plan = result['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [1, 3, 4])
        self.assertEqual(plan['verified_interface_calls'], self.seed['verified_interface_calls'])
        self.assertEqual(plan['verified_interface_calls'][0]['groups'][3], [2, 6])
        self.assertEqual(plan['verified_interface_calls'][0]['error_rows'], self.fx.table['rows'][-1:])
        self.assertEqual(plan['pending_interface_targets'], [5])
        self.assertEqual({r['UID']: r['status'] for r in plan['dispatch_sources']},
                         {3: 'request', 4: 'request', 5: 'native', 6: 'selected'})
        self.assertEqual(self.selection, before)
        self.assertFalse(plan['execution_inferred'] or plan['link_ready'] or plan['dispatch_rows_pruned'])

    def test_deeper_calls_exceeding_limit_keep_complete_seed(self):
        first = self.fx.files['First']
        for uid in (17, 18):
            first.refs[uid] = dict(owner='First', name=f'work{uid}', descriptor='()V', interface=False)
            first.cls['method_ids'].append(uid)
            first.methods.append(dict(name=f'work{uid}', descriptor='()V', access=10))
            first.bodies.append(bytes.fromhex('b1'))
        first.bodies[0] = bytes.fromhex('b80011 b80012 b1')
        before = deepcopy(self.seed)
        self.assertIs(self.expand(2), self.result)
        self.assertIs(self.expand(4), self.result)
        self.assertEqual(self.seed, before)
        plan = self.expand(5)['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [1, 3, 4, 17, 18])

    def test_changed_table_or_pending_list_is_rejected(self):
        for change in (dict(required_interface_tables=[8]), dict(required_interface_sites=[]),
                       dict(pending_interface_targets=[3]), dict(verified_interface_calls=[])):
            with self.subTest(change=change), patch.dict(self.seed, change):
                self.assertRaisesRegex(ValueError, 'interface inventory', self.expand)

    def test_changed_implementation_is_not_a_budget_overflow(self):
        self.fx.files['First'].methods[0]['descriptor'] = '()I'
        self.assertRaisesRegex(ValueError, 'Incompatible', self.expand)

    def test_changed_compiler_request_rejected(self):
        self.seed['compiler_requests'][0]['code_sha256'] = 'f' * 64
        self.assertRaisesRegex(ValueError, 'Changed original request', self.expand)


class LiteralSelection(unittest.TestCase):
    def setUp(self):
        self.fx = returns.ReturnBatch()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.sel = self.fx.selection
        self.table = self.sel['selected_dispatch_tables']['6']
        self.table.update(interface=False, resolved_method=70)
        self.site = dict(label='boom_batch_call_8_5_182', caller_class=8, caller_methods=[80],
                         class_sha256='a'*64, constant=5, opcode=182, table=6, resolved_method=70,
                         descriptor=returns.B.STRING_DESCRIPTOR, diagnostic=None)
        self.sel['selected_dispatch_sites'] = {self.site['label']: self.site}
        for key, owner in self.fx.owners.items():
            owner.methods[0]['descriptor'] = returns.B.STRING_DESCRIPTOR
            owner.cp[1] = (8, [65 + key])
        target = returns.B.CALLS._method(self.fx, self.fx.classes[2], 0, {})[0]
        caller = dict(UID=80, ClassID=8, origin=dict(sha256=self.site['class_sha256']))
        self.op = dict(opcode=182, operand=dict(Constant=5))
        stop = dict(verified=True, actual_build='build', actual_PE='pe', actual_observation='one',
                    next_is_original_Java_Code_gap=True, diagnostic=dict(canonical_symbol='boom_m20'),
                    context_location=dict(original=caller, operation=self.op), target=target)
        seed = returns.B.CALLS.discover_roots(self.fx, self.sel, [target])
        seed.update(actual_build='build', actual_PE='pe', entry='one', execution_inferred=False,
                    actual_graph_installed=False, dispatch_rows_pruned=False,
                    direct_method_ids=[20], additional_virtual_ids=[])
        seed['compiler_requests'] = M.ENTRY.DIAG.REPLAY.requests(stop, seed)
        self.result = dict(kind='bytecode', stop=stop, request=seed)

    def expand(self, limit=10):
        return M._group_methods(self.fx, self.sel, self.result, None, limit)

    def enum_choices(self):
        self.table['interface'] = True
        self.site.update(label='boom_batch_call_8_5_185', opcode=185, dispatch=dict(interface=True))
        self.sel['selected_dispatch_sites'] = {self.site['label']: self.site}
        self.sel['unprovided_diagnostic_symbols'] = ['boom_m10', 'boom_m20', 'boom_m30']
        self.fx.owners = {i: returns.EnumOwner(i) for i in (1, 2, 3)}
        self.fx.classes = {0: returns.EnumOwner(0).cls, **{k: v.cls for k, v in self.fx.owners.items()}}
        for state in self.sel['selected_classes']:
            state['diagnostic'] = None
        target = returns.B.CALLS._method(self.fx, self.fx.classes[2], 0, {})[0]
        location = self.result['stop']['context_location']
        location['original']['already_selected_Code'] = True
        location.update(member=dict(name='type', descriptor=target['descriptor'], interface=True))
        self.op.update(pc=12, opcode=185, operand=dict(Interface=dict(constant=5)))
        stop = self.result['stop']
        stop.update(target=target, failures=[dict(UID=80, PC=12, depth=3, kind=0xb001, class_id=7)],
                    class_failure_locations={7: location}, context_location={})
        seed = self.result['request']
        seed.update(returns.B.CALLS.discover_roots(self.fx, self.sel, [target]))
        seed['compiler_requests'] = M.ENTRY.DIAG.REPLAY.requests(stop, seed)

    def test_enum_choice_at_initializer_interface_call(self):
        self.enum_choices()
        group = self.expand()
        self.assertEqual(group['expansion'], 'enum-string-choices')
        self.assertEqual(group['initial_request']['direct_method_ids'], [20])
        self.assertEqual(group['request']['direct_method_ids'], [20, 10, 30])
        self.assertEqual([r['UID'] for r in group['request']['enum_string_choices']], [20, 10, 30])
        self.assertFalse(group['request']['execution_inferred'])
        self.assertEqual(self.expand(2)['request']['untouched_targets'], [30])
        self.assertIs(self.expand(1), self.result)

    def test_enum_choice_skips_different_archive_and_transformed_peers(self):
        self.enum_choices()
        self.fx.classes[1]['origin']['source_id'] = 'another.jar'
        self.fx.classes[3]['origin']['transformed'] = True
        self.assertIs(self.expand(), self.result)

    def test_enum_choice_needs_a_pending_direct_receiver(self):
        self.enum_choices()
        self.sel['unprovided_diagnostic_symbols'].remove('boom_m10')
        self.assertEqual(self.expand()['request']['direct_method_ids'], [20, 30])
        self.table['rows'][1]['target'] = 10
        self.assertIs(self.expand(), self.result)

    def test_enum_choice_rejects_mismatched_initializer_site(self):
        self.enum_choices()
        self.site['class_sha256'] = 'b' * 64
        self.assertIs(self.expand(), self.result)

    def test_virtual_string_returns_preserve_original_request(self):
        group = self.expand()
        self.assertEqual(group['expansion'], 'literal-return')
        batch = group['request']
        self.assertEqual(batch['direct_method_ids'], [20, 10, 30])
        self.assertEqual([m['method_id'] for m in batch['compiler_requests']], [20, 10, 30])
        self.assertEqual([s['utf16'] for s in batch['literal_returns']], [[67], [66], [68]])
        self.assertEqual(group['initial_request']['direct_method_ids'], [20])
        self.assertFalse(batch['execution_inferred'])
        self.assertFalse(batch['dispatch_rows_pruned'])
        self.assertEqual(self.expand(2)['request']['untouched_targets'], [30])

    def test_interface_returns_and_selected_peers(self):
        self.table['interface'] = True
        self.op.update(opcode=185, operand=dict(Interface=dict(constant=5)))
        self.site.update(label='boom_batch_call_8_5_185', opcode=185)
        self.sel['selected_dispatch_sites'] = {self.site['label']: self.site}
        self.sel['selected_methods']['10'] = {}
        batch = self.expand()['request']
        self.assertEqual(batch['direct_method_ids'], [20, 30])
        self.assertEqual(batch['already_selected_targets'], [10])

    def test_unrelated_dispatch_stays_single(self):
        for obj, field, value in ((self.site, 'class_sha256', 'b'*64), (self.site, 'table', 7),
                                  (self.site, 'descriptor', '()I'), (self.table, 'interface', True),
                                  (self.table, 'resolved_method', 71), (self.site, 'diagnostic', 1),
                                  (self.table, 'rows', [self.table['rows'][0]])):
            with self.subTest(field=field), patch.dict(obj, {field: value}):
                self.assertIs(self.expand(), self.result)

    def test_non_string_constant_stays_single(self):
        self.fx.owners[2].cp[1] = (7, 'app/C2')
        self.assertIs(self.expand(), self.result)

    def test_different_original_request_rejected(self):
        self.result['request']['compiler_requests'][0]['code_sha256'] = 'b'*64
        with self.assertRaises(ValueError):
            self.expand()


class GroupSelection(unittest.TestCase):
    def setUp(self):
        self.g = getters.Batch()
        self.g.setUp()
        self.addCleanup(self.g.doCleanups)
        self.g.set_reader(0, 'Z', 0xac)
        self.g.virtual_site(0)
        self.g.virtual_site(1)
        self.sources = SimpleNamespace(classes=self.g.classes, raw=lambda cls: self.g.reader)
        self.result = dict(kind='bytecode', request=self.g.req, stop=self.g.stop)

    def expand(self, limit=512):
        data = {x.name.encode(): x for x in (self.g.reader, self.g.caller)}
        with patch.object(M, '_load', return_value=getters.B), patch.object(
                getters.B.IR, 'Source', side_effect=data.__getitem__):
            return M._group_methods(self.sources, self.g.sel, self.result, lambda c: c['name'].encode(), limit)

    def test_boolean_reader_stays_first(self):
        plan = self.expand()
        self.assertEqual(plan['expansion'], 'field-reader')
        self.assertIs(plan['stop'], self.g.stop)
        self.assertIs(plan['initial_request'], self.g.req)
        self.assertEqual(plan['request']['direct_method_ids'], [20, 19])
        self.assertEqual(self.g.req['direct_method_ids'], [20])
        self.assertEqual(self.expand(1)['request']['direct_method_ids'], [20])

    def test_other_routes_remain_unchanged(self):
        for kind in ('native', 'static-lambda'):
            with patch.dict(self.result, kind=kind):
                self.assertIs(self.expand(), self.result)
        with patch.dict(self.g.stop['target'], Code_length=16):
            self.assertIs(self.expand(), self.result)

    def test_nonvirtual_or_uninstalled_caller_stays_single(self):
        with patch.dict(self.g.stop['context_location']['operation'], opcode=184):
            self.assertIs(self.expand(), self.result)
        self.g.sel['selected_dispatch_sites'].clear()
        self.assertIs(self.expand(), self.result)

    def test_unrelated_five_byte_method_stays_single(self):
        self.g.reader.bodies[0] = bytes.fromhex('2ab60001ac')
        self.assertIs(self.expand(), self.result)

    def test_ambiguous_observed_target_is_rejected(self):
        table = self.g.sel['selected_dispatch_tables']['40']
        table['rows'].append(dict(table['rows'][0]))
        self.assertRaises(ValueError, self.expand)

    def test_release_group_respects_request_limit(self):
        fx = releases.ReleaseBatch()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        seed = fx.check()
        for key in ('direct_method_ids', 'original_method_roots', 'virtual_sites', 'compiler_requests'):
            seed[key] = seed[key][:1]
        seed['calls'] = seed['calls'][:2]
        seed['virtual_sites'][0]['table_selected'] = True
        fx.stop['context_location'] = dict(original=dict(UID=1, ClassID=0),
                                           operation=dict(opcode=182, operand=dict(Constant=2)))
        fx.sites['boom_batch_call_0_2_182'] = fx.sites.pop('pkg/B')
        fx.sites['boom_batch_call_0_2_182']['label'] = 'boom_batch_call_0_2_182'
        result = dict(kind='bytecode', request=seed, stop=fx.stop)
        with patch.object(M, '_load', return_value=releases.R), patch.object(
                releases.R.Q.V.I, '_cache', return_value=None), patch.object(
                releases.R.Q, '_dispatch_layer', fx.layer):
            for limit, expected in ((1, [20]), (2, [20, 10])):
                group = M._group_methods(fx.sources, fx.selection, result, None, limit)
                self.assertEqual(group['request']['direct_method_ids'], expected)
                self.assertEqual(group['expansion'], 'release')
                self.assertFalse(group['request']['execution_inferred'])


class InterfaceForwarderFixture(unittest.TestCase):
    def setUp(self):
        fx = self.fx = interfaces.InterfaceBatch()
        fx.setUp()
        self.selection = fx.selection
        selected = self.selection['selected_methods']
        host = fx.files['Host']
        host.bodies[0] = bytes.fromhex('2a b90001 0100 57 b1')
        host.refs[1]['descriptor'] = fx.site['descriptor'] = '()LValue;'
        fx.files['I'].methods[0]['descriptor'] = '()LValue;'
        fx.site['dispatch'].update(resolved_owner=1, resolved_index=0, receiver_constraint=1)
        selected['1'] = host.selection(0)
        for cls in fx.classes:
            cls['origin']['source_id'] = 'jdk:java.base'
        self.declare(fx, selected)
        self.selection.update(selected_classes=[
            dict(class_id=c['id'], name=c['name'], source_sha256=c['origin']['sha256']) for c in fx.classes],
            unprovided_diagnostic_symbols=['boom_m3', 'boom_m4'])
        cache = SimpleNamespace(site={fx.site['label']: deepcopy(fx.site)}.__getitem__,
                                table={7: deepcopy(fx.table)}.__getitem__)
        patcher = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value=cache)
        patcher.start()
        self.addCleanup(patcher.stop)
        diag = M.ENTRY.DIAG
        walker = diag.BATCH.Q.B
        caller, raw, code = walker._method(fx, host.cls, 0, selected)
        invoke = next(op for op in walker.IR.stream(code['bytes']) if op['opcode'] == 185)
        location = dict(original=caller, operation=invoke, member=host.refs[1].copy())
        self.stop = dict(fx.stop, actual_build='build', actual_PE='pe', actual_observation='run',
                         context_location=location, caller=None,
                         target=walker._method(fx, fx.files['Observed'].cls, 0, selected)[0])
        self.result = dict(kind='bytecode', stop=self.stop, request=diag.prepare(fx, self.selection, self.stop))

    def group(self, limit=8):
        return M._group_methods(self.fx, self.selection, self.result, None, limit)


class FactoryForwarders(InterfaceForwarderFixture):
    def declare(self, fx, selected):
        owner = fx.files['Host']
        fx.assignable = lambda loader, src, dst: (loader, src, dst) == ('bootstrap', 'LFirst;', 'LI;')
        for name, uid, arg, code in [('First', 13, 'LI;', '2a 1011 b80002 b0'),
                                     ('Observed', 14, '[LValue;', '2a b40003 110510 b80002 b0')]:
            raw = fx.files[name]
            raw.methods[0].update(descriptor='()LValue;')
            raw.bodies[0] = bytes.fromhex(code)
            raw.code = lambda m, old=raw.code: dict(old(m), handlers=[])
            descriptor = '(' + arg + 'I)LValue;'
            raw.refs[2] = dict(owner='Host', name='of', descriptor=descriptor, interface=False)
            owner.cls['method_ids'].append(uid)
            owner.methods.append(dict(name='of', descriptor=descriptor, access=9))
            owner.bodies.append(bytes.fromhex('01 b0'))
            selected[str(uid)] = owner.selection(len(owner.methods) - 1)
        raw = fx.files['Observed']
        raw.fields = [dict(name='data', descriptor='[LValue;', access=18)]
        raw.refs[3] = dict(owner='Observed', name='data', descriptor='[LValue;')

    def test_overloads_preserve_field_and_receiver_calls(self):
        before = deepcopy(self.selection)
        result = self.group()
        self.assertEqual(result['expansion'], 'static-factory-forwarders')
        batch = result['request']
        self.assertEqual(batch['direct_method_ids'], [4, 3])
        self.assertEqual([(e['caller'], e['PC'], e['target']) for e in batch['calls']], [(4, 7, 14), (3, 3, 13)])
        self.assertFalse(batch['static_factory_forwarders']['execution_inferred'])
        self.assertFalse(batch['dispatch_rows_pruned'])
        self.assertEqual(self.selection, before)

    def test_flags_must_be_int_literals(self):
        peer = self.fx.files['First']
        for code in ('2a 04 b80002 b0', '2a 02 b80002 b0'):
            peer.bodies[0] = bytes.fromhex(code)
            self.assertEqual(self.group()['request']['calls'][1]['PC'], 2)
        for code in ('2a 01 b80002 b0', '2a 09 b80002 b0', '2a 04 05 b80002 b0'):
            peer.bodies[0] = bytes.fromhex(code)
            self.assertIs(self.group(), self.result)

    def test_factory_field_needs_a_declared_nonvolatile_instance_reference(self):
        raw = self.fx.files['Observed']
        for key, bad in [('access', 8), ('access', 0x40), ('name', 'other'), ('descriptor', 'I')]:
            with patch.dict(raw.fields[0], {key: bad}):
                self.assertIs(self.group(), self.result)
        with patch.dict(raw.refs[3], owner='First'):
            self.assertIs(self.group(), self.result)

    def test_budget_unavailable_overload_and_wrong_receiver(self):
        self.assertIs(self.group(1), self.result)
        with patch.object(self.fx, 'assignable', return_value=False):
            self.assertIs(self.group(), self.result)
        self.selection['selected_methods'].pop('13')
        self.assertIs(self.group(), self.result)

    def test_different_helper_or_source_is_not_a_peer(self):
        owner = self.fx.files['Host']
        with patch.dict(self.fx.files['First'].refs[2], name='another'):
            self.assertIs(self.group(), self.result)
        with patch.dict(self.fx.files['First'].cls['origin'], source_id='other'):
            self.assertIs(self.group(), self.result)
        with patch.dict(owner.methods[1], access=10):
            self.assertIs(self.group(), self.result)
        with patch.dict(self.selection['selected_classes'][0], diagnostic=True):
            self.assertIs(self.group(), self.result)

    def test_mismatched_factory_identity_and_changed_site_rejected(self):
        with patch.dict(self.selection['selected_classes'][0], source_sha256='b' * 64):
            self.assertRaises(ValueError, self.group)
        with patch.dict(self.result['request']['calls'][0], PC=5):
            self.assertRaises(ValueError, self.group)


class CovariantBridges(InterfaceForwarderFixture):
    def declare(self, fx, selected):
        fx.assignable = lambda loader, src, dst: (loader, src, dst) == ('bootstrap', 'LExact;', 'LValue;')
        for name, uid in [('First', 13), ('Observed', 14)]:
            raw = fx.files[name]
            raw.cls['access'] = raw.access = 17
            raw.methods[0].update(descriptor='()LValue;', access=0x1041)
            raw.bodies[0] = bytes.fromhex('2a b60002 b0')
            raw.refs[2] = dict(owner=name, name='go', descriptor='()LExact;', interface=False)
            raw.cls['method_ids'].append(uid)
            raw.methods.append(dict(name='go', descriptor='()LExact;', access=1))
            raw.bodies.append(bytes.fromhex('01 b0'))
            raw.code = lambda m, old=raw.code: dict(old(m), handlers=[])
            selected[str(uid)] = raw.selection(1)

    def test_only_direct_declarations_and_observed_first(self):
        before = deepcopy(self.selection)
        result = self.group()
        self.assertEqual(result['expansion'], 'covariant-bridges')
        plan = result['request']
        self.assertEqual(plan['direct_method_ids'], [4, 3])
        self.assertEqual([(e['caller'], e['target']) for e in plan['calls']], [(4, 14), (3, 13)])
        self.assertEqual(plan['covariant_bridges']['methods'], [3])
        self.assertFalse(plan['covariant_bridges']['execution_inferred'])
        self.assertEqual(self.selection, before)

    def test_single_method_budget_and_absent_target(self):
        self.assertIs(self.group(1), self.result)
        self.selection['selected_methods'].pop('13')
        self.assertIs(self.group(), self.result)

    def test_overridable_implementation_keeps_virtual_dispatch(self):
        peer = self.fx.files['First']
        peer.access = peer.cls['access'] = 1
        self.assertIs(self.group(), self.result)
        peer.methods[1]['access'] |= 16
        self.assertEqual(self.group()['request']['direct_method_ids'], [4, 3])

    def test_unrelated_reference_types_stay_out(self):
        self.fx.assignable = lambda *_: False
        self.assertIs(self.group(), self.result)

    def test_other_archive_or_missing_class_state_stays_out(self):
        peer = self.fx.files['First']
        with patch.dict(peer.cls['origin'], source_id='other'):
            self.assertIs(self.group(), self.result)
        self.selection['selected_classes'].pop(2)
        self.assertIs(self.group(), self.result)

    def test_unmarked_or_inexact_forwarder_stays_out(self):
        peer = self.fx.files['First']
        with patch.dict(peer.methods[0], access=1):
            self.assertIs(self.group(), self.result)
        peer.bodies[0] = bytes.fromhex('2a b60002 57 01 b0')
        self.assertIs(self.group(), self.result)

    def test_modified_receiver_table_and_class_digest_rejected(self):
        with patch.dict(self.fx.table['rows'][0], target=4):
            self.assertRaises(ValueError, self.group)
        with patch.dict(self.selection['selected_classes'][2], source_sha256='f' * 64):
            self.assertRaises(ValueError, self.group)

    def test_wrong_observation_or_changed_call_rejected(self):
        with patch.dict(self.stop['original_Context'], PC=2):
            self.assertRaises(ValueError, self.group)
        with patch.dict(self.result['request']['calls'][0], target=13):
            self.assertRaises(ValueError, self.group)


class SuperPredicates(InterfaceForwarderFixture):
    def declare(self, fx, selected):
        host, parent = fx.files['Host'], fx.files['Old']
        descriptor = '(Ljava/lang/Object;)Z'
        host.bodies[0] = bytes.fromhex('2a 01 b90001 0200 57 b1')
        fx.stop['original_Context']['PC'] = 2
        host.refs[1]['descriptor'] = fx.site['descriptor'] = descriptor
        selected['1'] = host.selection(0)
        fx.files['I'].methods[0]['descriptor'] = descriptor
        parent.cls['method_ids'].append(21)
        parent.methods.append(dict(name='typed', descriptor='(LValue;)Z', access=1))
        parent.bodies.append(bytes.fromhex('04 ac'))
        for name in ('First', 'Observed'):
            raw = fx.files[name]
            raw.cls['access'] = raw.access = 0x21
            raw.parent = parent.name
            raw.methods[0].update(descriptor=descriptor, access=0x1001)
            raw.bodies[0] = bytes.fromhex('2a 2b c00002 b70003 ac')
            raw.refs[3] = dict(name='typed', descriptor='(LValue;)Z', owner=parent.name, interface=False)
            raw.code = lambda m, old=raw.code: dict(old(m), handlers=[])
            raw.class_name = {2: 'Value'}.__getitem__

    def test_observed_first_and_one_shared_typed_method(self):
        before = deepcopy(self.selection)
        grouped = self.group()
        self.assertEqual(grouped['expansion'], 'super-predicates')
        self.assertEqual(grouped['initial_request'], self.result['request'])
        plan = grouped['request']
        self.assertEqual(plan['super_predicates']['methods'], [3])
        self.assertEqual(plan['super_predicates']['delegate'], 21)
        self.assertFalse(plan['super_predicates']['execution_inferred'])
        self.assertEqual([e['target'] for e in plan['calls']], [21, 21])
        self.assertEqual(sorted(row['method_id'] for row in plan['compiler_requests']), [3, 4, 21])
        self.assertEqual(self.selection, before)

    def test_budget_leaves_the_original_request(self):
        self.assertIs(self.group(2), self.result)

    def test_wrong_narrowing_type_or_parent(self):
        peer = self.fx.files['First']
        with patch.object(peer, 'class_name', return_value='Other'):
            self.assertIs(self.group(), self.result)
        with patch.object(peer, 'parent', 'Other'):
            self.assertIs(self.group(), self.result)

    def test_wrong_dispatch_or_return(self):
        peer = self.fx.files['First']
        for body in ('2a 2b c00002 b60003 ac', '2a 2b c00002 b70003 b0'):
            peer.bodies[0] = bytes.fromhex(body)
            self.assertIs(self.group(), self.result)

    def test_unrelated_origin_or_missing_layout(self):
        with patch.dict(self.fx.files['First'].cls['origin'], source_id='other'):
            self.assertIs(self.group(), self.result)
        with patch.dict(self.selection['selected_classes'][2], diagnostic=True):
            self.assertIs(self.group(), self.result)

    def test_changed_receiver_proof(self):
        with patch.dict(self.selection['selected_classes'][2], source_sha256='0' * 64):
            self.assertRaises(ValueError, self.group)

    def test_seed_must_survive_expansion(self):
        with patch.dict(self.result['request']['compiler_requests'][0], method_id=99):
            self.assertRaises(ValueError, self.group)


class SuperBridges(InterfaceForwarderFixture):
    def declare(self, fx, selected):
        self.parent = fx.files['First']
        self.child = fx.files['Observed']
        self.child.cls['access'] = self.child.access = 0x21
        self.child.parent = self.parent.name
        fx.assignable = lambda loader, src, dst: (loader, src, dst) in {
            ('bootstrap', 'LExact;', 'LValue;'), ('bootstrap', 'LKeys;', 'LSet;')}
        for raw in (self.parent, self.child):
            raw.cls['method_ids'].clear()
            raw.methods.clear()
            raw.bodies.clear()
            raw.code = lambda m, old=raw.code: dict(old(m), handlers=[])
        for cp, name, original, wider in [(1, 'go', 'Exact', 'Value'), (2, 'keys', 'Keys', 'Set'),
                                           (3, 'items', 'Exact', 'Value')]:
            member = dict(name=name, descriptor=f'()L{original};')
            self.parent.cls['method_ids'].append(20 + cp)
            self.parent.methods.append(dict(member, access=1))
            self.parent.bodies.append(bytes.fromhex('01 b0'))
            selected[str(20 + cp)] = self.parent.selection(cp - 1)
            self.child.cls['method_ids'].append([4, 14, 13][cp - 1])
            self.child.methods.append(dict(name=name, descriptor=f'()L{wider};', access=0x1041))
            self.child.bodies.append(bytes([0x2a, 0xb7, 0, cp, 0xb0]))
            self.child.refs[cp] = dict(member, owner=self.parent.name, interface=False)

    def setUp(self):
        super().setUp()
        self.selection['unprovided_diagnostic_symbols'] = ['boom_m4', 'boom_m14', 'boom_m13']

    def test_original_first_then_sorted_direct_super_calls(self):
        before = deepcopy(self.selection)
        result = self.group()
        self.assertEqual(result['expansion'], 'super-bridges')
        self.assertEqual(result['initial_request'], self.result['request'])
        plan = result['request']
        self.assertEqual(plan['direct_method_ids'], [4, 13, 14])
        self.assertEqual([(e['caller'], e['target']) for e in plan['calls']], [(4, 21), (13, 23), (14, 22)])
        self.assertEqual(plan['super_bridges'], dict(owner=2, methods=[13, 14], execution_inferred=False))
        self.assertEqual(plan['virtual_sites'], [])
        self.assertEqual(self.selection, before)

    def test_respect_budget_and_pending_symbols(self):
        self.assertIs(self.group(1), self.result)
        self.assertEqual(self.group(2)['request']['direct_method_ids'], [4, 13])
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m13')
        self.assertEqual(self.group()['request']['direct_method_ids'], [4, 14])

    def test_uncompiled_or_diagnostic_parent_is_not_an_implementation(self):
        self.selection['selected_methods'].pop('22')
        self.selection['unprovided_diagnostic_symbols'].append('boom_m23')
        self.assertIs(self.group(), self.result)

    def test_check_return_type_and_member_name(self):
        self.fx.assignable = lambda loader, src, dst: src == 'LExact;' and dst == 'LValue;'
        self.child.refs[3]['name'] = 'go'
        self.assertIs(self.group(), self.result)

    def test_handlers_and_non_bridge_methods_stay_out(self):
        self.child.methods[1]['access'] = 1
        code = self.child.code
        self.child.code = lambda m: dict(code(m), handlers=[{}] if m['name'] == 'items' else [])
        self.assertIs(self.group(), self.result)

    def test_special_opcode_and_direct_parent_required(self):
        self.child.bodies[1] = bytes.fromhex('2a b60002 b0')
        self.child.refs[3]['owner'] = 'Observed'
        self.assertIs(self.group(), self.result)

    def test_changed_parent_state_is_rejected(self):
        self.selection['selected_classes'][2]['source_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.group()

    def test_changed_observed_call_is_rejected(self):
        self.result['request']['calls'][0]['target'] = 22
        with self.assertRaises(ValueError):
            self.group()


class CheckedBridges(unittest.TestCase):
    def setUp(self):
        from original_entry_dispatch_batch import ClassFile
        desc = '(LValue;)LText;'
        caller = ClassFile('Check', 0, [(1, 'run', '(LBase;LValue;)V', 9, '2a2b b60002 57 b1')])
        caller.refs[2] = dict(owner='Base', name='text', descriptor=desc, interface=False)
        self.files = [caller, ClassFile('Base', 1, [(10, 'text', desc, 0x401, None)])]
        self.rows = [dict(receiver=1, target=None, error=14)]
        self.site = dict(label='boom_batch_call_0_2_182', caller_class=0, class_sha256=caller.cls['origin']['sha256'],
                         caller_methods=[1], constant=2, opcode=182, table=5, resolved_method=10,
                         diagnostic=None, descriptor=desc, dispatch=dict(symbolic_owner=1, resolved_owner=1,
                         receiver_constraint=1, resolved_index=0, interface=False))
        table = dict(id=5, interface=False, diagnostic=None, rows=self.rows, resolved_method=10, array_target=None)
        sites, tables = {self.site['label']: self.site}, {5: table}
        for cid in (2, 3, 4):
            uid = 10 * cid
            typed = f'(LKey{cid};)LText;'
            raw = ClassFile(f'Owner{cid}', cid, [(uid, 'text', desc, 0x1041, '2a2b c00003 b60004 b0'),
                                                 (uid + 1, 'text', typed, 1, '01 b0')])
            raw.refs[4] = dict(owner=raw.name, name='text', descriptor=typed, interface=False)
            raw.class_name = {3: f'Key{cid}'}.__getitem__
            raw.code = lambda method, fn=raw.code: dict(fn(method), handlers=[])
            self.files.append(raw)
            self.rows.append(dict(receiver=cid, target=uid, error=0))
            label = f'boom_batch_call_{cid}_4_182'
            sites[label] = dict(self.site, label=label, caller_class=cid, class_sha256=raw.cls['origin']['sha256'],
                                caller_methods=[uid], constant=4, descriptor=typed, table=cid, resolved_method=uid + 1,
                                dispatch=dict(symbolic_owner=cid, resolved_owner=cid, resolved_index=1,
                                              receiver_constraint=cid, interface=False))
            tables[cid] = dict(table, id=cid, resolved_method=uid + 1,
                               rows=[dict(receiver=cid, target=uid + 1, error=0)])
        classes = [raw.cls for raw in self.files]
        for c in classes:
            c['origin']['source_id'] = 'classes'
        types = {c['id']: dict(id=c['id'], kind=1, defining_loader='bootstrap', name=c['name'],
                              ancestors=[1], source_sha256=c['origin']['sha256']) for c in classes[2:]}
        self.sources = SimpleNamespace(classes=classes, types=types, raw=lambda c: self.files[c['id']],
            lookup=lambda loader, name: next((c for c in classes if c['name'] == name), None),
            assignable=lambda loader, src, dst: src.startswith('LKey') and dst == 'LValue;')
        self.selection = dict(selected_methods={'1': caller.selection(0)}, dispatch_rows_pruned=False,
            selected_classes=[dict(class_id=t['id'], name=t['name'], source_sha256=t['source_sha256'])
                              for t in types.values()], selected_dispatch_sites={self.site['label']: self.site},
            selected_dispatch_tables={'5': table}, unprovided_diagnostic_symbols=['boom_m20', 'boom_m30', 'boom_m40'])
        self.batch = M.ENTRY.DIAG.BATCH
        cache = SimpleNamespace(site=sites.__getitem__, table=tables.__getitem__)
        patcher = patch.object(self.batch.Q.V.I, '_cache', return_value=cache)
        patcher.start()
        self.addCleanup(patcher.stop)
        walker = self.batch.Q.B
        host, _, code = walker._method(self.sources, classes[0], 0, self.selection['selected_methods'])
        op = list(walker.IR.stream(code['bytes']))[2]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
            target=walker._method(self.sources, classes[3], 0, self.selection['selected_methods'])[0],
            diagnostic=dict(canonical_symbol='boom_m30'), actual_observation='run',
            actual_build='original', actual_PE='image', original_Context=dict(UID=1, PC=2),
            context_location=dict(original=host, operation=op, member=caller.refs[2].copy()))
        self.seed = M.ENTRY.DIAG.prepare(self.sources, self.selection, self.stop)
        self.result = dict(kind='bytecode', stop=self.stop, request=self.seed)

    def group(self, limit=16):
        return M._group_methods(self.sources, self.selection, self.result, None, limit)

    def test_original_order_and_unmodified_dispatch(self):
        before = deepcopy(self.selection)
        result = self.group()
        self.assertEqual(result['expansion'], 'checked-bridges')
        plan = result['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [30, 20, 40, 31, 21, 41])
        self.assertEqual(plan['checked_bridges']['delegates'], [31, 21, 41])
        self.assertFalse(plan['checked_bridges']['execution_inferred'])
        self.assertEqual(self.selection, before)

    def test_limit_never_splits_a_pair(self):
        self.assertIs(self.group(3), self.result)
        self.assertEqual(self.group(5)['request']['additional_virtual_ids'], [31, 21])
        with patch.object(self.batch, 'partition', side_effect=self.batch.Q.BatchLimitExceeded):
            self.assertIs(self.group(), self.result)

    def test_wrong_cast_or_incompatible_type(self):
        self.files[2].class_name = {3: 'Key4'}.__getitem__
        self.assertEqual(self.group()['request']['direct_method_ids'], [30, 40])
        self.sources.assignable = lambda *args: False
        self.assertIs(self.group(), self.result)

    def test_handler_and_non_bridge_stay_out(self):
        with patch.dict(self.files[2].methods[0], access=1):
            self.files[4].code = lambda m: dict(bytes=self.files[4].bodies[0], handlers=[{}])
            self.assertIs(self.group(), self.result)

    def test_inherited_row_and_selected_implementation(self):
        self.rows[1]['target'] = 30
        self.selection['selected_methods']['41'] = self.files[4].selection(1)
        self.assertIs(self.group(), self.result)

    def test_source_identity_and_layout(self):
        self.files[2].cls['origin']['source_id'] = 'other'
        self.assertEqual(self.group()['request']['direct_method_ids'], [30, 40])
        with patch.dict(self.sources.types[4], ancestors=[]):
            self.assertRaises(ValueError, self.group)

    def test_changed_caller_or_duplicate_receiver(self):
        with patch.dict(self.stop['original_Context'], PC=1):
            self.assertRaises(ValueError, self.group)
        self.rows.append(self.rows[1].copy())
        self.assertRaises(ValueError, self.group)

    def test_changed_observed_code_or_calls(self):
        with patch.dict(self.seed['compiler_requests'][1], code_sha256='a' * 64):
            self.assertRaises(ValueError, self.group)
        with patch.dict(self.seed['calls'][0], PC=0):
            self.assertRaises(ValueError, self.group)

    def test_incomplete_interface_work_keeps_original_batch(self):
        plan = self.group()['request']
        for k in ('required_interface_sites', 'required_interface_tables', 'pending_interface_targets'):
            with patch.object(self.batch, 'partition', return_value=dict(plan, **{k: [1]})):
                self.assertIs(self.group(), self.result)


class OverrideReaders(unittest.TestCase):
    def setUp(self):
        from original_entry_dispatch_batch import ClassFile
        desc = '()LSet;'
        caller = ClassFile('Build', 0, [(1, 'check', '(LBase;)V', 9, '2a b60002 57 b1')])
        base = ClassFile('Base', 1, [(10, 'values', desc, 1025, None)])
        caller.refs[2] = dict(name='values', owner='Base', descriptor=desc, interface=False)
        self.files = [caller, base]
        for cid, uid in [(2, 20), (3, 30), (4, 40)]:
            owner = ClassFile('Impl' + str(cid), cid, [(uid + 1, 'other', '()V', 1, 'b1'),
                                                       (uid, 'values', desc, 1, '2a b40003 b0')])
            owner.refs[3] = dict(owner=owner.name, name='field', descriptor='LFixedSet;')
            owner.fields = [dict(name='field', descriptor='LFixedSet;', access=18)]
            owner.code = lambda m, original=owner.code: dict(original(m), handlers=[], max_locals=1, max_stack=1)
            self.files.append(owner)
        classes = [raw.cls for raw in self.files]
        for c in classes:
            c['origin']['source_id'] = 'jdk:java.base'
        types = {c['id']: dict(id=c['id'], kind=1, defining_loader='bootstrap', name=c['name'],
                              ancestors=[1], source_sha256=c['origin']['sha256']) for c in classes[2:]}
        self.sources = SimpleNamespace(classes=classes, types=types, raw=lambda cls: self.files[cls['id']],
            lookup=lambda loader, name: next((c for c in classes if c['name'] == name), None),
            assignable=lambda loader, src, dst: (loader, src, dst) == ('bootstrap', 'LFixedSet;', 'LSet;'))
        label = 'boom_batch_call_0_2_182'
        self.site = dict(label=label, caller_class=0, class_sha256=caller.cls['origin']['sha256'],
                         caller_methods=[1], constant=2, opcode=182, table=5, resolved_method=10,
                         diagnostic=None, descriptor=desc, dispatch=dict(symbolic_owner=1, resolved_owner=1,
                         receiver_constraint=1, resolved_index=0, interface=False))
        self.rows = [dict(receiver=i, target=i * 10, error=0) for i in (2, 3, 4)]
        self.rows += [dict(receiver=1, target=None, error=14)]
        table = dict(id=5, interface=False, diagnostic=None, rows=self.rows, resolved_method=10, array_target=None)
        cache = SimpleNamespace(site={label: self.site}.__getitem__, table={5: table}.__getitem__)
        patcher = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value=cache)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.selection = dict(selected_methods={'1': caller.selection(0)}, dispatch_rows_pruned=False,
            selected_classes=[dict(class_id=t['id'], name=t['name'], source_sha256=t['source_sha256'])
                              for t in types.values()], selected_dispatch_sites={label: self.site},
            selected_dispatch_tables={'5': table}, unprovided_diagnostic_symbols=['boom_m20', 'boom_m30', 'boom_m40'])
        walker = M.ENTRY.DIAG.BATCH.Q.B
        host, _, code = walker._method(self.sources, caller.cls, 0, self.selection['selected_methods'])
        op = list(walker.IR.stream(code['bytes']))[1]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
            target=walker._method(self.sources, classes[3], 1, self.selection['selected_methods'])[0],
            diagnostic=dict(canonical_symbol='boom_m30'), actual_observation='run',
            actual_build='original', actual_PE='image', original_Context=dict(UID=1, PC=1),
            context_location=dict(original=host, operation=op, member=caller.refs[2].copy()))
        self.seed = M.ENTRY.DIAG.prepare(self.sources, self.selection, self.stop)
        self.result = dict(kind='bytecode', stop=self.stop, request=self.seed)

    def group(self, limit=16):
        return M._group_methods(self.sources, self.selection, self.result, None, limit)

    def static_group(self):
        base = self.files[1]
        self.rows[-1].update(error=0, target=10)
        self.rows[0]['target'] = 10  # An inherited method shares its base declaration.
        self.sources.types[1] = dict(id=1, kind=1, defining_loader='bootstrap', name='Base', ancestors=[],
                                     source_sha256=base.cls['origin']['sha256'])
        self.selection['selected_classes'].append(dict(class_id=1, name='Base',
                                                       source_sha256=base.cls['origin']['sha256']))
        self.selection['unprovided_diagnostic_symbols'].append('boom_m10')
        base.code = lambda m: dict(bytes=base.bodies[0], handlers=[], max_stack=1, max_locals=1)
        for state in self.selection['selected_classes']:
            cid = state['class_id']
            f = self.files[cid]
            f.methods[-1]['access'] = 4
            f.bodies[-1] = bytes.fromhex('b20003 b0')
            name = 'field' + str(cid)
            f.refs[3] = dict(owner=f.name, name=name, descriptor='LSet;')
            f.fields = [dict(name=name, descriptor='LSet;', access=25)]
            state['fields'] = [dict(f.fields[0], index=0, declared_storage_bytes=8, reference=True)]
        inner = self.stop['context_location']
        walker = M.ENTRY.DIAG.BATCH.Q.B
        target = walker._method(self.sources, base.cls, 0, self.selection['selected_methods'])[0]
        self.stop.update(target=target, diagnostic=dict(canonical_symbol='boom_m10'),
                         original_Context=dict(UID=8, PC=0), context_location=dict(operation=dict(opcode=178)),
                         failures=[dict(kind=0xb001, UID=1, PC=1, depth=3, class_id=0)],
                         class_failure_locations={'0': inner}, class_failure_location=inner)
        self.seed = M.ENTRY.DIAG.prepare(self.sources, self.selection, self.stop)
        self.result = dict(kind='bytecode', stop=self.stop, request=self.seed)

    def test_static_fields_keep_their_declaring_class_and_dispatch(self):
        self.static_group()
        before = deepcopy((self.result, self.selection))
        result = self.group()
        self.assertEqual(result['expansion'], 'static-reference-readers')
        self.assertIs(result['initial_request'], self.seed)
        batch = result['request']
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [10, 30, 40])
        readers = batch['override_readers']
        self.assertEqual([(r['method'], r['class_id'], r['index'], r['name']) for r in readers['static_fields']],
                         [(10, 1, 0, 'field1'), (30, 3, 0, 'field3'), (40, 4, 0, 'field4')])
        self.assertFalse(readers['execution_inferred'] or batch['dispatch_rows_pruned'])
        self.assertEqual((self.result, self.selection), before)

    def test_static_fields_obey_limit_and_skip_selected_methods(self):
        self.static_group()
        self.assertIs(self.group(1), self.result)
        self.assertEqual(self.group(2)['request']['direct_method_ids'], [10, 30])
        self.selection['selected_methods']['30'] = self.files[3].selection(1)
        self.assertEqual(self.group()['request']['direct_method_ids'], [10, 40])

    def test_static_fields_require_own_exact_reference(self):
        self.static_group()
        self.files[3].refs[3]['owner'] = 'Base'
        self.assertEqual(self.group()['request']['direct_method_ids'], [10, 40])
        self.files[4].refs[3]['descriptor'] = 'LFixedSet;'
        self.assertIs(self.group(), self.result)

    def test_static_fields_skip_mutable_volatile_and_instance_fields(self):
        self.static_group()
        for flags in (9, 25 | 64, 17):
            with self.subTest(flags=flags), patch.dict(self.files[3].fields[0], access=flags):
                self.assertEqual(self.group()['request']['direct_method_ids'], [10, 40])

    def test_static_fields_skip_unsupported_bodies(self):
        self.static_group()
        peer = self.files[3]
        for body in ('b20003 ac', '2a b40003 b0', '01 b0'):
            peer.bodies[1] = bytes.fromhex(body)
            self.assertEqual(self.group()['request']['direct_method_ids'], [10, 40])
        self.files[4].methods[1]['access'] |= 32
        self.assertIs(self.group(), self.result)

    def test_static_fields_reject_different_selected_storage(self):
        self.static_group()
        field, = self.selection['selected_classes'][1]['fields']
        for change in (dict(index=1), dict(declared_storage_bytes=4), dict(reference=False), dict(name='other')):
            with self.subTest(change=change), patch.dict(field, change):
                self.assertRaisesRegex(ValueError, 'selected field layout', self.group)

    def test_static_fields_require_the_observed_dispatch_and_source(self):
        self.static_group()
        self.files[3].cls['origin']['transformed'] = True
        self.files[4].cls['origin']['source_id'] = 'other'
        self.assertIs(self.group(), self.result)
        self.site['class_sha256'] = 'a' * 64
        self.assertRaisesRegex(ValueError, 'override site', self.group)

    def test_observed_override_first_and_receiver_errors_unchanged(self):
        before = deepcopy(self.selection)
        result = self.group()
        self.assertEqual(result['expansion'], 'override-readers')
        request = result['request']
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [30, 20, 40])
        self.assertEqual(request['override_readers']['methods'], [20, 40])
        self.assertFalse(request['override_readers']['execution_inferred'])
        self.assertEqual(self.selection, before)

    def test_new_readers_obey_batch_limit(self):
        self.assertIs(self.group(1), self.result)
        self.assertEqual(self.group(2)['request']['direct_method_ids'], [30, 20])

    def test_unrelated_return_type_and_volatile_field_stay_out(self):
        self.files[2].refs[3]['descriptor'] = self.files[2].fields[0]['descriptor'] = 'LWrong;'
        self.assertEqual(self.group()['request']['direct_method_ids'], [30, 40])
        self.files[4].fields[0]['access'] |= 0x40
        self.assertIs(self.group(), self.result)

    def test_unselected_layout_and_already_selected_code_stay_out(self):
        self.selection['selected_classes'].pop()
        self.selection['selected_methods']['20'] = self.files[2].selection(1)
        self.assertIs(self.group(), self.result)

    def test_wrong_caller_or_base_slot_rejected(self):
        with patch.dict(self.site['dispatch'], resolved_index=1):
            self.assertRaises(ValueError, self.group)
        with patch.dict(self.site, class_sha256='0' * 64):
            self.assertRaises(ValueError, self.group)
        with patch.dict(self.stop['context_location']['operation'], pc=0):
            self.assertRaises(ValueError, self.group)

    def test_inherited_receiver_never_creates_a_second_root(self):
        self.rows[0]['target'] = 30
        self.assertEqual(self.group()['request']['direct_method_ids'], [30, 40])
        self.rows.append(self.rows[0].copy())
        self.assertRaises(ValueError, self.group)

    def test_changed_runtime_type_or_archive(self):
        with patch.dict(self.sources.types[2], ancestors=[]):
            self.assertRaises(ValueError, self.group)
        self.files[2].cls['origin']['source_id'] = 'different'
        self.assertEqual(self.group()['request']['direct_method_ids'], [30, 40])

    def test_loader_cannot_grant_package_access_to_public_reader(self):
        getter = M._load('original-field-getter-source')
        f = self.files[3]
        method = f.methods[1]
        self.assertIsNone(getter.reader(f, method))
        self.assertIsNone(getter.reader(f, method, sources=self.sources, public_loader='wrong'))
        self.assertIsNone(getter.reader(f, method, sources=self.sources, package_loader='bootstrap'))
        self.assertRaises(ValueError, getter.reader, f, method, sources=self.sources,
                          package_loader='bootstrap', public_loader='bootstrap')
        with patch.dict(method, access=0):
            self.assertIsNone(getter.reader(f, method, sources=self.sources, public_loader='bootstrap'))


class ConstructorPredicates(unittest.TestCase):
    def setUp(self):
        from original_entry_dispatch_batch import ClassFile
        self.file = f = ClassFile('Flags', 0, [
            (10, '<init>', '()V', 1, '2a b60001 57 2a b60002 57 2a b60002 57 b1'),
            (11, 'active', '()Z', 1, '2a b60003 ac'),
            (12, 'enabled', '()Z', 1, '2a b60003 57 2a b60004 ac'),
            (13, 'shared', '()Z', 1, '04 ac'),
            (14, 'nested', '()Z', 1, '03 ac'),
        ])
        self.sources = SimpleNamespace(classes=[f.cls], raw=lambda cls: f,
                                       lookup=lambda loader, name: f.cls if name == 'Flags' else None)
        sites, tables = {}, {}
        for cp, callers in [(1, [10]), (2, [10]), (3, [11, 12]), (4, [12])]:
            uid = 10 + cp
            label = f'boom_batch_call_0_{cp}_182'
            f.refs[cp] = dict(owner=f.name, name=f.methods[cp]['name'], descriptor='()Z', interface=False)
            sites[label] = dict(label=label, caller_class=0, caller_methods=callers, constant=cp,
                                class_sha256=f.cls['origin']['sha256'], opcode=182, descriptor='()Z',
                                diagnostic=None, resolved_method=uid, table=cp,
                                dispatch=dict(symbolic_owner=0, resolved_owner=0, resolved_index=cp,
                                              receiver_constraint=0, interface=False))
            tables[cp] = dict(id=cp, resolved_method=uid, interface=False, array_target=None,
                              diagnostic=None, rows=[dict(receiver=0, target=uid, error=0),
                                                     dict(receiver=1, target=None, error=14)])
        cache = SimpleNamespace(site=sites.__getitem__, table=tables.__getitem__)
        patcher = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value=cache)
        patcher.start()
        self.addCleanup(patcher.stop)
        selected = {'10': f.selection(0)}
        self.selection = dict(selected_methods=selected, dispatch_rows_pruned=False,
                              selected_dispatch_sites={k: deepcopy(v) for k, v in sites.items()
                                                       if v['caller_methods'] == [10]},
                              selected_dispatch_tables={str(t): deepcopy(tables[t]) for t in [1, 2]},
                              unprovided_diagnostic_symbols=['boom_m11', 'boom_m12'])
        calls = M.ENTRY.DIAG.BATCH.Q.B
        caller, _, code = calls._method(self.sources, f.cls, 0, selected)
        op = list(calls.IR.stream(code['bytes']))[1]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         target=calls._method(self.sources, f.cls, 1, selected)[0],
                         diagnostic=dict(canonical_symbol='boom_m11'), actual_observation='run',
                         actual_build='original', actual_PE='image', original_Context=dict(UID=10, PC=1),
                         context_location=dict(original=caller, operation=op, member=f.refs[1]))
        self.seed = M.ENTRY.DIAG.prepare(self.sources, self.selection, self.stop)
        self.result = dict(kind='bytecode', stop=self.stop, request=self.seed)

    def group(self, limit=16):
        return M._group_methods(self.sources, self.selection, self.result, None, limit)

    def test_share_dependency_across_repeated_sites(self):
        old = deepcopy((self.selection, self.result))
        result = self.group()
        self.assertEqual(result['expansion'], 'constructor-predicates')
        self.assertEqual((self.selection, self.result), old)
        plan = result['request']
        self.assertEqual(plan['compiler_requests'][:2], self.seed['compiler_requests'])
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [11, 13, 12, 14])
        self.assertEqual(plan['constructor_peer_ids'], [12])
        self.assertEqual([s['PC'] for s in plan['constructor_sites']], [1, 6, 11])
        self.assertEqual([r['UID'] for r in plan['dispatch_sources']], [13, 13, 14])
        self.assertTrue(all(s['error_rows'] == [dict(receiver=1, target=None, error=14)]
                            for s in plan['virtual_sites'] + plan['constructor_sites']))
        self.assertFalse(plan['execution_inferred'] or plan['dispatch_rows_pruned'])

    def test_over_budget_keeps_complete_seed(self):
        for limit in [2, 3]:
            self.assertIs(self.group(limit), self.result)
        self.assertEqual(len(self.group(4)['request']['compiler_requests']), 4)

    def test_selected_peer_not_requested_again(self):
        self.selection['selected_methods']['12'] = self.file.selection(2)
        self.assertIs(self.group(), self.result)

    def test_uninstalled_peer_not_inferred(self):
        del self.selection['selected_dispatch_sites']['boom_batch_call_0_2_182']
        self.assertIs(self.group(), self.result)

    def test_missing_diagnostic_keeps_seed(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m12')
        self.assertIs(self.group(), self.result)

    def test_changed_peer_table(self):
        self.selection['selected_dispatch_tables']['2']['rows'].pop()
        with self.assertRaises(ValueError):
            self.group()

    def test_wrong_observed_position(self):
        self.stop['original_Context']['PC'] = 6
        with self.assertRaises(ValueError):
            self.group()

    def test_mismatched_observed_call(self):
        self.stop['context_location']['member'] = self.file.refs[2]
        with self.assertRaises(ValueError):
            self.group()

    def test_changed_dependency(self):
        self.seed['calls'][0]['target'] = 14
        with self.assertRaises(ValueError):
            self.group()

    def test_changed_original_request(self):
        self.seed['compiler_requests'][1]['name'] = 'other'
        with self.assertRaises(ValueError):
            self.group()


class ConstructorSelectors(unittest.TestCase):
    def setUp(self):
        from original_entry_dispatch_batch import ClassFile
        caller = ClassFile('Holder', 0, [
            (20, '<init>', '(LGrid;)V', 1, '2b b60001 57 2b b60002 57 2b b60002 57 b1'),
        ])
        self.grid = grid = ClassFile('Grid', 1, [
            (21, 'first', '()I', 1, '2a b20001 b60003 ac'),
            (22, 'second', '()I', 1, '2a b20002 b60003 ac'),
            (23, 'read', '(LKey;)I', 1, '04 ac'),
        ])
        grid.refs = {1: dict(owner='Key', name='A', descriptor='LKey;'),
                     2: dict(owner='Key', name='B', descriptor='LKey;'),
                     3: dict(owner='Grid', name='read', descriptor='(LKey;)I', interface=False)}
        files = {f.name: f for f in (caller, grid)}
        self.sources = SimpleNamespace(classes=[caller.cls, grid.cls], raw=lambda cls: files[cls['name']],
                                       lookup=lambda loader, name: files[name].cls if name in files else None)
        sites, tables = {}, {}
        for cp, host, callers in [(1, caller, [20]), (2, caller, [20]), (3, grid, [21, 22])]:
            cid = host.cls['id']
            method = grid.methods[cp - 1]
            host.refs[cp] = dict(owner='Grid', name=method['name'], descriptor=method['descriptor'], interface=False)
            label = f'boom_batch_call_{cid}_{cp}_182'
            sites[label] = dict(label=label, caller_class=cid, caller_methods=callers, constant=cp,
                                class_sha256=host.cls['origin']['sha256'], opcode=182, descriptor=method['descriptor'],
                                diagnostic=None, resolved_method=20 + cp, table=cp,
                                dispatch=dict(symbolic_owner=1, resolved_owner=1, resolved_index=cp - 1,
                                              receiver_constraint=1, interface=False))
            tables[cp] = dict(id=cp, resolved_method=20 + cp, interface=False, array_target=None,
                              diagnostic=None, rows=[dict(receiver=1, target=20 + cp, error=0),
                                                     dict(receiver=2, target=None, error=14)])
        cache = SimpleNamespace(site=sites.__getitem__, table=tables.__getitem__)
        patcher = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value=cache)
        patcher.start()
        self.addCleanup(patcher.stop)
        selected = {'20': caller.selection(0)}
        self.selection = dict(selected_methods=selected, dispatch_rows_pruned=False,
                              selected_dispatch_sites={k: deepcopy(v) for k, v in sites.items() if v['caller_class'] == 0},
                              selected_dispatch_tables={str(t): deepcopy(tables[t]) for t in [1, 2]},
                              unprovided_diagnostic_symbols=['boom_m21', 'boom_m22'])
        calls = M.ENTRY.DIAG.BATCH.Q.B
        host, _, body = calls._method(self.sources, caller.cls, 0, selected)
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         target=calls._method(self.sources, grid.cls, 0, selected)[0],
                         diagnostic=dict(canonical_symbol='boom_m21'), actual_observation='run',
                         actual_build='original', actual_PE='image', original_Context=dict(UID=20, PC=1),
                         context_location=dict(original=host, operation=list(calls.IR.stream(body['bytes']))[1],
                                               member=caller.refs[1]))
        seed = M.ENTRY.DIAG.prepare(self.sources, self.selection, self.stop)
        self.result = dict(kind='bytecode', stop=self.stop, request=seed)

    def group(self, limit=16):
        return M._group_methods(self.sources, self.selection, self.result, None, limit)

    def test_shared_call_with_two_static_arguments(self):
        before = deepcopy((self.result, self.selection))
        grouped = self.group()
        self.assertEqual(grouped['expansion'], 'constructor-selectors')
        plan = grouped['request']
        self.assertEqual([r['method_id'] for r in plan['compiler_requests']], [21, 23, 22])
        self.assertEqual([s['PC'] for s in plan['constructor_sites']], [1, 6, 11])
        self.assertEqual(plan['constructor_peer_ids'], [22])
        self.assertEqual([r['caller'] for r in plan['calls']], [21, 22])
        self.assertTrue(all(s['error_rows'] == [dict(receiver=2, target=None, error=14)]
                            for s in plan['virtual_sites'] + plan['constructor_sites']))
        self.assertEqual((self.result, self.selection), before)
        self.assertFalse(plan['execution_inferred'] or plan['dispatch_rows_pruned'])

    def test_limit_preserves_complete_request(self):
        self.assertIs(self.group(2), self.result)

    def test_different_helper_is_skipped(self):
        self.grid.refs[4] = dict(self.grid.refs[3], name='other')
        self.grid.bodies[1] = bytes.fromhex('2a b20002 b60004 ac')
        self.assertIs(self.group(), self.result)

    def test_field_type_and_owner_must_agree(self):
        for change in (dict(owner='Other'), dict(descriptor='I'), dict(interface=False)):
            with self.subTest(change=change), patch.dict(self.grid.refs[2], change):
                self.assertIs(self.group(), self.result)

    def test_field_load_must_be_static(self):
        self.grid.bodies[1] = bytes.fromhex('2a b40002 b60003 ac')
        self.assertIs(self.group(), self.result)

    def test_uninstalled_peer_is_not_requested(self):
        del self.selection['selected_dispatch_sites']['boom_batch_call_0_2_182']
        self.assertIs(self.group(), self.result)

    def test_missing_diagnostic_is_not_a_pending_entry(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m22')
        self.assertIs(self.group(), self.result)

    def test_inconsistent_table_fails(self):
        self.selection['selected_dispatch_tables']['2']['rows'].pop()
        with self.assertRaises(ValueError):
            self.group()

    def test_already_selected_method_is_retained(self):
        self.selection['selected_methods']['22'] = self.grid.selection(1)
        self.assertIs(self.group(), self.result)


class EnumSwitchMap(unittest.TestCase):
    def setUp(self):
        from original_entry_dispatch_batch import ClassFile
        self.reader = reader = ClassFile('Picker', 0, [
            (20, 'read', '(LKey;)I', 1, 'b20001 2b b60002 2e aa000000 00000014 '
             '00000001 00000001 00000016 03ac 04ac')])
        self.helper = helper = ClassFile('Tables', 1, [
            (21, '<clinit>', '()V', 8, 'b80003 be bc0a b30001 b20001 b20004 b60002 04 4f b1')])
        self.key = key = ClassFile('Key', 2, [(22, 'values', '()[LKey;', 9, '01b0')])
        base = ClassFile('java/lang/Enum', 3, [(23, 'ordinal', '()I', 17, '03ac')])
        key.parent = base.name
        key.access = key.cls['access'] = 0x4001
        helper.access = helper.cls['access'] = 0x1020
        helper.fields = [dict(name='indices', descriptor='[I', access=0x1018, constant_value=None)]
        reader.refs = {1: dict(owner='Tables', name='indices', descriptor='[I'),
                       2: dict(owner='Key', name='ordinal', descriptor='()I', interface=False)}
        helper.refs = {**deepcopy(reader.refs),
                       3: dict(owner='Key', name='values', descriptor='()[LKey;', interface=False),
                       4: dict(owner='Key', name='FIRST', descriptor='LKey;')}
        files = {f.name: f for f in (reader, helper, key, base)}
        self.sources = SimpleNamespace(classes=[f.cls for f in files.values()], raw=lambda cls: files[cls['name']],
                                       lookup=lambda loader, name: files[name].cls if name in files else None)
        patcher = patch.object(M.ENTRY.DIAG.BATCH.Q.V.I, '_cache', return_value=SimpleNamespace())
        patcher.start()
        self.addCleanup(patcher.stop)
        selected = {'22': key.selection(0), '23': base.selection(0)}
        self.selection = dict(selected_methods=selected, selected_classes=[dict(class_id=0), dict(class_id=2)],
                              dispatch_rows_pruned=False, selected_dispatch_sites={}, selected_dispatch_tables={},
                              unprovided_diagnostic_symbols=['boom_m20', 'boom_batch_initialize_1'])
        walker = M.ENTRY.DIAG.BATCH.Q.B
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         target=walker._method(self.sources, reader.cls, 0, selected)[0],
                         diagnostic=dict(canonical_symbol='boom_m20'), actual_observation='run',
                         actual_build='original', actual_PE='image')
        seed = M.ENTRY.DIAG.prepare(self.sources, self.selection, self.stop)
        self.result = dict(kind='bytecode', stop=self.stop, request=seed)

    def group(self, limit=2):
        return M._group_methods(self.sources, self.selection, self.result, None, limit)

    def test_preserves_reader_and_replays_switch_table_initializer(self):
        before = deepcopy((self.selection, self.result))
        out = self.group()
        self.assertEqual((self.selection, self.result), before)
        self.assertEqual(out['expansion'], 'enum-switch-map')
        group = out['request']
        self.assertEqual([r['method_id'] for r in group['compiler_requests']], [20, 21])
        self.assertEqual(group['implicit_initializer_ids'], [21])
        self.assertEqual(group['switch_map']['write_PC'], 6)
        self.assertEqual([(c['caller'], c['target']) for c in group['calls']], [(20, 23), (21, 22), (21, 23)])
        self.assertFalse(group['executed'] or group['linked'] or group['actual_graph_installed'])

    def test_budget_keeps_seed(self):
        self.assertIs(self.group(1), self.result)

    def test_installed_map_is_not_requested_again(self):
        self.selection['selected_classes'].append(dict(class_id=1))
        self.assertIs(self.group(), self.result)

    def test_ordinary_field_is_not_a_switch_map(self):
        self.helper.fields[0]['access'] = 0x18
        self.assertIs(self.group(), self.result)

    def test_different_write_target(self):
        self.helper.refs[1]['name'] = 'other'
        self.assertIs(self.group(), self.result)

    def test_different_values_owner(self):
        self.helper.refs[3]['owner'] = 'OtherKey'
        self.assertIs(self.group(), self.result)

    def test_unselected_values_dependency_cannot_fit(self):
        self.selection['selected_methods'].pop('22')
        self.assertIs(self.group(), self.result)

    def test_reader_code_changed_after_resolution(self):
        self.reader.bodies[0] = bytes.fromhex('03ac')
        with self.assertRaisesRegex(ValueError, 'Changed switch reader'):
            self.group()

    def lambda_batch(self, limit=3):
        # A static lambda forwards to an ordinary reader. The reader and
        # initializer both select Enum.ordinal through a final enum class.
        self.key.access = self.key.cls['access'] = 0x4011
        if 24 not in self.reader.cls['method_ids']:
            self.reader.cls['method_ids'].append(24)
            self.reader.methods.append(dict(name='apply', descriptor='(LKey;)I', access=10))
            self.reader.bodies.append(bytes.fromhex('2a b80005 ac'))
            self.reader.methods[0]['access'] = 10
            self.reader.bodies[0] = self.reader.bodies[0][:3] + b'\x2a' + self.reader.bodies[0][4:]
            self.reader.refs[5] = dict(owner='Picker', name='read', descriptor='(LKey;)I', interface=False)
        root, _, _ = M.LAMBDA.D.CODE._method(self.sources, self.reader.cls, 1, self.selection['selected_methods'])
        stop = dict(self.stop, factories=[], next_is_original_Java_Code_gap=False)
        with patch.object(M.LAMBDA, '_implementations', return_value={24: root}), \
                patch.object(M.LAMBDA.Q.V.I, '_cache', return_value=SimpleNamespace()):
            return M.LAMBDA.prepare(self.sources, self.selection, stop, max_methods=limit)

    def test_lambda_switch_replays_reader_and_original_initializer(self):
        group = self.lambda_batch()
        self.assertEqual([r['method_id'] for r in group['compiler_requests']], [24, 20, 21])
        self.assertEqual(group['implementation_ids'], [24])
        self.assertEqual(group['implicit_initializer_ids'], [21])
        self.assertEqual(group['initializer_method_ids'], [21])
        self.assertEqual(group['switch_maps'], [dict(class_id=1, field_index=0, field=self.reader.refs[1],
                                                    reader=20, enum_id=2, read_PC=0, write_PC=6)])
        self.assertEqual([(c['caller'], c['target']) for c in group['calls']],
                         [(24, 20), (20, 23), (21, 22), (21, 23)])
        self.assertFalse(group['executed'] or group['factories_installed'])

    def test_lambda_switch_initializer_counts_against_budget(self):
        with self.assertRaisesRegex(ValueError, 'method budget'):
            self.lambda_batch(limit=2)

    def test_lambda_switch_requires_a_synthetic_table_and_matching_writer(self):
        self.helper.fields[0]['access'] = 0x18
        self.assertNotIn('switch_maps', self.lambda_batch())
        self.helper.fields[0]['access'] = 0x1018
        self.helper.refs[1]['name'] = 'other'
        self.assertNotIn('switch_maps', self.lambda_batch())

    def test_lambda_switch_leaves_installed_or_unresolved_tables_alone(self):
        self.selection['selected_classes'].append(dict(class_id=1))
        self.assertNotIn('switch_maps', self.lambda_batch())
        self.selection['selected_classes'].pop()
        self.selection['selected_methods'].pop('22')
        self.assertNotIn('switch_maps', self.lambda_batch())
