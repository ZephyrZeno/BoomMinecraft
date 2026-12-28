"""Exercise the handoff from a real Java dependency plan to the Rust replay protocol."""
from copy import deepcopy
from hashlib import sha256, sha1
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import original_method_replay_source as fixtures
from original_entry_closure import step


spec = importlib.util.spec_from_file_location(
    'test_entry_replay', Path(__file__).resolve().parents[1] / 'scripts/original-entry-replay.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class EntryReplay(unittest.TestCase):
    def setUp(self):
        self.fixture = f = fixtures.ReplaySourceTests()
        f.setUp()
        origin = f.classes[0]['origin']
        origin['loader'] = 'bootstrap'
        target = dict(UID=0, ClassID=0, Class='p/Owner', origin=origin, name='run', descriptor='()V',
                      Code_length=4, Code_SHA256=f.requests[0]['code_sha256'], access=9, already_selected_Code=False)
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                         actual_build='build', actual_PE='pe', actual_observation='entry',
                         diagnostic=dict(canonical_symbol='boom_m0'))
        self.batch = dict(verified=True, source_only=True, actual_build='build', actual_PE='pe', entry='entry',
                          deferred_UIDs=[], dispatch_rows_pruned=False, compiled=False, linked=False, executed=False,
                          execution_inferred=False, actual_graph_installed=False, calls=[],
                          original_method_roots=[dict(target, loader=origin['loader'], owner=target['Class'])])
        self.report_change = lambda report: None

    def compiler(self, argv, **options):
        self.assertEqual(options['creationflags'], M.subprocess.CREATE_NO_WINDOW)
        self.assertEqual(options['stdin'], M.subprocess.DEVNULL)
        self.assertEqual(argv[-2:], ['--workers', '4'])
        request = Path(argv[argv.index('--requests') + 1])
        self.assertEqual(json.loads(request.read_bytes()), self.fixture.requests)
        directory = Path(argv[argv.index('--output') + 1])
        directory.mkdir()
        asm = directory / 'method-0.asm'
        raw = self.fixture.asm.encode()
        asm.write_bytes(raw)
        report = deepcopy(self.fixture.report)
        report['methods'][0]['assembly'] = dict(path=str(asm), digest=dict(
            sha1=sha1(raw).hexdigest(), sha256=sha256(raw).hexdigest(), size=len(raw)))
        self.report_change(report)
        path = directory / 'report.json'
        path.write_text(json.dumps(report), encoding='utf8')
        receipt = dict(report=str(path), requests=1, assembly_emitted=1, failed_methods=0,
                       runtime_admission_complete=False)
        options['stdout'].write(json.dumps(receipt).encode())
        process = MagicMock(pid=123)
        process.wait.return_value = 0
        return process

    def replay(self, work, workers=4):
        with patch.object(M.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True), \
                patch.object(M.subprocess, 'Popen', self.compiler):
            return M.compile_batch(self.stop, self.batch, compiler='compiler', lock='lock', ir='ir', jdk='jdk',
                                   work=work, classes=self.fixture.classes,
                                   read_class=lambda row: self.fixture.blob, workers=workers)

    def stream_session(self, root, workers=1):
        return M.ReplayStream(compiler='compiler', lock='lock', ir='ir', jdk='jdk', work=root,
                              classes=self.fixture.classes, read_class=lambda row: self.fixture.blob, workers=workers)

    def stream_process(self, argv, **options):
        self.assertEqual(options['creationflags'], M.subprocess.CREATE_NO_WINDOW)
        self.assertEqual(options['stdin'], M.subprocess.PIPE)
        self.assertEqual(options['stdout'], M.subprocess.PIPE)
        self.assertIn('--stream', argv)
        self.assertNotIn('--requests', argv)
        output = Path(argv[argv.index('--output') + 1])
        output.mkdir()
        process = MagicMock(pid=707)
        process.poll.return_value = None
        process.wait.return_value = 0
        self.child = process
        receipts = []

        def write(data):
            self.assertTrue(data.endswith(b'\n') and data.count(b'\n') == 1)
            self.assertEqual(json.loads(data), self.fixture.requests)
            directory = output / f'batch-{len(receipts):04d}'
            directory.mkdir()
            asm = directory / 'method-0.asm'
            raw = self.fixture.asm.encode()
            asm.write_bytes(raw)
            report = deepcopy(self.fixture.report)
            report['methods'][0]['assembly'] = dict(path=str(asm), digest=dict(
                sha1=sha1(raw).hexdigest(), sha256=sha256(raw).hexdigest(), size=len(raw)))
            self.report_change(report)
            path = directory / 'report.json'
            path.write_text(json.dumps(report), encoding='utf8')
            row = dict(report=str(path), requests=1, assembly_emitted=1, failed_methods=0,
                       runtime_admission_complete=False)
            receipts.append(json.dumps(row).encode() + b'\n')
            return len(data)

        process.stdin.write.side_effect = write
        process.stdout.readline.side_effect = lambda n: receipts[-1]
        return process

    def test_callback_loop_one_hidden_process_checks_every_receipt(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(M.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True), \
                patch.object(M.subprocess, 'Popen', side_effect=self.stream_process) as popen:
            session = self.stream_session(Path(directory) / 'stream')
            with session as compiler:
                a = compiler.compile(self.fixture.requests)
                b = compiler.compile(self.fixture.requests)
                self.assertEqual(a['candidate'], b['candidate'])
                self.assertNotEqual(a['report'], b['report'])
                self.assertEqual(compiler.count, 2)
            popen.assert_called_once()
            self.assertEqual(self.child.stdin.flush.call_count, 2)
            self.child.kill.assert_not_called()
            self.child.wait.assert_called_once()
            self.assertRaises(ValueError, session.compile, self.fixture.requests)

    def test_callback_loop_rejects_stale_second_result_and_closes_compiler(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(M.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True), \
                patch.object(M.subprocess, 'Popen', side_effect=self.stream_process):
            with self.assertRaises(ValueError), self.stream_session(Path(directory) / 'stream') as compiler:
                compiler.compile(self.fixture.requests)
                self.report_change = lambda r: r.update(requests=2)
                compiler.compile(self.fixture.requests)
            self.assertEqual(compiler.count, 1)
            self.child.kill.assert_called_once()
            self.child.wait.assert_called_once()

    def test_callback_loop_stream_bounds_apply_before_writing(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(M.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True), \
                patch.object(M.subprocess, 'Popen', side_effect=self.stream_process):
            root = Path(directory) / 'stream'
            for count in (0, True, 65):
                self.assertRaises(ValueError, self.stream_session, root, count)
            with self.stream_session(root) as compiler:
                self.assertRaises(ValueError, compiler.compile, [])
                self.assertRaises(ValueError, compiler.compile, self.fixture.requests * 2)
                with patch.object(M, 'MAX_REQUEST_BYTES', 1):
                    self.assertRaises(ValueError, compiler.compile, self.fixture.requests)
                self.child.stdin.write.assert_not_called()
                compiler.compile(self.fixture.requests)
                self.child.wait.return_value = 0

    def test_callback_loop_truncated_reply_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(M.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True), \
                patch.object(M.subprocess, 'Popen', side_effect=self.stream_process):
            with self.assertRaises(ValueError), self.stream_session(Path(directory) / 'stream') as compiler:
                self.child.stdout.readline.side_effect = lambda n: b'{}'
                self.assertRaises(ValueError, compiler.compile, self.fixture.requests)
                self.assertRaises(ValueError, compiler.compile, self.fixture.requests)
                self.child.stdin.write.assert_called_once()
            self.child.kill.assert_called_once()

    def test_qualified_original_code_remains_unlinked(self):
        original = deepcopy((self.stop, self.batch))
        with tempfile.TemporaryDirectory() as directory:
            result = self.replay(Path(directory) / 'one')
            self.assertEqual(result['candidate']['original_methods'][0]['Code_hex'], 'b8000cb1')
            self.assertFalse(result['candidate']['method_machine_admitted'])
            self.assertEqual(len(result['files']), 6)
            self.assertTrue(all(file.is_file() for file in result['files']))
            self.assertRaises(FileExistsError, self.replay, Path(directory) / 'one')
        self.assertEqual(original, (self.stop, self.batch))

    def test_worker_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            for count in (0, True, 65):
                self.assertRaises(ValueError, self.replay, Path(directory) / 'unused', count)

    def selection(self, ids, lazy=()):
        item = step(ids, lazy)
        root = self.stop['target']
        method = dict(class_id=root['ClassID'], name=root['name'], descriptor=root['descriptor'],
                      source_sha256=root['origin']['sha256'], code_sha256=root['Code_SHA256'])
        item['methods'][root['UID']] = method
        item['constructors']['selection']['selected_methods'][str(root['UID'])] = method.copy()
        return item

    def test_compile_once_after_interface_and_constructor_selection(self):
        self.stop['target']['UID'] = self.batch['original_method_roots'][0]['UID'] = 9
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m9'
        self.batch.update(compiler_requests=M.requests(self.stop, self.batch), pending_interface_targets=[3])
        before = deepcopy(self.batch)
        rounds = iter([self.selection([9, 2], ['boom_m3']), self.selection([9, 2, 3]),
                       self.selection([9, 2, 3, 5])])
        seen = []

        def select(ids):
            seen.append(ids)
            return next(rounds)

        with patch.object(M, '_compile_rows', return_value={}) as compile_rows:
            result = M.compile_batch(self.stop, self.batch, select=select, max_methods=4, compiler='c',
                                     lock='l', jdk='j', ir='ir', work='out', classes=[], read_class=None)
        self.assertEqual(seen, [(9,), (9, 3), (9, 3, 5)])
        compile_rows.assert_called_once()
        plan = result['selection_plan']
        self.assertEqual(compile_rows.call_args.args[0], plan['requests'])
        self.assertEqual([r['method_id'] for r in plan['requests']], [9, 2, 3, 5])
        self.assertEqual(plan['added_method_ids'], [2, 3, 5])
        self.assertTrue(plan['fixed_point'])
        self.assertFalse(plan['linked'] or plan['executed'])
        self.assertEqual(self.batch, before)

    def test_selector_must_preserve_observed_class_and_code(self):
        self.batch['compiler_requests'] = M.requests(self.stop, self.batch)
        for key in ('class_id', 'source_sha256', 'code_sha256', 'name', 'descriptor'):
            item = self.selection([0, 5])
            other = 7 if key == 'class_id' else 'c' * 64
            item['methods'][0][key] = other
            item['constructors']['selection']['selected_methods']['0'][key] = other
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'identity'):
                M.expand_requests(self.stop, self.batch, lambda _: item)

    def test_pending_implementations_must_be_covered_by_selection(self):
        self.batch['compiler_requests'] = M.requests(self.stop, self.batch)
        for pending in ([3], [0], [True], [5, 5], [-1], [2**32]):
            batch = dict(self.batch, pending_interface_targets=pending)
            with self.subTest(pending=pending), self.assertRaisesRegex(ValueError, 'interface'):
                M.expand_requests(self.stop, batch, lambda _: self.selection([0, 5]))

    def test_rejects_stale_request_and_invalid_budget_before_selection(self):
        self.batch['compiler_requests'] = M.requests(self.stop, self.batch)
        for limit in (True, 0, 4097):
            with self.subTest(limit=limit), self.assertRaisesRegex(ValueError, 'budget'):
                M.expand_requests(self.stop, self.batch, self.fail, max_methods=limit)
        self.batch['compiler_requests'][0]['code_sha256'] = 'b' * 64
        with self.assertRaisesRegex(ValueError, 'Prepared requests'):
            M.expand_requests(self.stop, self.batch, self.fail)

    def test_expansion_fails_before_compiling_a_partial_batch(self):
        self.batch['compiler_requests'] = M.requests(self.stop, self.batch)
        with patch.object(M, '_compile_rows') as compile_rows, self.assertRaisesRegex(ValueError, 'budget'):
            M.compile_batch(self.stop, self.batch, select=lambda _: self.selection([0]), max_methods=1,
                            compiler='c', lock='l', jdk='j', ir='ir', work='out', classes=[], read_class=None)
        compile_rows.assert_not_called()

    def test_wrong_build_or_dispatch_evidence(self):
        for key, value in [('actual_build', 'older'), ('actual_PE', 'other'), ('entry', 'different'),
                           ('deferred_UIDs', [2]), ('dispatch_rows_pruned', True), ('execution_inferred', True)]:
            with self.subTest(key=key):
                self.assertRaises(ValueError, M.requests, self.stop, dict(self.batch, **{key: value}))

    def closure(self, size):
        roots = M.requests(self.stop, self.batch)
        self.batch['compiler_requests'] = roots
        rows = roots + [dict(roots[0], method_id=i, name='helper' + str(i)) for i in range(1, size)]
        return dict(verified=True, fixed_point=True, linked=False, executed=False,
                    actual_parent='build', actual_PE='pe', requests=rows,
                    rounds=[dict(explicit=[0], methods=list(range(size)), virtual=[], constructors=[])])

    def test_complete_expansion_splits_at_compiler_limit_and_preserves_roots(self):
        plan = self.closure(8200)
        plan['requests'].reverse()
        before = deepcopy(plan)
        groups = M.replay_partitions(self.stop, self.batch, plan)
        self.assertEqual([len(group) for group in groups], [4096, 4096, 8])
        self.assertEqual([r['method_id'] for group in groups for r in group], list(range(8200)))
        self.assertEqual(plan, before)

    def test_exact_utf8_limit_counts_brackets_comma_and_escaped_name(self):
        plan = self.closure(2)
        plan['requests'][1]['name'] = '宽"度'
        size = len(M._encoded(plan['requests']))
        with patch.object(M, 'MAX_REQUEST_BYTES', size):
            self.assertEqual(len(M.replay_partitions(self.stop, self.batch, plan)), 1)
        with patch.object(M, 'MAX_REQUEST_BYTES', size - 1):
            self.assertEqual(len(M.replay_partitions(self.stop, self.batch, plan)), 2)
        with patch.object(M, 'MAX_REQUEST_BYTES', len(M._encoded(plan['requests'][1])) + 1):
            self.assertRaises(ValueError, M.replay_partitions, self.stop, self.batch, plan)

    def test_discontinuous_selection_never_starts_a_compiler(self):
        plan = self.closure(3)
        plan['rounds'] = [dict(explicit=[0], methods=[0], virtual=[1], constructors=[]),
                          dict(explicit=[0, 1], methods=[0, 1], virtual=[], constructors=[2]),
                          dict(explicit=[0, 1, 2], methods=[0, 1, 2], virtual=[], constructors=[])]
        self.assertEqual(M.replay_partitions(self.stop, self.batch, plan), [plan['requests']])
        changes = [lambda p: p.update(actual_PE='different'), lambda p: p.update(fixed_point=False),
                   lambda p: p['rounds'][1].update(explicit=[0]), lambda p: p['rounds'][2].update(virtual=[4]),
                   lambda p: p['rounds'].pop(), lambda p: p['requests'].pop(),
                   lambda p: p['requests'].append(p['requests'][0]),
                   lambda p: p['requests'][1].update(class_sha256='e' * 64),
                   lambda p: p['requests'][0].update(name='different')]
        with patch.object(M, '_compile_rows') as compiler:
            for change in changes:
                invalid = deepcopy(plan)
                change(invalid)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    M.compile_expansion(self.stop, self.batch, invalid, work='unused')
            compiler.assert_not_called()

    def test_partitions_preserve_rejected_methods_and_missing_calls(self):
        plan = self.closure(5)
        paths = []

        def compile_part(rows, *, work):
            paths.append(work.name)
            ids = [r['method_id'] for r in rows]
            return dict(candidate=dict(verified=True, Source_only=True, nominal_ids_unchanged=True,
                method_machine_admitted=False, actual_graph_installed=False, full_game_ready=False,
                original_methods=[dict(UID=i) for i in ids if i != 3],
                failed_methods=[dict(UID=3, diagnostic='unsupported')] if 3 in ids else [],
                missing_class_call_sites=[dict(UID=1, PC=4)] if 1 in ids else []))

        with tempfile.TemporaryDirectory() as work, patch.object(M, '_compile_rows', compile_part), \
                patch.object(M, 'MAX_REQUESTS', 2):
            result = M.compile_expansion(self.stop, self.batch, plan, work=Path(work) / 'group')
        self.assertEqual(paths, ['part-0000', 'part-0001', 'part-0002'])
        candidate = result['candidate']
        self.assertEqual([m['UID'] for m in candidate['original_methods']], [0, 1, 2, 4])
        self.assertEqual(candidate['failed_methods'], [dict(UID=3, diagnostic='unsupported')])
        self.assertEqual(candidate['missing_class_call_sites'], [dict(UID=1, PC=4)])
        self.assertFalse(candidate['actual_graph_installed'] or candidate['method_machine_admitted'])

    def test_duplicate_results_across_partitions_rejected(self):
        plan = self.closure(2)
        candidate = dict(verified=True, Source_only=True, nominal_ids_unchanged=True,
                         method_machine_admitted=False, actual_graph_installed=False, full_game_ready=False,
                         original_methods=[dict(UID=0)], failed_methods=[], missing_class_call_sites=[])
        with tempfile.TemporaryDirectory() as work, patch.object(M, 'MAX_REQUESTS', 1), \
                patch.object(M, '_compile_rows', return_value=dict(candidate=candidate)):
            with self.assertRaisesRegex(ValueError, 'exactly once'):
                M.compile_expansion(self.stop, self.batch, plan, work=Path(work) / 'group')

    def test_only_actual_java_gaps(self):
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m1'
        self.assertRaises(ValueError, M.requests, self.stop, self.batch)
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m0'
        self.stop['next_is_original_Java_Code_gap'] = False
        self.assertRaises(ValueError, M.requests, self.stop, self.batch)

    def test_direct_dependency_order_and_coverage(self):
        methods = self.batch['original_method_roots']
        self.batch['calls'] = [dict(caller=0, kind='original-code', target=2)]
        self.assertRaises(ValueError, M.requests, self.stop, self.batch)
        methods.append(dict(methods[0], UID=2, name='helper'))
        self.assertEqual([r['method_id'] for r in M.requests(self.stop, self.batch)], [0, 2])
        methods.append(methods[-1])
        self.assertRaises(ValueError, M.requests, self.stop, self.batch)

    def test_rejects_changed_dependency_identity(self):
        methods = self.batch['original_method_roots']
        for key, value in [('Class', 'Other'), ('loader', 'platform'), ('already_selected_Code', True),
                           ('Code_length', 0), ('access', 0x100), ('Code_SHA256', 'X' * 64)]:
            with self.subTest(key=key):
                self.batch['original_method_roots'] = [methods[0], dict(methods[0], UID=2, **{key: value})]
                self.assertRaises(ValueError, M.requests, self.stop, self.batch)

    def test_rejects_wrong_file_digest_or_path(self):
        with tempfile.TemporaryDirectory() as directory:
            for key in ('path', 'digest'):
                def change(report):
                    record = report['methods'][0]['assembly']
                    if key == 'path':
                        record['path'] = '../requests.json'
                    else:
                        record['digest']['sha256'] = '0' * 64
                self.report_change = change
                self.assertRaises(ValueError, self.replay, Path(directory) / key)
