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
