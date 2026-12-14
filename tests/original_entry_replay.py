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
