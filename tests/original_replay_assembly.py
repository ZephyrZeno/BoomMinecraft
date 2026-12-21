"""Regression tests for paired assembly of a partitioned original Java replay."""
from pathlib import Path
from unittest import TestCase, mock
import hashlib
import importlib.util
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
