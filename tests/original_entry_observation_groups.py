"""Keep each native stop's own execution receipts, even when a build has several stops."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location('observations', Path(__file__).resolve().parents[1] / 'scripts/original-entry-observation-groups.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def run(tag, row=15, pc=4, ready=10):
    return dict(verified=True, actual_build='build', actual_PE='pe', natural_termination=True,
                execution=dict(path='F:/test/' + tag), timed_out=False, process_exit=86,
                main_called=True, main_returned=False, Main_stages=[1, 1, 0], System_stages=[1, 1, 1],
                full_game_ready=False, context_row_drops=0, original_Context=dict(kind=1, UID=2, PC=0),
                first_diagnostic_row=row, main_source_row=row,
                class_failures=dict(ready=ready, active=0, failed=1, rows=[dict(UID=20, PC=pc)]))


class Observations(unittest.TestCase):
    def test_interleaved_stops(self):
        reports = {tag: run(tag, row) for tag, row in zip('abcdef', [30, 10, 10, 30, 30, 10])}
        self.assertEqual(M.partition(reports), [list('ade'), list('bcf')])

    def test_different_initializer_sites(self):
        self.assertEqual(M.partition({'a': run('a'), 'b': run('b', pc=9)}), [['a'], ['b']])

    def test_different_outer_contexts(self):
        other = run('b')
        other['original_Context']['PC'] = 7
        self.assertEqual(M.partition({'a': run('a'), 'b': other}), [['a'], ['b']])

    def test_ignore_unrelated_ready_counts(self):
        self.assertEqual(M.partition({'a': run('a'), 'b': run('b', ready=15)}), [['a', 'b']])

    def test_no_mixed_images(self):
        for key in ('actual_PE', 'actual_build'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.partition({'a': run('a'), 'b': dict(run('b', 12), **{key: 'different'})})

    def test_execution_paths_are_unique_across_all_groups(self):
        with self.assertRaises(ValueError):
            M.partition({'a': run('a'), 'b': dict(run('b', 12), execution=dict(path=r'f:\TEST\A'))})

    def test_incomplete_or_unrelated_run_is_not_dropped(self):
        for key, value in [('verified', False), ('process_exit', 0), ('timed_out', True), ('main_called', False),
                           ('context_row_drops', 1), ('main_source_row', 16), ('main_returned', True)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.partition({'a': run('a'), 'b': dict(run('b'), **{key: value})})

    def test_reject_corrupt_initializer_report(self):
        other = run('a')
        other['class_failures']['rows'].clear()
        with self.assertRaises(ValueError):
            M.partition({'a': other})

    def test_no_diagnostic(self):
        for reports in ({}, {'a': run('a', row=0)}):
            with self.assertRaises(ValueError):
                M.partition(reports)


if __name__ == '__main__':
    unittest.main()
