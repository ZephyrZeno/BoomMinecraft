"""Checks for compiling a complete set of pending hidden classes."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import copy
import importlib.util
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('flow_compile_tests', ROOT/'scripts/compile-lookup-flow-batch.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.context = dict(current_all_request_groups='requests', actual_parent_ref='clean', current_PE='pe')
        self.data = {'requests': dict(actual_build='clean', actual_PE='pe', observed_build='diagnostic',
                                     observed_PE='observed', group_refs=['a', 'b'])}
        self.io = SimpleNamespace(read=self.data.__getitem__)
        for key, pids in [('a', [10, 11]), ('b', [12])]:
            digest = dict(size=1024, sha256=key*64)
            self.data[key] = dict(digest=digest, captures=list(pids), processes=pids,
                                  original_classes=[dict(digest=digest, path=str(i)) for i in pids])

    def plan(self, order='ab'):
        with patch.object(F.BATCH, 'select', return_value=[('typed', key) for key in order]):
            return F.schedule(self.io, self.context)

    def test_same_size_and_family_preserve_both_inputs(self):
        self.assertEqual([(r['ordinal'], r['class_file']['path'], r['observations']) for r in self.plan()],
                         [(0, '10', 2), (1, '12', 1)])

    def test_captures_must_be_from_other_processes_for_this_build(self):
        for k, v in [('actual_build', 'old'), ('actual_PE', 'old'), ('observed_build', 'clean'),
                     ('observed_PE', 'pe')]:
            with patch.dict(self.data['requests'], {k: v}), self.assertRaises(ValueError):
                self.plan()

    def test_no_partial_or_reordered_plan(self):
        for order in ('', 'a', 'ba', 'aa', 'aba'):
            with self.assertRaises(ValueError):
                self.plan(order)

    def test_independent_process_ids(self):
        for pids in ([10, 10], [10, 12], [True, 10], [0, 10], [10]):
            with patch.dict(self.data['a'], processes=pids), self.assertRaises(ValueError):
                self.plan()

    def test_repeated_observations_must_agree(self):
        self.data['a']['original_classes'][1] = self.data['b']['original_classes'][0]
        with self.assertRaises(ValueError):
            self.plan()

    def stages(self):
        items = self.plan()
        groups = [dict(ordinal=i, family='typed', request_group=name) for i, name in enumerate('ab')]
        rows = [dict(group=g, family='typed', emission=i, preparation='prep'+str(i), carrier='c'+str(i))
                for i, g in enumerate(groups)]
        common = dict(verified=True, actual_parent='clean', namespace='next')
        prepared = dict(common, request_groups='requests', groups=groups)
        emitted = dict(common, groups=copy.deepcopy(rows), all_original_Code_CP_PC_preserved=True)
        units = [dict(role=str(k), complete_COFF_equal=True) for k in range(4)]
        built = dict(common, groups=copy.deepcopy(rows), all_original_Code_CP_PC_preserved=True,
                     all_paired_COFF_equal=True, units=units)
        return items, prepared, emitted, built, 'clean', 'requests'

    def test_consistent_build(self):
        F.reconcile(*self.stages())

    def test_mismatched_image_or_namespace_at_any_stage(self):
        for stage in (1, 2, 3):
            for key, value in [('verified', False), ('actual_parent', 'other'), ('namespace', 'old'), ('groups', [])]:
                args = self.stages()
                args[stage][key] = value
                with self.assertRaises(ValueError):
                    F.reconcile(*args)

    def test_changed_source_or_reordered_group(self):
        args = self.stages()
        args[1]['request_groups'] = 'other'
        with self.assertRaises(ValueError):
            F.reconcile(*args)
        for stage in (1, 2, 3):
            args = self.stages()
            args[stage]['groups'].reverse()
            with self.assertRaises(ValueError):
                F.reconcile(*args)

    def test_foreign_group_carrier_or_emission(self):
        for key in ('carrier', 'emission', 'preparation'):
            args = self.stages()
            rows = args[3]['groups']
            rows[1][key] = rows[0][key]
            with self.assertRaises(ValueError):
                F.reconcile(*args)

    def test_reject_incomplete_or_duplicate_objects(self):
        for change in (dict(role='2'), dict(complete_COFF_equal=False)):
            args = self.stages()
            args[3]['units'][0].update(change)
            with self.assertRaises(ValueError):
                F.reconcile(*args)
        args = self.stages()
        args[3]['units'].pop()
        with self.assertRaises(ValueError):
            F.reconcile(*args)

    def test_no_existing_or_unignored_destination(self):
        for directory in (ROOT/'.boom', ROOT/'tests'/'compile-flow-output'):
            with self.assertRaises(ValueError):
                F.compile_pending(None, None, None, None, None, None, directory)


if __name__ == '__main__':
    unittest.main()
