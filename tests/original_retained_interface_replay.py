"""Bind retained interface replay to the observed image and original Class identities."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest
from unittest.mock import patch

import original_entry_interface_batch as fixtures


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-retained-interface-replay.py'
spec = spec_from_file_location('test_retained_replay', path)
M = module_from_spec(spec)
spec.loader.exec_module(M)


class RetainedReplay(unittest.TestCase):
    def setUp(self):
        f = self.f = fixtures.InterfaceBatch()
        f.setUp()
        f.stop.update(actual_PE='image', actual_build='build', direct_caller_inferred=False,
                      context_location=f.stop.pop('caller'))
        f.stop['diagnostic']['row'] = 14
        self.position = [1, 1, f.site['label'], 7]
        counts = dict(sites=1, tables=1, rows=6)
        self.proof = dict(verified=True, mode='retained-calls', receiver_pruning=False,
                          positions=[self.position], sites={f.site['label']: deepcopy(f.site)},
                          tables={'7': deepcopy(f.table)})
        self.pe = dict(verified=True, actual_build='build', mixed_dispatch=counts,
                       retained_dispatch=self.proof, retained_diagnostics={
                           '3': dict(symbol='boom_m3', row=13), '4': dict(symbol='boom_m4', row=14)},
                       retained_targets=dict(verified=True, execution_inferred=False,
                                             dispatch=counts, retained_dispatch_diagnostics=2))

    def plan(self):
        f = self.f
        with patch.object(M.INTERFACE, '_cache', return_value=f.reader):
            return M.plan(f, f.selection, f.stop, 'image', self.pe)

    def test_order_and_distinct_implementations(self):
        previous = deepcopy(self.f.stop)
        plan = self.plan()
        self.assertEqual(self.f.stop, previous)
        self.assertEqual(plan['position'], self.position)
        self.assertEqual([r['method_id'] for r in plan['requests']], [4, 3])
        self.assertEqual(plan['native'], [5])
        self.assertEqual(plan['targets'][1]['receivers'], [2, 6])
        self.assertEqual(plan['targets'][-1]['status'], 'selected')
        self.assertEqual(plan['errors'], [dict(receiver=7, target=None, error=13)])
        self.assertFalse(plan['execution_inferred'] or plan['executed'] or plan['linked'])

    def test_wrong_image(self):
        self.f.stop['actual_PE'] = 'sibling'
        with self.assertRaises(ValueError):
            self.plan()

    def test_disagreeing_position(self):
        self.position[1] = 0
        with self.assertRaises(ValueError):
            self.plan()

    def test_deleted_error_row(self):
        self.proof['tables']['7']['rows'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_observed_row(self):
        self.f.stop['diagnostic']['row'] = 13
        with self.assertRaises(ValueError):
            self.plan()

    def test_aliased_diagnostics(self):
        self.pe['retained_diagnostics']['3']['row'] = 14
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_or_native_request(self):
        plan = self.plan()
        for uid in (3, 5):
            extra = dict(plan['requests'][1], method_id=uid)
            with self.assertRaises(ValueError):
                M.include_in_selection(dict(plan, requests=plan['requests'] + [extra]), None)

    def test_rechecked_each_pass_without_duplicate_roots(self):
        calls = []
        methods = {4: self.f.files['Observed'].selection(0), 3: self.f.files['First'].selection(0)}

        def select(ids):
            calls.append(ids)
            return dict(methods=methods)

        expand = M.include_in_selection(self.plan(), select)
        expand((4, 11))
        expand((4, 3, 11))
        self.assertEqual(calls, [(4, 11, 3), (4, 3, 11)])
        methods[3]['code_sha256'] = 'b' * 64
        with self.assertRaises(ValueError):
            expand((4, 11))

    def test_missing_observed_root(self):
        expand = M.include_in_selection(self.plan(), lambda ids: self.fail('unexpected selection'))
        with self.assertRaises(ValueError):
            expand((3,))


if __name__ == '__main__':
    unittest.main()
