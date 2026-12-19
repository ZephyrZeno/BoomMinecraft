"""Check constructor dispatch evidence before accepting linked boolean query batches."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import original_entry_auto_batch as auto


spec = spec_from_file_location('linked_constructor_predicates', Path(__file__).resolve().parents[1]
                               / 'scripts' / 'original-constructor-predicates-linked.py')
L = module_from_spec(spec)
spec.loader.exec_module(L)


class ConstructorCalls(unittest.TestCase):
    def setUp(self):
        self.fx = auto.ConstructorPredicates()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.host = self.fx.stop['context_location']['original']
        self.request = self.fx.group()['request']
        reader = auto.M.ENTRY.DIAG.BATCH.Q.V.I._cache(self.fx.sources)
        scope = patch.object(L.VIRTUAL.I, '_cache', return_value=reader)
        scope.start()
        self.addCleanup(scope.stop)

    def plan(self):
        return L.constructor_calls(self.fx.sources, self.fx.selection, self.request, self.host)

    def test_source_and_json_results_match(self):
        original = deepcopy(self.request)
        expected = self.plan()
        self.assertEqual(original, self.request)
        self.request = json.loads(json.dumps(self.request))
        self.assertEqual(expected, self.plan())
        method, calls = expected
        self.assertEqual(method['UID'], 10)
        self.assertEqual([r['PC'] for r in calls], [1, 6, 11])
        self.assertEqual([r['constant'] for r in calls], [1, 2, 2])
        self.assertTrue(all(r['end_PC'] in method['emitted_PCs'] for r in calls))

    def test_removed_occurrence(self):
        self.request['constructor_sites'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_error(self):
        self.request['constructor_sites'][1]['error_rows'][0]['error'] += 1
        with self.assertRaises(ValueError):
            self.plan()

    def test_different_method(self):
        self.request['constructor_sites'][1]['groups'] = {11: [0]}
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_numeric_key(self):
        self.request['constructor_sites'][0]['groups']['11'] = [0]
        with self.assertRaises(ValueError):
            self.plan()

    def test_invalid_group_key(self):
        for key in ['-1', ' 11', '011', True, '11.0', '1_1']:
            with self.subTest(key=key), self.assertRaises(ValueError):
                L._canonical(dict(groups={key: [0]}))

    def test_missing_compiler_request(self):
        self.request['original_method_roots'] = [row for row in self.request['original_method_roots']
                                                if row['UID'] != 12]
        with self.assertRaises(ValueError):
            self.plan()

    def test_other_peer(self):
        self.request['constructor_peer_ids'] = [13]
        with self.assertRaises(ValueError):
            self.plan()

    def test_duplicate_peer(self):
        self.request['constructor_peer_ids'].append(12)
        with self.assertRaises(ValueError):
            self.plan()

    def test_changed_constructor_code(self):
        self.fx.file.bodies[0] = self.fx.file.bodies[0][5:]
        with self.assertRaises(ValueError):
            self.plan()

    def test_unselected_constructor(self):
        self.host['already_selected_Code'] = False
        with self.assertRaises(ValueError):
            self.plan()

    def test_pruned_table(self):
        self.fx.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.plan()


if __name__ == '__main__':
    unittest.main()
