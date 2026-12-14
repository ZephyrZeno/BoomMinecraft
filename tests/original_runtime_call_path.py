"""Tests for generated overrides shared by Object's class and interface dispatch tables."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'runtime_paths', Path(__file__).resolve().parents[1] / 'scripts/original-runtime-call-path.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class RuntimeCallPath(unittest.TestCase):
    def setUp(self):
        primary = dict(id=60, interface=False, diagnostic=None, resolved_method=42, array_target=42,
                       array_error=0, rows=[dict(receiver=5, target=42, error=0), dict(receiver=8, target=75, error=0)])
        companion = dict(deepcopy(primary), id=61, interface=True)
        self.sites = {}
        for table in (primary, companion):
            iface = table['interface']
            dispatch = dict(symbolic_owner=18 if iface else 5, resolved_owner=5, resolved_index=2,
                            receiver_constraint=18 if iface else 5, interface=iface)
            self.sites[str(table['id'])] = dict(table=table['id'], opcode=185 if iface else 182,
                                              resolved_method=42, dispatch=dispatch, descriptor='()I')
        self.plan = dict(tables={'60': primary, '61': companion}, sites=self.sites, calls=[],
                         symbols=['boom_m42', 'boom_m75'], execution_inferred=False)
        self.rows = [dict(receiver=90, target=75, error=0), dict(receiver=92, target=200, error=0)]
        self.runtime = {'60': dict(primary, rows=deepcopy(primary['rows']) + self.rows)}

    def extend(self):
        return R.extend(self.plan, self.runtime, 5)

    def test_companion_preserves_header_and_receiver_constraint(self):
        before = deepcopy((self.plan, self.runtime))
        result = self.extend()
        self.assertEqual(before, (self.plan, self.runtime))
        self.assertEqual(result['generated_row_counts'], {'60': 2, '61': 2})
        self.assertEqual(result['object_companions'], {'61': '60'})
        self.assertIn('boom_m200', result['symbols'])
        self.assertEqual(result['tables']['61']['rows'], self.runtime['60']['rows'])
        self.assertTrue(result['tables']['61']['interface'])
        self.assertEqual(result['tables']['61']['id'], 61)
        self.assertEqual(result['sites']['61']['dispatch']['receiver_constraint'], 18)
        self.assertFalse(result['execution_inferred'])

    def test_an_independent_extension_must_match(self):
        other = self.plan['tables']['61']
        self.runtime['61'] = dict(other, rows=other['rows'] + deepcopy(self.rows))
        self.assertEqual(self.extend()['object_companions'], {'61': '60'})
        self.runtime['61']['rows'][-1]['target'] = 75
        with self.assertRaises(ValueError):
            self.extend()

    def test_reject_changed_original_rows_or_fallback(self):
        self.runtime['60']['rows'][1]['target'] = 42
        with self.assertRaises(ValueError):
            self.extend()
        self.runtime['60']['rows'][1]['target'] = 75
        self.plan['tables']['61']['array_target'] = 75
        with self.assertRaises(ValueError):
            self.extend()

    def test_reject_wrong_companion_owner_slot_or_opcode(self):
        for key, value in [('resolved_index', 0), ('resolved_owner', 18), ('interface', False)]:
            with self.subTest(key=key):
                original = self.sites['61']['dispatch'].copy()
                self.sites['61']['dispatch'][key] = value
                with self.assertRaises(ValueError):
                    self.extend()
                self.sites['61']['dispatch'] = original
        self.sites['61']['opcode'] = 182
        with self.assertRaises(ValueError):
            self.extend()

    def test_extension_requires_ordered_concrete_targets(self):
        for key, value in [('receiver', 8), ('receiver', 90), ('target', None), ('target', -1), ('error', 13)]:
            with self.subTest(key=key):
                old = self.rows[-1][key]
                self.rows[-1][key] = value
                with self.assertRaises(ValueError):
                    self.extend()
                self.rows[-1][key] = old

    def test_no_implicit_extension_for_an_unrelated_interface(self):
        self.plan['tables']['61']['resolved_method'] = 91
        self.sites['61']['resolved_method'] = 91
        result = self.extend()
        self.assertEqual(result['object_companions'], {})
        self.assertEqual(result['tables']['61'], self.plan['tables']['61'])

    def test_reject_unrelated_tables_and_pruned_proofs(self):
        self.runtime['70'] = self.runtime['60']
        with self.assertRaises(ValueError):
            self.extend()
        proof = dict(verified=True, receiver_pruning=True, linked_receiver_check_required=True)
        with self.assertRaises(ValueError):
            R.project({}, {}, [], proof, {}, object_id=5)


if __name__ == '__main__':
    unittest.main()
