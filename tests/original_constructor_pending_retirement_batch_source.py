"""Empty batches must preserve the bank, never turn absent callbacks into Code."""
from pathlib import Path
import copy
import importlib.util
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'constructor_retirement_batch_tests',
    ROOT / 'scripts/original-constructor-pending-retirement-batch-source.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def row(uid):
    return dict(symbol='boom_m' + str(uid), UID=uid, Class=3, slot=2,
                original_Class_SHA256='1' * 64, original_Code_SHA256='2' * 64,
                Java_implementation_supplied=False)


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.model = dict(verified=True, diagnostic_only=True,
                          provided_Java_methods=0, rows=[row(10), row(20)])
        self.before = M.CANONICAL._canonical_pending(self.model['rows'])

    def test_empty_selection_exact_no_op_and_inverse(self):
        original = copy.deepcopy(self.model)
        text, proof = M.retire(self.before, self.model, [])
        self.assertEqual(text, self.before)
        self.assertEqual(self.model, original)
        self.assertEqual(M.restore(text, proof), self.before)
        self.assertEqual(proof['retired'], [])
        self.assertEqual(proof['retained_constructor_stops'], 2)
        self.assertEqual(proof['provided_Java_methods'], 0)
        self.assertEqual(proof['new_Source_SHA256'], proof['previous_Source_SHA256'])
        self.assertTrue(proof['empty_cohort_no_op'])

    def test_nonempty_selection_uses_maintained_writer(self):
        expected, old = M.OLD.retire(self.before, self.model, ['boom_m20'])
        text, proof = M.retire(self.before, self.model, ['boom_m20'])
        self.assertEqual(text, expected)
        self.assertEqual({k: v for k, v in proof.items() if k != 'empty_cohort_no_op'}, old)
        self.assertFalse(proof['empty_cohort_no_op'])
        self.assertEqual(M.restore(text, proof), self.before)

    def test_unknown_nonempty_selection_is_not_a_no_op(self):
        with self.assertRaises(ValueError):
            M.retire(self.before, self.model, ['boom_m30'])

    def test_duplicate_nonempty_selection_is_rejected(self):
        with self.assertRaises(ValueError):
            M.retire(self.before, self.model, ['boom_m10', 'boom_m10'])

    def test_changed_bank_or_helper_is_rejected(self):
        for changed in (self.before + '\n', self.before.replace('mov edx,10', 'mov edx,11'),
                        self.before.replace('option casemap:none', '; missing header')):
            with self.subTest(changed=changed[:20]), self.assertRaises(ValueError):
                M.retire(changed, self.model, [])

    def test_false_model_qualification_is_rejected(self):
        for key, value in (('verified', False), ('diagnostic_only', False),
                           ('provided_Java_methods', 1), ('provided_Java_methods', False)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                M.retire(self.before, dict(self.model, **{key: value}), [])

    def test_changed_provenance_and_false_implementation_are_rejected(self):
        for changed in (dict(row(10), Java_implementation_supplied=True),
                        dict(row(10), original_Code_SHA256='bad'),
                        dict(row(10), Class=True)):
            model = dict(self.model, rows=[changed, row(20)])
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                M.retire(self.before, model, [])

    def test_implicit_or_unordered_empty_selection_is_rejected(self):
        for value in (None, '', {}, set()):
            with self.subTest(value=value), self.assertRaises(ValueError):
                M.retire(self.before, self.model, value)

    def test_empty_model_has_its_exact_canonical_bank(self):
        model = dict(self.model, rows=[])
        before = M.CANONICAL._canonical_pending([])
        text, proof = M.retire(before, model, ())
        self.assertEqual(text, before)
        self.assertEqual(proof['retained_constructor_stops'], 0)
        with self.assertRaises(ValueError):
            M.retire(self.before, model, [])

    def test_duplicate_model_rows_are_rejected(self):
        with self.assertRaises(ValueError):
            M.retire(self.before, dict(self.model, rows=[row(10), row(10)]), [])


if __name__ == '__main__':
    unittest.main()
