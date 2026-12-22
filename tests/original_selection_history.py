"""Several constructor checkpoints must reuse only their verified selection prefixes."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


def load(name, path):
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HERE = Path(__file__).resolve().parent
H = load('selection_history', HERE.parent / 'scripts/original-selection-history.py')
fixture = load('history_fixture', HERE / 'original_source_delta.py')


class SelectionHistory(unittest.TestCase):
    def setUp(self):
        self.refs = [dict(path=f'{n}.json', digest=dict(sha256=str(n) * 64)) for n in range(4)]
        base = dict(fixture.selection(), requested_method_roots=[1], exports=['boom_m1'])
        self.states = [base]
        self.files = [base]
        self.log = []
        for i in range(1, 4):
            before = self.states[-1]
            current = deepcopy(before)
            uid = i + 1
            current['selected_methods'][str(uid)] = dict(class_id=1, name=f'm{uid}', descriptor='()V')
            current['selected_function_sha256'][f'boom_m{uid}'] = str(uid) * 64
            current['requested_method_roots'].append(uid)
            current['exports'].append(f'boom_m{uid}')
            self.states.append(current)
            self.files.append(H.PATCH.create(self.refs[i-1], current, read=lambda _, state=before: state))

    def read(self, ref):
        self.log.append(ref)
        return self.files[self.refs.index(ref)]

    def restore(self, indices, chain=None):
        return H.restore_many(self.refs[0], self.refs[1:] if chain is None else chain,
                              [self.refs[i] for i in indices], read=self.read)

    def test_single_read_ordered_results(self):
        saved = deepcopy(self.files)
        self.assertEqual(self.restore([3, 1, 0, 1]), [self.states[i] for i in (3, 1, 0, 1)])
        self.assertEqual(self.log, self.refs)
        self.assertEqual(saved, self.files)

    def test_base_only(self):
        self.assertEqual(self.restore([0], []), [self.states[0]])

    def test_unknown_requested_version(self):
        self.assertRaises(ValueError, self.restore, [3], self.refs[1:3])
        self.assertFalse(self.log)

    def test_different_requested_digest(self):
        other = dict(self.refs[1], digest={'sha256': 'f' * 64})
        with self.assertRaises(ValueError):
            H.restore_many(self.refs[0], self.refs[1:], [other], read=self.read)
        self.assertFalse(self.log)

    def test_missing_parent(self):
        self.assertRaises(ValueError, self.restore, [3], self.refs[2:])

    def test_repeated_path(self):
        self.assertRaises(ValueError, self.restore, [1], [self.refs[1], self.refs[1]])

    def test_intermediate_digest_cannot_be_skipped(self):
        self.files[2]['selection_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.restore, [1, 3])
        self.assertEqual(self.log, self.refs[:3])

    def test_check_unrequested_tail(self):
        self.files[3]['tails']['exports'].append('unexpected')
        self.assertRaises(ValueError, self.restore, [1])

    def test_parent_digest_must_match(self):
        self.files[2]['previous_source'] = dict(self.refs[1], digest={'sha256': 'e' * 64})
        self.assertRaises(ValueError, self.restore, [2])

    def test_no_checkpoints(self):
        self.assertRaises(ValueError, self.restore, [])
