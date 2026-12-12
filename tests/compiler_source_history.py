"""Regression checks for mixed compiler revisions in a retained native graph."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('compiler_history', ROOT / 'scripts/compiler-source-history.py')
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


class CompilerHistoryTests(unittest.TestCase):
    def setUp(self):
        self.files = {}
        self.receipts = {}

        def put(path, data):
            self.files[path] = data
            return dict(path=path, digest=dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()))

        self.put = put
        live = put('src/emitter.rs', b'new emitter')
        old = dict(put('.boom/archive/emitter.rs', b'old emitter'), path='src/emitter.rs')
        shared = put('src/runtime.asm', b'unchanged runtime')
        new_source = put('src/new.rs', b'new module')
        current = dict(verified=True, library_Source=[live, shared, new_source],
                       tool=put('.boom/current.exe', b'new compiler'))
        previous = dict(verified=True, library_Source=[old, shared],
                        tool=put('.boom/previous.exe', b'old compiler'))
        self.current = put('.boom/current.json', b'current receipt')
        self.previous = put('.boom/previous.json', b'previous receipt')
        self.receipts[self.current['path']] = current
        self.receipts[self.previous['path']] = previous
        self.snapshots = [dict(original_pinned_source=old,
                               retained_snapshot=self.artifact('.boom/archive/emitter.rs'),
                               current_source=live)]

    def artifact(self, path):
        data = self.files[path]
        return dict(path=path, digest=dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()))

    def verify(self):
        return H.verify(self.current, [self.previous], self.snapshots,
                        lambda ref: self.receipts[ref['path']], self.artifact)

    def test_retained_revision_uses_exact_archive(self):
        result = self.verify()
        self.assertEqual(result['current_source_count'], 3)
        self.assertEqual(result['unique_archived_sources'], 1)
        self.assertEqual(result['archived_source_references'], 1)
        self.assertFalse(result['retained_compilers'][0]['sources_equal_current_checkout'])
        self.assertNotIn(self.snapshots[0]['original_pinned_source'], result['inputs'])

    def test_rejects_changed_archive(self):
        self.files['.boom/archive/emitter.rs'] = b'corrupt archive'
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_missing_archive(self):
        self.snapshots = []
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_changed_current_source_even_with_archive(self):
        self.files['src/emitter.rs'] = b'old emitter'
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_archive_with_wrong_old_digest(self):
        self.snapshots[0]['original_pinned_source'] = copy.deepcopy(self.snapshots[0]['current_source'])
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_duplicate_archive(self):
        self.snapshots.append(copy.deepcopy(self.snapshots[0]))
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_unused_archive(self):
        row = self.snapshots[0]
        self.receipts[self.previous['path']]['library_Source'][0] = row['current_source']
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_changed_compiler_binary(self):
        self.files['.boom/previous.exe'] = b'changed old executable'
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_unrecorded_source_revision(self):
        other = self.put('.boom/other-version.rs', b'another old revision')
        self.receipts[self.previous['path']]['library_Source'][0] = dict(other, path='src/emitter.rs')
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_duplicate_source_paths(self):
        sources = self.receipts[self.previous['path']]['library_Source']
        sources.append(copy.deepcopy(sources[0]))
        with self.assertRaises(ValueError):
            self.verify()

    def test_current_receipt_cannot_be_a_retained_receipt(self):
        with self.assertRaises(ValueError):
            H.verify(self.current, [self.current], self.snapshots,
                     lambda ref: self.receipts[ref['path']], self.artifact)

    def test_rejects_changed_receipt(self):
        self.files['.boom/previous.json'] = b'modified sealed receipt'
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
