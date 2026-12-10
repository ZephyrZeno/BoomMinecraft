"""Repeated reads retain full digest checks on both sides of the projection."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import os
import tempfile
import types
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'projection_session_tests', ROOT / 'scripts/original-source-projection-session.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def original_reader(summary, cls):
    return checked(summary['ref']).read_bytes(), [summary['ref']]


def original_projection(summary, classes, current, delta):
    for _ in range(4):
        checked(summary['ref'])
    blob, inputs = original_class(summary, classes)
    return dict(blob=blob, inputs=inputs, current=current, delta=delta)


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / 'source.bin'
        self.path.write_bytes(b'original')
        self.ref = dict(path=str(self.path), digest=dict(size=8,
                        sha256=hashlib.sha256(b'original').hexdigest()))
        self.checks = []

    def checker(self, ref):
        self.checks.append(copy.deepcopy(ref))
        path = Path(ref['path'])
        raw = path.read_bytes()
        for key, value in ref['digest'].items():
            actual = len(raw) if key == 'size' else hashlib.new(key, raw).hexdigest()
            if actual != value:
                raise ValueError('Changed artifact')
        return path

    def test_repeated_reads_checked_before_and_after(self):
        session = M.ReadSession(self.checker)
        for _ in range(10):
            self.assertEqual(session.checked(self.ref), self.path.resolve())
        self.assertEqual(len(self.checks), 1)
        proof = session.finish()
        self.assertEqual(len(self.checks), 2)
        self.assertEqual(proof['checked_calls'], 10)
        self.assertEqual(proof['unique_inputs'], 1)
        self.assertTrue(proof['inputs_before_after_equal'])
        self.assertFalse(proof['Java_Code_or_runtime_admission'])

    def test_conflicting_sha256_or_size_rejected(self):
        for key, value in (('sha256', '0' * 64), ('size', 7)):
            session = M.ReadSession(self.checker)
            session.checked(self.ref)
            changed = copy.deepcopy(self.ref)
            changed['digest'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                session.checked(changed)

    def test_changed_file_detected_on_next_read(self):
        session = M.ReadSession(self.checker)
        session.checked(self.ref)
        self.path.write_bytes(b'changed length')
        with self.assertRaises(ValueError):
            session.checked(self.ref)

    def test_final_hash_not_replaced_by_size_and_timestamp(self):
        session = M.ReadSession(self.checker)
        session.checked(self.ref)
        info = self.path.stat()
        self.path.write_bytes(b'tampered')
        os.utime(self.path, ns=(info.st_atime_ns, info.st_mtime_ns))
        with self.assertRaises(ValueError):
            session.finish()

    def test_optional_sha1_upgrade_is_checked(self):
        session = M.ReadSession(self.checker)
        session.checked(self.ref)
        enriched = copy.deepcopy(self.ref)
        enriched['digest']['sha1'] = hashlib.sha1(b'original').hexdigest()
        session.checked(enriched)
        proof = session.finish()
        self.assertEqual(len(self.checks), 3)
        self.assertEqual(proof['inputs'], [enriched])

    def test_conflicting_optional_sha1_rejected(self):
        enriched = copy.deepcopy(self.ref)
        enriched['digest']['sha1'] = hashlib.sha1(b'original').hexdigest()
        session = M.ReadSession(self.checker)
        session.checked(enriched)
        changed = copy.deepcopy(enriched)
        changed['digest']['sha1'] = '0' * 40
        with self.assertRaises(ValueError):
            session.checked(changed)

    def test_reference_mutation_does_not_change_saved_pin(self):
        session = M.ReadSession(self.checker)
        original = copy.deepcopy(self.ref)
        session.checked(self.ref)
        self.ref['digest']['sha256'] = '0' * 64
        self.assertEqual(session.finish()['inputs'], [original])

    def test_sealed_session_cannot_be_reused(self):
        session = M.ReadSession(self.checker)
        session.checked(self.ref)
        session.finish()
        with self.assertRaises(ValueError):
            session.checked(self.ref)
        with self.assertRaises(ValueError):
            session.finish()

    def test_private_producer_leaves_published_bindings_unchanged(self):
        reader = M.clone(original_reader, checked=self.checker)
        producer = M.clone(original_projection, checked=self.checker, original_class=reader)
        api = types.SimpleNamespace(checked=self.checker, original_class=reader, project_code=producer)
        scope = dict(producer.__globals__)
        result, proof = M.project_code(api, dict(ref=self.ref), [], {'old': 1}, {'new': 2})
        self.assertEqual(result['blob'], b'original')
        self.assertEqual(len(self.checks), 2)
        self.assertEqual(producer.__globals__, scope)
        self.assertIs(api.original_class, reader)
        self.assertIs(api.project_code, producer)
        self.assertTrue(proof['original_reader_code_unchanged'])
        self.assertTrue(proof['original_projection_code_unchanged'])

    def test_invalid_digest_and_checker_rejected(self):
        with self.assertRaises(ValueError):
            M.ReadSession(None)
        for digest in ({'size': True, 'sha256': '0' * 64},
                       {'size': -1, 'sha256': '0' * 64},
                       {'size': 8, 'sha256': 'bad'}):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                M.ReadSession(self.checker).checked(dict(self.ref, digest=digest))


if __name__ == '__main__':
    unittest.main()
