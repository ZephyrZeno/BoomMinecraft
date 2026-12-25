"""Tests for offline replay of a verified, dispensable comparison object."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
from unittest import TestCase, mock

from management_library import load


K = load('constant-pool-cache')


class ComparisonCache(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / '.boom'
        self.build = 'fixture-v1078-a'
        folder = self.root / self.build / 'cp-source-a'
        folder.mkdir(parents=True)
        self.src = folder / K.PRIMARY
        self.dest = folder / K.COPY
        self.proof = folder / 'verification.json'
        self.data = b'\0test comparison\xff'
        self.src.write_bytes(self.data)
        digest = dict(size=len(self.data), sha256=hashlib.sha256(self.data).hexdigest())
        self.row = dict(role='ConstantPool-ROM', complete_COFF_equal=True,
                        complete_custom_readonly_COFF_replay=True,
                        object=dict(path=str(self.src), digest=digest),
                        canonical_object=dict(path=str(self.dest), digest=digest.copy()))
        self.record = dict(verified=True, Source_only=True, complete_previous_ROM_replay=True,
                           readonly_data_objects=[self.row])
        self.pin()

    def pin(self):
        data = json.dumps(self.record).encode()
        self.proof.write_bytes(data)
        self.args = self.root, self.build, hashlib.sha256(data).hexdigest()

    def test_read_only_default(self):
        source, target, digest = K.inspect_pair(*self.args)
        self.assertEqual((source, target), (self.src, self.dest))
        self.assertEqual(digest, self.row['object']['digest'])
        self.assertFalse(self.dest.exists())

    def test_restored_file_is_independent(self):
        self.assertEqual(K.restore(*self.args), self.dest)
        self.assertEqual(self.dest.read_bytes(), self.data)
        self.assertFalse(self.dest.samefile(self.src))
        K.inspect_pair(*self.args)
        self.dest.write_bytes(b'changed')
        self.assertEqual(self.src.read_bytes(), self.data)

    def test_never_replaces_existing(self):
        self.dest.write_bytes(self.data)
        with self.assertRaises(FileExistsError):
            K.restore(*self.args)
        self.dest.write_bytes(b'unrelated')
        with self.assertRaises(ValueError):
            K.restore(*self.args)
        self.assertEqual(self.dest.read_bytes(), b'unrelated')

    def test_changed_proof(self):
        self.proof.write_bytes(self.proof.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'Wrong pool proof'):
            K.restore(*self.args)

    def test_requires_replay(self):
        self.row['complete_custom_readonly_COFF_replay'] = False
        self.pin()
        with self.assertRaisesRegex(ValueError, 'Unverified comparison'):
            K.restore(*self.args)

    def test_no_redirection(self):
        self.row['canonical_object']['path'] = str(self.root / 'alternate.obj')
        self.pin()
        with self.assertRaisesRegex(ValueError, 'Mismatched pool'):
            K.restore(*self.args)
        self.assertFalse((self.root / 'alternate.obj').exists())

    def test_digest_mismatch(self):
        self.row['canonical_object']['digest']['size'] += 1
        self.pin()
        with self.assertRaisesRegex(ValueError, 'Mismatched pool'):
            K.restore(*self.args)

    def test_same_size_source_corruption(self):
        self.src.write_bytes(b'?' * len(self.data))
        with self.assertRaisesRegex(ValueError, 'Incorrect pool content'):
            K.restore(*self.args)
        self.assertFalse(self.dest.exists())

    def test_reject_alias(self):
        os.link(self.src, self.dest)
        with self.assertRaisesRegex(ValueError, 'private file'):
            K.inspect_pair(*self.args)

    def test_no_parent_traversal(self):
        for name in ['..', '../' + self.build, str(self.root / self.build)]:
            with self.assertRaisesRegex(ValueError, 'Bad build name'):
                K.restore(self.root, name, self.args[-1])

    def test_no_partial_result_on_interruption(self):
        with mock.patch.object(K.os, 'link', side_effect=OSError('publish failed')):
            with self.assertRaisesRegex(OSError, 'publish failed'):
                K.restore(*self.args)
        self.assertEqual(set(self.src.parent.iterdir()), {self.src, self.proof})

    def test_concurrent_writer(self):
        original = os.link

        def race(source, target):
            target.write_bytes(b'already here')
            original(source, target)

        with mock.patch.object(K.os, 'link', side_effect=race):
            with self.assertRaises(FileExistsError):
                K.restore(*self.args)
        self.assertEqual(self.dest.read_bytes(), b'already here')
