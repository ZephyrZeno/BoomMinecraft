"""Checks for archive reuse during original callback translation."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile


spec = importlib.util.spec_from_file_location(
    'archive_source', Path(__file__).resolve().parents[1] / 'scripts/normal-lambda-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ArchiveBatch(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.jar = Path(work.name) / 'classes.jar'
        self.sources = M.Sources.__new__(M.Sources)
        self.sources.parsed = {3: object()}
        self.sources.archive_paths = {'input': self.jar}
        self.write(b'one')
        self.sources.archive_records = {'input': dict(path=str(self.jar), digest=M.S.digest(self.jar))}
        self.cls = dict(id=3, name='p/A', method_ids=[], origin=dict(source_id='input',
                        jar_entry='p/A.class', sha256=sha256(b'one').hexdigest()))

    def write(self, content):
        with zipfile.ZipFile(self.jar, 'w') as output:
            output.writestr('p/A.class', content)
            output.writestr('p/B.class', b'two')

    def test_one_directory_scan_for_multiple_members(self):
        other = dict(origin=dict(source_id='input', jar_entry='p/B.class'))
        with patch.object(M.zipfile, 'ZipFile', wraps=zipfile.ZipFile) as open_zip:
            with self.sources.archive_scope() as seen:
                self.assertEqual(M.archive_class(self.sources, self.cls), b'one')
                self.assertEqual(M.archive_class(self.sources, other), b'two')
                self.assertEqual(M.archive_class(self.sources, self.cls), b'one')
                self.assertEqual(set(seen), {'input'})
            self.assertEqual(open_zip.call_count, 1)
        self.assertIsNone(self.sources._archive_snapshots)

    def test_changed_archive_is_rejected_before_first_read(self):
        self.write(b'new')
        with self.assertRaisesRegex(ValueError, 'archive_digest_changed'):
            with self.sources.archive_scope():
                M.archive_class(self.sources, self.cls)

    def test_file_replacement_keeps_snapshot_but_prevents_publication(self):
        with self.assertRaisesRegex(ValueError, 'changed_during_batch'):
            with self.sources.archive_scope():
                self.assertEqual(M.archive_class(self.sources, self.cls), b'one')
                self.write(b'new')
                self.assertEqual(M.archive_class(self.sources, self.cls), b'one')
        self.assertEqual(M.archive_class(self.sources, self.cls), b'new')

    def test_changed_member_digest_still_rejected(self):
        with self.sources.archive_scope():
            self.cls['origin']['sha256'] = '0' * 64
            self.assertRaisesRegex(ValueError, 'original_class_digest_changed', self.sources.raw, self.cls)

    def test_reject_moved_lock_or_record(self):
        with self.sources.archive_scope():
            M.archive_class(self.sources, self.cls)
            record = self.sources.archive_records['input']
            record['digest']['size'] += 1
            self.assertRaisesRegex(ValueError, 'identity_changed', M.archive_class, self.sources, self.cls)
            record['digest']['size'] -= 1

    def test_release_snapshot_and_restore_parsed_on_error(self):
        previous = self.sources.parsed
        with self.assertRaisesRegex(RuntimeError, 'stop'):
            with self.sources.archive_scope():
                self.assertEqual(self.sources.parsed, {})
                M.archive_class(self.sources, self.cls)
                archive = self.sources._archive_snapshots['input'][1]
                self.assertRaisesRegex(ValueError, 'nested', self.sources.archive_scope().__enter__)
                raise RuntimeError('stop')
        self.assertIsNone(archive.fp)
        self.assertIs(self.sources.parsed, previous)
        self.assertIsNone(self.sources._archive_snapshots)

    def test_scopes_do_not_share_archives(self):
        with self.sources.archive_scope():
            self.assertEqual(M.archive_class(self.sources, self.cls), b'one')
        self.write(b'new')
        self.sources.archive_records['input']['digest'] = M.S.digest(self.jar)
        with self.sources.archive_scope():
            self.assertEqual(M.archive_class(self.sources, self.cls), b'new')
