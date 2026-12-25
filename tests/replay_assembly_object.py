"""Rebuild an earlier two-pass MASM result while retaining one link input."""
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from compact_assembly_pair import SOURCE
from management_library import load
from stream_assembly_pair import replay_sample


LINK = load('replay-assembly-object')
B = LINK.STREAM


class RebuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(B.PAIR, 'ROOT', self.root))
        self.folder = self.root / 'longer-rebuild-path'
        self.options = dict(reserve_bytes=0, object_budget=4096)
        self.calls = 0
        self.change = set()

        def assemble(tool, data, output, log, timeout):
            self.calls += 1
            raw = replay_sample(os.fsencode(output), self.calls)
            if self.calls in self.change:
                raw = raw[:100] + b'edit' + raw[104:]
            output.write_bytes(raw)

        self.enterContext(patch.object(B, '_run', assemble))
        _, self.prior = B.build(__file__, self.root / 'first', SOURCE, replay=True,
                                expected_sha256=sha256(SOURCE).hexdigest(), **self.options)

    def replay(self, **changes):
        return LINK.rebuild(__file__, self.folder, SOURCE, dict(self.prior, **changes),
                            **self.options)

    def test_publishes_one_verified_object(self):
        result = self.replay()
        self.assertEqual(self.calls, 4)
        self.assertEqual(self.prior['replay_sha256'], result['pair']['replay_sha256'])
        self.assertNotEqual(self.prior['normalized_sha256'], result['pair']['normalized_sha256'])
        obj = self.folder / 'actual.obj'
        self.assertEqual(list(self.folder.iterdir()), [obj])
        self.assertEqual(obj.stat().st_nlink, 1)
        self.assertEqual(result['object'], dict(name=obj.name, size=obj.stat().st_size,
                                                sha256=sha256(obj.read_bytes()).hexdigest()))

    def test_prior_must_be_paired(self):
        with self.assertRaisesRegex(ValueError, 'verified pair'):
            self.replay(paired_sha256='0' * 64)
        self.assertFalse(self.folder.exists())

    def test_prior_must_have_two_object_digests(self):
        with self.assertRaisesRegex(ValueError, 'verified pair'):
            self.replay(object_sha256=self.prior['object_sha256'][:1])

    def test_missing_replay_digest(self):
        del self.prior['replay_sha256']
        with self.assertRaisesRegex(ValueError, 'verified pair'):
            self.replay()

    def test_source_and_tool_pinned(self):
        for name in ('projected_sha256', 'assembler_sha256'):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Changed'):
                self.replay(**{name: 'e' * 64})
        self.assertEqual(self.calls, 2)

    def test_fresh_pair_can_agree_but_disagree_with_prior(self):
        self.change = {3, 4}
        with self.assertRaisesRegex(ValueError, 'Object replay differs'):
            self.replay()
        self.assertEqual(self.calls, 4)
        self.assertFalse(list(self.folder.iterdir()))

    def test_disagreeing_second_build_rejected(self):
        self.change = {4}
        with self.assertRaisesRegex(ValueError, 'Independent assembly differs'):
            self.replay()
        self.assertFalse(list(self.folder.iterdir()))

    def test_lost_space_before_publication(self):
        build = B.build

        def run(*args, **kwargs):
            result = build(*args, **kwargs)
            stat = LINK.shutil.disk_usage(self.root)
            self.enterContext(patch.object(LINK.shutil, 'disk_usage', return_value=stat._replace(free=0)))
            return result

        with patch.object(B, 'build', run), self.assertRaisesRegex(ValueError, 'publish'):
            self.replay()
        self.assertFalse(list(self.folder.iterdir()))

    def test_existing_output_not_replaced(self):
        self.folder.mkdir()
        dest = self.folder / 'actual.obj'
        dest.write_bytes(b'other')
        with self.assertRaisesRegex(ValueError, 'new output'):
            self.replay()
        self.assertEqual(dest.read_bytes(), b'other')
        self.assertEqual(self.calls, 2)

    def test_no_partial_publish(self):
        with patch.object(LINK.os, 'link', side_effect=OSError('interrupted')):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                self.replay()
        self.assertFalse(list(self.folder.iterdir()))
