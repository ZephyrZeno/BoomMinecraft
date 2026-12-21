"""Separate object creation, bounded scratch and reproducible ML64 inputs."""
import hashlib
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from management_library import load


B = load('compact-assembly-pair')
SOURCE = b'option casemap:none\n.code\nPUBLIC entry\nentry PROC\n ret\nentry ENDP\nEND\n'


def sample(timestamp, opcode=0xc3):
    # A single executable section, one byte, one symbol and an empty string table.
    return (struct.pack('<HHIIIHH', 0x8664, 1, timestamp, 61, 1, 0, 0) +
            struct.pack('<8s6I2HI', b'.text', 0, 0, 1, 60, 0, 0, 0, 0, 0x60000020) +
            bytes([opcode]) + struct.pack('<8sIhHBBI', b'entry', 0, 1, 0x20, 2, 0, 4))


class PairTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.folder = self.root / 'new'
        setting = patch.object(B, 'ROOT', self.root)
        setting.start()
        self.addCleanup(setting.stop)
        self.options = dict(expected_sha256=hashlib.sha256(SOURCE).hexdigest(),
                            object_budget=1 << 16, reserve_bytes=0)

    def run_pair(self, second=0xc3):
        calls = []

        def assemble(tool, source, obj, log):
            self.assertEqual(source.read_bytes(), SOURCE)
            self.assertFalse(obj.exists())
            calls.append(obj)
            obj.write_bytes(sample(len(calls), second if len(calls) == 2 else 0xc3))

        with patch.object(B, '_run', assemble):
            result = B.build(Path(__file__), self.folder, SOURCE, **self.options)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])
        self.assertFalse(calls[0].parent.exists())
        return result

    def test_timestamp_only_and_no_source_copy(self):
        result = self.run_pair()
        self.assertEqual(result['normalized_sha256'], result['paired_sha256'])
        self.assertNotEqual(result['objects'][0]['sha256'], result['objects'][1]['sha256'])
        self.assertFalse(os.path.samefile(self.folder / 'actual.obj', self.folder / 'canonical.obj'))
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ['actual.obj', 'canonical.obj'])

    def test_changed_machine_code(self):
        self.assertRaises(ValueError, self.run_pair, 0x90)

    def test_incomplete_or_malformed_input(self):
        path = self.root / 'bad.obj'
        for raw in [b'', bytes(20), sample(1)[:-1], sample(1) + b'X']:
            path.write_bytes(raw)
            self.assertRaises(ValueError, B._normalized, path)

    def test_no_overwrite_or_stale_projected_source(self):
        self.assertRaises(ValueError, B.build, __file__, self.folder, SOURCE + b'\n', **self.options)
        self.assertFalse(self.folder.exists())
        self.folder.mkdir()
        self.assertRaises(ValueError, B.build, __file__, self.folder, SOURCE, **self.options)
        self.assertRaises(ValueError, B.build, __file__, self.root.parent / 'outside', SOURCE, **self.options)

    def test_insufficient_space_before_writing(self):
        self.options['reserve_bytes'] = 1 << 62
        self.assertRaises(ValueError, B.build, __file__, self.folder, SOURCE, **self.options)
        self.assertFalse(self.folder.exists())

    def test_failure_only_cleans_private_input(self):
        sentinel = self.root / 'keep.asm'
        sentinel.write_bytes(SOURCE)
        with patch.object(B, '_run', side_effect=RuntimeError('failed')):
            self.assertRaises(RuntimeError, B.build, __file__, self.folder, SOURCE, **self.options)
        self.assertEqual(sentinel.read_bytes(), SOURCE)
        self.assertEqual(list(self.folder.iterdir()), [])

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('BOOM_TEST_ML64'), 'Requires ML64')
    def test_real_ml64(self):
        proof = B.build(os.environ['BOOM_TEST_ML64'], self.folder, SOURCE, **self.options)
        self.assertEqual(proof['normalized_sha256'], proof['paired_sha256'])
        self.assertEqual(len(proof['objects']), 2)
        self.assertFalse(list(self.folder.rglob('*.asm')))
