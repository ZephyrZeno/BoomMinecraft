"""Exercise streamed MASM input and the lifetime of its temporary output."""
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import struct
import unittest
from unittest.mock import patch

from compact_assembly_pair import sample, SOURCE
from management_library import load

B = load('stream-assembly-pair')


def replay_sample(path, stamp=7):
    name = struct.pack('<HHI', len(path) + 7, 0x1101, 0) + path + b'\0'
    compiler = struct.pack('<HH', 7, 0x113c) + b'build'
    used = len(name) + len(compiler)
    cv = struct.pack('<III', 4, 0xf1, used) + name + compiler + bytes(-used % 4)
    tag = b'.debug$S'
    table = 104 + len(cv)
    return (struct.pack('<HHIIIHH', 0x8664, 2, stamp, table, 3, 0, 0)
            + struct.pack('<8sIIIIIIHHI', b'.text', 0, 0, 4, 100, 0, 0, 0, 0, 0x60500020)
            + struct.pack('<8sIIIIIIHHI', tag, 0, 0, len(cv), 104, 0, 0, 0, 0, 0x42100040)
            + b'code' + cv + struct.pack('<8sIhHBB', b'entry', 0, 1, 0, 2, 0)
            + struct.pack('<8sIhHBB', tag, 0, 2, 0, 3, 1)
            + struct.pack('<I14xI', len(cv), 4))


class StreamTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.root / 'pair'
        self.enterContext(patch.object(B.PAIR, 'ROOT', self.root))
        self.options = dict(expected_sha256=sha256(SOURCE).hexdigest(),
                            object_budget=4096, reserve_bytes=0)

    def build(self, **changes):
        return B.build(__file__, self.folder, SOURCE, **{**self.options, **changes})

    def stub(self, *objects):
        iterator = iter(objects)

        def run(tool, data, output, log, timeout):
            self.assertEqual(data, SOURCE)
            self.assertEqual(list(output.parent.iterdir()), [])
            output.write_bytes(next(iterator))

        self.enterContext(patch.object(B, '_run', run))

    def test_separate_outputs_and_cleanup(self):
        self.stub(sample(1), sample(2))
        pair, proof = self.build()
        self.assertEqual(pair, (sample(1), sample(2)))
        self.assertEqual(proof['normalized_sha256'], proof['paired_sha256'])
        self.assertNotEqual(*proof['object_sha256'])
        self.assertFalse(list(self.folder.iterdir()))

    @staticmethod
    def disconnect():
        error = BrokenPipeError('disconnected')
        error.winerror = 109
        return error

    def test_disconnect_discards_partial_object_and_rechecks_both_outputs(self):
        runs = []

        def assemble(tool, data, output, log, remaining):
            self.assertFalse(output.exists())
            self.assertEqual(data, SOURCE)
            runs.append((log.name, remaining))
            if len(runs) == 1:
                output.write_bytes(b'partial')
                raise self.disconnect()
            output.write_bytes(sample(len(runs)))

        with patch.object(B, '_run_pipe', assemble):
            pair, _ = self.build(timeout=10)
        self.assertEqual(pair, (sample(2), sample(3)))
        self.assertEqual([Path(name).name for name, _ in runs], ['actual.log', 'actual.log', 'canonical.log'])
        self.assertTrue(0 < runs[1][1] <= runs[0][1])
        self.assertIn(b'109', (self.folder / 'actual.log').read_bytes())
        self.assertFalse(list(self.folder.rglob('*.obj')))

    def test_repeated_disconnect_is_fatal(self):
        with patch.object(B, '_run_pipe', side_effect=self.disconnect()) as run:
            self.assertRaises(BrokenPipeError, self.build)
        self.assertEqual(run.call_count, 2)

    def test_no_retry_for_other_errors(self):
        for index, error in enumerate([BrokenPipeError('other'), OSError('spawn'), RuntimeError('assembly')]):
            with self.subTest(index=index), patch.object(B, '_run_pipe', side_effect=error) as run:
                self.folder = self.root / str(index)
                self.assertRaises(type(error), self.build)
                self.assertEqual(run.call_count, 1)

    def test_disconnect_cannot_extend_timeout(self):
        with patch.object(B, '_run_pipe', side_effect=self.disconnect()) as run, \
                patch.object(B.time, 'monotonic', side_effect=[1, 4]):
            self.assertRaises(TimeoutError, B._run, Path(__file__), SOURCE,
                              self.root / 'test.obj', self.root / 'test.log', 2)
        self.assertEqual(run.call_count, 1)

    def test_disconnect_refuses_changed_tool(self):
        with patch.object(B, '_run_pipe', side_effect=self.disconnect()) as run, \
                patch.object(B.PAIR, '_digest', side_effect=['first', 'changed']):
            self.assertRaisesRegex(ValueError, 'changed', B._run, Path(__file__), SOURCE,
                                   self.root / 'test.obj', self.root / 'test.log', 10)
        self.assertEqual(run.call_count, 1)

    def test_instruction_change_is_rejected(self):
        self.stub(sample(1), sample(2, 0x90))
        self.assertRaises(ValueError, self.build)
        self.assertFalse(list(self.folder.iterdir()))

    def test_refuse_unverified_source_and_no_space_before_creating_output(self):
        self.assertRaises(ValueError, self.build, expected_sha256='0' * 64)
        self.assertRaises(ValueError, self.build, reserve_bytes=1 << 62)
        self.assertRaises(ValueError, self.build, timeout=0)
        self.assertFalse(self.folder.exists())

    def test_existing_directory_is_preserved(self):
        self.folder.mkdir()
        (self.folder / 'keep').write_bytes(b'unchanged')
        self.assertRaises(ValueError, self.build)
        self.assertEqual((self.folder / 'keep').read_bytes(), b'unchanged')

    def test_oversized_output_is_released(self):
        self.stub(sample(1))
        self.assertRaises(ValueError, self.build, object_budget=20)
        self.assertFalse(list(self.folder.iterdir()))

    def test_release_output_after_interrupted_second_pass(self):
        self.stub(sample(1))
        self.assertRaises(StopIteration, self.build)
        self.assertFalse(list(self.folder.iterdir()))

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('BOOM_TEST_ML64'), 'Requires ML64')
    def test_real_pipe_crosses_buffer_and_keeps_tail(self):
        count = B.CHUNK // 5 + 15000
        data = SOURCE[:-4] + b' nop\n' * count + b'PUBLIC sentinel\nsentinel LABEL BYTE\nEND\n'
        self.assertGreater(len(data), B.CHUNK)
        pair, receipt = B.build(os.environ['BOOM_TEST_ML64'], self.folder, data,
                                expected_sha256=sha256(data).hexdigest(),
                                reserve_bytes=0, object_budget=B.CHUNK, timeout=30)
        self.assertEqual(receipt['source_bytes'], len(data))
        for blob in pair:
            self.assertIn(b'sentinel', blob)
            self.assertIn(b'\x90' * count, blob)
        self.assertEqual(sorted(x.name for x in self.folder.iterdir()), ['actual.log', 'canonical.log'])

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('BOOM_TEST_ML64'), 'Requires ML64')
    def test_replay_across_real_temporary_paths(self):
        data = (b'option casemap:none\nEXTERN target:PROC\n.code\nPUBLIC entry\n'
                b'entry PROC FRAME\n sub rsp,40\n .allocstack 40\n .endprolog\n'
                b' call target\n add rsp,40\n ret\nentry ENDP\nEND\n')

        def build(folder, source):
            _, receipt = B.build(os.environ['BOOM_TEST_ML64'], self.root / folder, source,
                                 expected_sha256=sha256(source).hexdigest(), reserve_bytes=0,
                                 object_budget=4096, timeout=30, replay=True)
            self.assertEqual(receipt['normalized_sha256'], receipt['paired_sha256'])
            return receipt

        a = build('a', data)
        b = build('a-much-longer-output-path', data)
        self.assertNotEqual(a['normalized_sha256'], b['normalized_sha256'])
        self.assertEqual(a['replay_sha256'], b['replay_sha256'])
        self.assertNotEqual(a['replay_sha256'], build('new', data.replace(b'target', b'callee'))['replay_sha256'])

    def test_replay_preserves_code_debug_and_symbols(self):
        path = b'C:\\tmp\\unit.obj'
        obj = replay_sample(path)
        expected = B.replay_digest(obj, path)
        self.assertEqual(B.replay_digest(replay_sample(b'long/folder/unit.obj'), b'long/folder/unit.obj'), expected)
        self.assertEqual(B.replay_digest(replay_sample(path, stamp=100), path), expected)
        for before, after in [(b'code', b'CODE'), (b'build', b'Build'), (b'entry', b'ENTRY')]:
            self.assertIn(before, obj)
            self.assertNotEqual(B.replay_digest(obj.replace(before, after), path), expected)

    def test_replay_accepts_only_one_zero_for_odd_symbol_alignment(self):
        def aligned(path, pad, odd=True):
            obj = bytearray(replay_sample(path))
            table, = struct.unpack_from('<I', obj, 8)
            if odd:
                obj[104:104] = b'x'
                struct.pack_into('<I', obj, 36, 5)
                struct.pack_into('<I', obj, 80, 105)
                table += 1
            obj[table:table] = pad
            struct.pack_into('<I', obj, 8, table + len(pad))
            return B.replay_digest(obj, path)

        first = aligned(b'unit.obj', b'\0')
        self.assertEqual(first, aligned(b'long/folder/unit.obj', b'\0'))
        for pad, odd in ((b'\0\0', True), (b'\x01', True), (b'\0', False)):
            with self.assertRaisesRegex(ValueError, 'final CodeView'):
                aligned(b'unit.obj', pad, odd)

    def test_replay_rejects_wrong_path_and_corrupt_layout(self):
        path = b'unit.obj'
        obj = replay_sample(path)
        with self.assertRaisesRegex(ValueError, 'path'):
            B.replay_digest(obj, b'UNIT.OBJ')
        for pos in (8, 40, 76, 104, 108, 118, obj.index(b'build') - 2, len(obj) - 22):
            bad = bytearray(obj)
            bad[pos] ^= 1
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                B.replay_digest(bad, path)

    def test_replay_cannot_replace_same_directory_pair_check(self):
        def run(tool, data, output, log, timeout):
            destination = output if log.name == 'actual.log' else output.with_name('different.obj')
            output.write_bytes(replay_sample(os.fsencode(destination)))

        with patch.object(B, '_run', run), self.assertRaisesRegex(ValueError, 'assembly differs'):
            self.build(replay=True)
        self.assertFalse(list(self.folder.rglob('*.obj')))

    @unittest.skipUnless(os.name == 'nt', 'Requires a Windows named pipe')
    def test_creation_error_releases_waiting_writer(self):
        with patch.object(B.subprocess, 'Popen', side_effect=OSError('spawn failed')):
            self.assertRaisesRegex(OSError, 'spawn failed', self.build, timeout=5)
        self.assertFalse(list(self.folder.rglob('*.obj')))
