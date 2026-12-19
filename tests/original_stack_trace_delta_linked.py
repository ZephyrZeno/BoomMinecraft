"""Linked Java stack trace batch tests with independent image bases and relocated rows."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack, pack_into
import unittest


spec = spec_from_file_location('linked_ste', Path(__file__).resolve().parents[1] /
                               'scripts/original-stack-trace-delta-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def original(uid, name='read', filename='Code.java'):
    return dict(uid=uid, class_id=4, flags=1, code_length=8, method_name=name, file_name=filename,
                lines=[dict(pc=0, line=12), dict(pc=7, line=15)])


class Image:
    def __init__(self, base, start, records):
        self.base = base
        self.data = bytearray(4096)
        self.symbols = {M.POOL: start, 'boom_trace_pool': 16}
        self.flags = 0x40000040
        self.rows = start + 96
        pack_into('<4I10Q', self.data, start, 0x50455453, 1, len(records), 128,
                  base + 8, base + 16, base + 24, base + 32, base + 40,
                  base + self.rows, base + 48, base + 56, 0, 0)
        for index, frame in enumerate(records):
            uid = frame['uid']
            trace = start + 512 + index * 224
            self.symbols[f'boom_trace_method{uid}'] = trace
            pack_into('<IIQIIQ', self.data, trace, uid, 1, base + 60, 8, 4, 0)
            name = frame['method_name'].encode('utf-16le')
            filename = (frame['file_name'] or '').encode('utf-16le')
            lines = b''.join(pack('<II', line['pc'], line['line']) for line in frame['lines'])
            self.data[trace+32:trace+32+len(name)] = name
            self.data[trace+96:trace+96+len(filename)] = filename
            self.data[trace+160:trace+160+len(lines)] = lines
            pack_into('<4I4Q4I', self.data, self.rows + index * 64, uid, 4, 1, 8, base + trace,
                      base + trace + 32, base + trace + 160 if lines else 0,
                      base + trace + 96 if frame['file_name'] is not None else 0,
                      len(name) // 2, len(filename) // 2, len(frame['lines']), 0)

    def at(self, rva, size):
        return self.data[rva:rva+size]

    def virtual_section(self, rva, size):
        return dict(flags=self.flags)


class LinkedFrameDelta(unittest.TestCase):
    def setUp(self):
        self.records = [original(12, 'open\U0001f680', None), original(42, filename='')]
        self.before = Image(0x140000000, 128, [original(4), original(31)])
        self.after = Image(0x180000000, 256, [original(4), self.records[0], original(31), self.records[1]])

    def verify(self, added=(42, 12)):
        return M.verify(self.before, self.before.symbols, self.after, self.after.symbols, self.records, added)

    def test_middle_and_end_insertions(self):
        self.assertEqual(self.verify(), dict(verified=True, old_rows=2, STE_rows=4, new_frame_rows=2,
                                             added_UIDs=[12, 42], execution_inferred=False))

    def test_batch_identity(self):
        for ids in [(12,), (12, 42, 99), (42, 42), (12, 31)]:
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                self.verify(ids)

    def test_single_new_method_after_larger_batch(self):
        self.before = self.after
        self.records = [original(5)]
        self.after = Image(0x140000000, 128, [original(4), original(5), original(12, 'open\U0001f680', None),
                                              original(31), original(42, filename='')])
        self.assertEqual(self.verify((5,))['new_frame_rows'], 1)

    def test_duplicate_and_out_of_order_rows(self):
        for uid in [4, 2, 12]:
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                pack_into('<I', self.after.data, self.after.rows + 128, uid)
                self.verify()

    def test_wrong_directory_header(self):
        for offset in [0, 4, 8, 12, 24, 56, 80]:
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.after.data[256 + offset] ^= 1
                try:
                    self.verify()
                finally:
                    self.after.data[256 + offset] ^= 1

    def test_wrong_trace_pointer(self):
        self.after.symbols['boom_trace_method12'] += 32
        with self.assertRaises(ValueError):
            self.verify()

    def test_changed_java_frame_and_payload(self):
        trace = self.after.symbols['boom_trace_method12']
        for offset in [0, 4, 16, 20, 24, 32, 160, 172]:
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.after.data[trace + offset] ^= 1
                try:
                    self.verify()
                finally:
                    self.after.data[trace + offset] ^= 1

    def test_retained_source_file_changes(self):
        self.after.data[self.after.symbols['boom_trace_method31'] + 96] ^= 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_invalid_line_offset(self):
        self.records[0]['lines'][1]['pc'] = 8
        with self.assertRaises(ValueError):
            self.verify()

    def test_writable_directory(self):
        self.after.flags |= 0x80000000
        with self.assertRaises(ValueError):
            self.verify()

    def test_truncated_file(self):
        self.after.data = self.after.data[:self.after.rows + 128]
        with self.assertRaises(ValueError):
            self.verify()
