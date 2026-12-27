"""Checks for the manifest-bearing native entry produced by MSVC LINK."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import tempfile
import unittest

SPEC = spec_from_file_location('entry_map', Path(__file__).resolve().parents[1]
                               / 'scripts' / 'native-entry-map.py')
ENTRY = module_from_spec(SPEC)
SPEC.loader.exec_module(ENTRY)


class EntryMap(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.exe = Path(self.folder.name) / 'entry.exe'
        self.index = self.exe.with_suffix('.map')
        self.record = b' 0001:00000060 $R000000 0000000140001060 -\n'
        self.index.write_bytes(b' 0001:00000000 other 0000000140001000 -\n' + self.record)
        data = bytearray(0x400)
        data[:2] = b'MZ'
        struct.pack_into('<I', data, 60, 0x80)
        struct.pack_into('<4sHH12xH2x', data, 0x80, b'PE\0\0', 0x8664, 1, 240)
        struct.pack_into('<H', data, 0x98, 0x20b)
        struct.pack_into('<Q', data, 0x98 + 24, 0x140000000)
        struct.pack_into('<I', data, 0x98 + 108, 16)
        struct.pack_into('<II', data, 0x98 + 128, 0x1000, 0x100)
        struct.pack_into('<8s4I', data, 0x188, b'.rsrc', 0x100, 0x1000, 0x200, 0x200)
        for at, key, target in [(0, 24, 0x80000018), (24, 1, 0x80000030), (48, 1033, 72)]:
            struct.pack_into('<HHII', data, 0x200 + at + 12, 0, 1, key, target)
        struct.pack_into('<II', data, 0x200 + 72, 0x1060, 32)
        self.exe.write_bytes(data)

    def test_entry_map_tail_matches_manifest_in_pe(self):
        report = ENTRY.verify_resource_tail(self.exe, self.index)
        self.assertEqual(report, dict(verified=True, section=1,
                                      manifest_RVA=0x1060, manifest_bytes=32))

    def test_entry_map_valid_line_in_truncated_index(self):
        for raw in (b'', self.index.read_bytes().splitlines(keepends=True)[0],
                    self.record[:-1], self.record + b'\n'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.index.write_bytes(raw)
                ENTRY.verify_resource_tail(self.exe, self.index)

    def test_entry_map_shifted_symbol(self):
        for old, new in [(b'0001:', b'0002:'), (b'60 ', b'61 '), (b'1400', b'1500'),
                         (b'$R000000', b'$R000001'), (b' -', b' f')]:
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                self.index.write_bytes(self.record.replace(old, new, 1))
                ENTRY.verify_resource_tail(self.exe, self.index)

    def test_entry_map_invalid_resource_tree(self):
        valid = self.exe.read_bytes()
        for at, value in [(0x200 + 16, 6), (0x200 + 20, 0x80000100),
                          (0x200 + 68, 0x80000048), (0x200 + 76, 0x200),
                          (0x98 + 128, 0x2000), (0x188 + 20, 0x1000)]:
            with self.subTest(at=at), self.assertRaises(ValueError):
                changed = bytearray(valid)
                struct.pack_into('<I', changed, at, value)
                self.exe.write_bytes(changed)
                ENTRY.verify_resource_tail(self.exe, self.index)

    def test_entry_map_rejects_short_exe(self):
        data = self.exe.read_bytes()
        for length in (0, 0x90, 0x180, 0x210, 0x3ff):
            with self.subTest(length=length), self.assertRaises(ValueError):
                self.exe.write_bytes(data[:length])
                ENTRY.verify_resource_tail(self.exe, self.index)

    def test_entry_map_peak_counts_extended_exe_and_larger_map(self):
        parent = dict(verified=True, EXE=dict(digest=dict(size=500)),
                      map_projection=dict(verified=True, original_bytes=200,
                                          index_bytes=150, index_sha256='abc'),
                      current_link_map=dict(digest=dict(size=150, sha256='abc')))
        self.assertEqual(ENTRY.required_space(parent, 7), 1207)
        parent['map_projection']['original_bytes'] = 100
        self.assertEqual(ENTRY.required_space(parent, 7), 1157)
        with self.assertRaises(ValueError):
            ENTRY.required_space(parent, -1)
        parent['current_link_map']['digest']['sha256'] = 'stale'
        with self.assertRaises(ValueError):
            ENTRY.required_space(parent)
