"""Byte-level tests for the generated Class pool append used by the launch compiler."""
from copy import deepcopy
import hashlib
import struct
import unittest

from management_library import load
from normal_constant_pool_source import fixture


T = load('normal-lambda-constant-pool-tail')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def base(entries=1):
    meta = T._layout(1, entries, 1)
    payload = (struct.pack('<6I', 0, entries, 1, 0, 1, 0)
               + bytes([255]) * (entries * 8)).ljust(meta['raw_section_offset'], b'\0') + b'x'
    meta['readonly_section_sha256'] = sha(payload)
    return T.CP.rom_coff(payload, meta), meta


def pool(cid, extra=()):
    data, _ = fixture(extra)
    name = f'Generated{cid:06d}'
    assert len(name) == len('CPParserFixture')
    parsed = T.CP.parse_class_pool(data.replace(b'CPParserFixture', name.encode()))
    return cid, parsed, {name: cid, 'java/lang/Object': 0}


class ConstantPoolAppend(unittest.TestCase):
    def setUp(self):
        self.old, self.meta = base()
        self.pools = [pool(1, [(5, 7), (6, 0x7ff8000000000001)]), pool(2)]
        self.tail, self.recipe = T._encode(self.meta, self.pools)

    def result(self):
        return T.object_parts(self.old, self.meta, self.tail, self.recipe)

    def test_assembled_bytes_preserve_owner_ids_holes_and_raw_offsets(self):
        parts, meta = self.result()
        obj = b''.join(parts)
        payload = obj[64:64 + meta['readonly_section_bytes']]
        self.assertEqual(obj, T.CP.rom_coff(payload, meta))
        self.assertEqual(meta['type_capacity'], 3)
        self.assertEqual(meta['derived_class_pools'], 2)
        self.assertEqual(payload[:24], self.old[64:88])
        at = meta['entry_section_offset']
        self.assertEqual(payload[at:at + 8], self.old[88:96])
        raw = payload[meta['raw_section_offset']:]
        self.assertEqual(raw, b'x' + b''.join(p['raw'] for _, p, _ in self.pools))
        index, begin = 1, 1
        for cid, parsed, _ in self.pools:
            self.assertEqual(struct.unpack_from('<6I', payload, cid * 24),
                             (index, len(parsed['entries']), 1, begin, len(parsed['raw']), 0))
            for i, (_, offset, _, _) in enumerate(parsed['entries']):
                self.assertEqual(struct.unpack_from('<II', payload, at + index * 8),
                                 (0xffffffff if offset < 0 else begin + offset,
                                  {2: cid, 4: 0}.get(i, 0xffffffff)))
                index += 1
            begin += len(parsed['raw'])
        self.assertEqual(index, meta['constant_pool_entries'])

    def test_parent_and_tail_sections_are_views(self):
        parts, _ = self.result()
        self.assertEqual([len(p) for p in parts if isinstance(p, memoryview) and p.obj is self.old],
                         [24, 8, 1])
        self.assertEqual(sum(len(p) for p in parts if isinstance(p, memoryview) and p.obj is self.tail),
                         len(self.tail))

    def test_two_appends_equal_one_even_when_alignment_changes(self):
        for count in (1, 2):
            old, meta = base(count)
            pieces, m = T.object_parts(old, meta, *T._encode(meta, self.pools))
            for p in self.pools:
                parts, meta = T.object_parts(old, meta, *T._encode(meta, [p]))
                old = b''.join(parts)
            self.assertEqual(m, meta)
            self.assertEqual(b''.join(pieces), old)

    def test_wrong_parent_header_payload_and_footer(self):
        original = self.old
        for index in (0, 16, 64, len(original) - 1):
            self.old = original[:index] + bytes([original[index] ^ 1]) + original[index + 1:]
            self.assertRaises(ValueError, self.result)

    def test_changed_directory_or_length_even_with_new_digest(self):
        original = self.tail
        for tail in (b'', original[1:], original + b'!', bytes(24) + original[24:]):
            self.tail = tail
            self.recipe['sha256'] = sha(tail)
            self.assertRaises(ValueError, self.result)

    def test_tail_byte_change(self):
        self.tail = self.tail[:-1] + bytes([self.tail[-1] ^ 1])
        self.assertRaises(ValueError, self.result)

    def test_row_and_source_mismatch(self):
        for field in ('owner', 'start', 'entries', 'raw_offset', 'raw_size'):
            recipe = deepcopy(self.recipe)
            recipe['appended'][1][field] += 1
            self.assertRaises(ValueError, T.object_parts, self.old, self.meta, self.tail, recipe)
        self.recipe['previous']['derived_class_pools'] = 123
        self.assertRaises(ValueError, self.result)

    def test_no_gaps_or_cross_callback_class_binding(self):
        for records in ([], [pool(2)], [pool(1), pool(1)]):
            self.assertRaises(ValueError, T._encode, self.meta, records)
        for change in ({'Generated000001': 2}, {'unreferenced': 0}, {'java/lang/Object': 1},
                       {'java/lang/Object': False}):
            cid, parsed, symbols = pool(1)
            symbols.update(change)
            self.assertRaises(ValueError, T._encode, self.meta, [(cid, parsed, symbols)])

    def test_reject_out_of_range_and_misaligned_sections(self):
        for value in (-1, True, 2**32):
            self.assertRaises(ValueError, T._layout, 1, value, 0)
        self.assertRaises(ValueError, T._layout, 1, 1, 2**31)
        self.meta['entry_section_offset'] += 1
        self.assertRaises(ValueError, T._encode, self.meta, self.pools)

    def test_reject_mutable_chunk_aliases(self):
        payload = self.old[64:64 + self.meta['readonly_section_bytes']]
        for chunk in (bytearray(payload), memoryview(bytearray(payload)).toreadonly()):
            self.assertRaises(ValueError, T.CP.rom_coff_parts, [chunk], self.meta)
