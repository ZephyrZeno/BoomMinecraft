"""Exercise relocation and data checks independently of the MASM emitter."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'concat_linked', Path(__file__).resolve().parents[1] / 'scripts/original-concat-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    def __init__(self):
        self.base = 0x140000000
        self.raw = bytearray(1024)
        self.frames = [(0x40, 0x50, 0)]
        self.flags = 0x40000040

    def at(self, rva, size):
        return self.raw[rva:rva+size]

    def virtual_section(self, rva, size):
        if 0x40 <= rva < rva + size <= 0x100:
            return dict(flags=0x60000020)
        if 0x100 <= rva < rva + size <= len(self.raw):
            return dict(flags=self.flags)
        raise ValueError('Out of range')


class LinkedConcat(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.label = 'boom_batch_call_9_17_186'
        self.contract = dict(abi=1, context_bytes=32, pool_bytes=80,
                             source_layout=dict(class_id=7, value_offset=0, coder_offset=12,
                                                hash_offset=8, hash_is_zero_offset=13))
        self.symbols = {'boom_heap_ptr': 0x380, 'boom_layout7': 0x300, 'boom_java_concat': 0x20}
        self.changes = dict(selected_String_concat_sites={}, selected_concat_data_sha256={})
        self.proof = dict(complete_cached_data_replay=True, original_recipe_and_conversions_replayed=True,
                          sites=[self.label], exports=[self.label + '_pool'], writable_data=False)
        self.parts = [dict(kind='argument', index=0, operation=1),
                      dict(kind='literal', utf16=[0, 0xd83d, 0xde00, 0xd800]),
                      dict(kind='argument', index=1, operation=5)]
        self.bind(self.label, 0x40)

    def bind(self, label, entry, empty=False):
        raw, base = self.image.raw, self.image.base
        args, parts = ([], []) if empty else (['I', 'Ljava/lang/String;'], self.parts)
        site = dict(label=label, plan=dict(parts=parts, arguments=args), opcode=186, diagnostic=None)
        self.changes['selected_String_concat_sites'][label] = site
        self.changes['selected_concat_data_sha256'][label] = 'a' * 64
        pool = 0x118 if empty else 0x150
        self.symbols.update({label: entry, label + '_pool': pool})
        struct.pack_into('<3siBi', raw, entry, b'\x4c\x8d\x05', pool-entry-7, 0xe8, 0x20-entry-12)
        struct.pack_into('<IIIIQQQ8IQ', raw, pool, 0x4a434e43, 1, len(parts), len(args),
                         base+0x100, base+0x380, base+0x300, 0, 12, 8, 13, 1, 0, 32, 0, 0)
        if not empty:
            struct.pack_into('<IIQQ', raw, 0x100, 1, 0, 0, 0)
            struct.pack_into('<IIQQ', raw, 0x118, 0, 0, base+0x148, 4)
            struct.pack_into('<IIQQ', raw, 0x130, 5, 1, 0, 0)
            struct.pack_into('<4H', raw, 0x148, 0, 0xd83d, 0xde00, 0xd800)

    def verify(self):
        return M.verify(self.image, self.symbols, self.proof, self.changes, self.contract)

    def test_utf16_units_and_signed_relative_calls(self):
        self.assertEqual(self.verify(), dict(sites=1, parts=3, utf16_units=4))

    def test_empty_recipe_has_a_zero_sentinel(self):
        self.image = Image()
        self.bind(self.label, 0x40, empty=True)
        self.assertEqual(self.verify()['parts'], 0)
        self.image.raw[0x110] = 1
        self.assertRaisesRegex(ValueError, 'sentinel', self.verify)

    def test_every_header_field_and_row_is_checked(self):
        for offset in range(0x100, 0x1a0):
            with self.subTest(offset=offset):
                self.image.raw[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.image.raw[offset] ^= 1

    def test_rejects_wrong_runtime_and_pool_targets(self):
        for offset in (0x40, 0x43, 0x47, 0x48):
            with self.subTest(offset=offset):
                self.image.raw[offset] ^= 1
                self.assertRaisesRegex(ValueError, 'thunk', self.verify)
                self.image.raw[offset] ^= 1

    def test_needs_read_only_data_and_unique_function_extent(self):
        for flags in (0x80000000, 0x20000000):
            self.image.flags = flags
            self.assertRaises(ValueError, self.verify)
        self.image.flags = 0x40000040
        frame, = self.image.frames
        for frames in ([], [frame, frame], [(0x40, 0x47, 0)]):
            self.image.frames = frames
            self.assertRaises(ValueError, self.verify)

    def test_shared_pool_between_distinct_thunks_is_rejected(self):
        label = 'boom_batch_call_9_18_186'
        self.bind(label, 0x60)
        self.image.frames.append((0x60, 0x70, 0))
        self.proof['exports'].append(label + '_pool')
        self.proof['sites'].append(label)
        self.assertRaisesRegex(ValueError, 'Overlapping', self.verify)

    def test_source_projection_is_required(self):
        previous = deepcopy(self.proof)
        for change in (dict(complete_cached_data_replay=False), dict(original_recipe_and_conversions_replayed=False),
                       dict(writable_data=True), dict(sites=[]), dict(exports=[])):
            self.proof = dict(previous, **change)
            self.assertRaises(ValueError, self.verify)
        self.proof = previous
        self.parts[2]['index'] = 0
        self.assertRaises(ValueError, self.verify)
