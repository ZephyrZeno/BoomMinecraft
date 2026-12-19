"""Exercise the startup type capacity check without a game image."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'comparator_link_tests', Path(__file__).resolve().parents[1] / 'scripts/serializable-comparator-linked.py')
LINK = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LINK)


class TypePools(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.buf = bytearray(1024)
        self.symbols = {'boom_java_class_pool': 8, 'boom_runtime_type_map': 24,
                        'boom_mhn_basic_signature_pool': 40, 'boom_hidden_class_pool': 168}
        struct.pack_into('<4I', self.buf, 8, 0x4a434c53, 1, 0, 5)
        struct.pack_into('<4I', self.buf, 24, 0x52545950, 2, 0, 5)
        struct.pack_into('<4I', self.buf, 40, 0x43505342, 1, 128, 5)
        struct.pack_into('<QI', self.buf, 72, self.base + 512, 5)
        struct.pack_into('<4I', self.buf, 168, 0x50434448, 6, 256, 2)
        struct.pack_into('<QQ', self.buf, 192, self.base + 24, self.base + 8)
        struct.pack_into('<I', self.buf, 408, 5)
        self.buf[516] = 1

    def at(self, address, size):
        return self.buf[address:address + size]

    def test_all_capacities_match(self):
        sizes = LINK.type_pools(self, self.symbols, 5, 2)
        self.assertEqual(len(sizes), 5)
        self.assertEqual(set(sizes.values()), {5})

    def test_each_unextended_table_is_rejected(self):
        for pos in (20, 36, 52, 80, 408):
            with self.subTest(offset=pos), self.assertRaisesRegex(ValueError, 'type capacities differ'):
                struct.pack_into('<I', self.buf, pos, 4)
                LINK.type_pools(self, self.symbols, 5, 2)
            struct.pack_into('<I', self.buf, pos, 5)

    def test_wrong_hidden_pool_reference(self):
        struct.pack_into('<Q', self.buf, 192, self.base + 8)
        with self.assertRaises(ValueError):
            LINK.type_pools(self, self.symbols, 5, 2)

    def test_non_reference_sort_rejected(self):
        self.buf[516] = 2
        with self.assertRaises(ValueError):
            LINK.type_pools(self, self.symbols, 5, 2)

    def registry(self):
        self.symbols.update(boom_class_loading_pool=528, boom_class_loading_Source_book=656,
                            boom_class_loading_name_book=688, boom_class_loading_type_rows=752)
        struct.pack_into('<6I3Q', self.buf, 528, 0x4a434c4c, 1, 5, 3, 2, 0, 42, self.base + 8, self.base + 752)
        struct.pack_into('<Q', self.buf, 600, self.base + 656)
        struct.pack_into('<2IQ4I', self.buf, 656, 0x4a434c42, 1, 42, 5, 3, 2, 0)
        struct.pack_into('<3I', self.buf, 688, 0x4a434e4d, 1, 3)
        struct.pack_into('<2Q2I', self.buf, 720, 42, self.base + 528, 5, 2)
        struct.pack_into('<4I', self.buf, 816, 0xffffffff, 0, 4, 0)

    def test_updated_registry_preserves_the_named_directory(self):
        self.registry()
        self.assertEqual(LINK.class_loading(self, self.symbols, 5, 0),
                         dict(types=5, names=3, loaders=2, source_epoch=42))

    def test_registry_uses_the_retained_class_id(self):
        self.registry()
        struct.pack_into('<4I', self.buf, 800, 0xffffffff, 1, 4, 0)
        self.assertEqual(LINK.class_loading(self, self.symbols, 5, 1, type_id=3)['types'], 5)
        for ident in (-1, 4, 5):
            with self.subTest(ident=ident), self.assertRaises(ValueError):
                LINK.class_loading(self, self.symbols, 5, 1, type_id=ident)

    def test_matching_intrinsics_do_not_cover_a_stale_registry(self):
        self.registry()
        struct.pack_into('<I', self.buf, 536, 4)
        LINK.type_pools(self, self.symbols, 5, 2)
        with self.assertRaisesRegex(ValueError, 'Class mirror capacities differ'):
            LINK.class_loading(self, self.symbols, 5, 0)

    def test_registry_pointer_epoch_and_lookup_mutations(self):
        self.registry()
        for pos in (560, 568, 600, 664, 672, 720, 728, 736, 816, 820, 824, 828):
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                self.buf[pos] ^= 1
                LINK.class_loading(self, self.symbols, 5, 0)
            self.buf[pos] ^= 1


class LinkedConstantPool(unittest.TestCase):
    base = 0x140000000

    def at(self, address, size):
        return self.buf[address:address + size]

    def setUp(self):
        from serializable_comparator import contract
        plan = contract()
        plan['host']['class_id'] = plan['interface']['class_id'] = 2
        plan['binding_label'] = 'boom_batch_call_2_61_186'
        plan['marker_interface']['class_id'] = 3
        plan['serialization_constructor'] = dict(class_id=4)
        self.record = dict(contract=plan, type_id=5, object_constructor=dict(class_id=1))
        cp = LINK.CP.parse_class_pool(LINK.M.S.generated_class(plan))
        self.buf = bytearray(4096)
        self.symbols = dict(boom_java_class_pool=8, boom_normal_constant_pool_pool=32,
                            boom_constant_pool_directory=224, boom_constant_pool_entries=400,
                            boom_constant_pool_bytes=1024)
        self.raw = cp['raw']
        struct.pack_into('<4I', self.buf, 8, 0x4a434c53, 1, 0, 6)
        struct.pack_into('<4IQ', self.buf, 32, 0x4e435050, 1, 6, 52 + 7, self.base + 8)
        struct.pack_into('<2Q', self.buf, 64, self.base + 224, self.base + 400)
        struct.pack_into('<2Q', self.buf, 168, self.base + 1024, len(self.raw) + 11)
        struct.pack_into('<6I', self.buf, 224 + 5 * 24, 7, 52, 1, 11, len(self.raw), 0)
        self.buf[1035:1035 + len(self.raw)] = self.raw
        bindings = iter([5, 1, 2, 3, 4])
        for i, (tag, offset, _, _) in enumerate(cp['entries']):
            struct.pack_into('<2I', self.buf, 400 + 8 * (7 + i), 11 + offset if offset >= 0 else 0xffffffff,
                             next(bindings) if tag == 7 else 0xffffffff)

    def test_complete_cp_at_nonzero_offsets(self):
        result = LINK.constant_pool(self, self.symbols, self.record)
        self.assertEqual((result['entries'], result['raw_bytes']), (52, len(self.raw)))
        self.assertEqual(result['classes']['java/lang/invoke/SerializedLambda'], 4)

    def test_retained_pool_and_subsequent_class_must_be_contiguous(self):
        struct.pack_into('<I', self.buf, 20, 7)
        struct.pack_into('<2I', self.buf, 40, 7, 62)
        struct.pack_into('<Q', self.buf, 176, len(self.raw) + 24)
        struct.pack_into('<6I', self.buf, 368, 59, 3, 1, len(self.raw) + 11, 13, 0)
        result = LINK.constant_pool(self, self.symbols, self.record, type_capacity=7)
        self.assertEqual(result['entries'], 52)
        with self.assertRaises(ValueError):
            LINK.constant_pool(self, self.symbols, self.record)
        for pos in (44, 176, 344, 368, 372, 376, 380, 384, 388, 1035):
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                self.buf[pos] ^= 1
                LINK.constant_pool(self, self.symbols, self.record, type_capacity=7)
            self.buf[pos] ^= 1

    def test_reject_old_directory_foreign_data_and_corrupt_cp(self):
        for pos in (20, 40, 44, 48, 64, 72, 168, 176, 344, 348, 352, 356, 360, 364, 456, 476, 1035):
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                self.buf[pos] ^= 1
                LINK.constant_pool(self, self.symbols, self.record)
            self.buf[pos] ^= 1


class LinkedStackFrames(unittest.TestCase):
    base = 0x140000000

    def at(self, address, size):
        return self.buf[address:address + size]

    def setUp(self):
        self.buf = bytearray(2048)
        self.symbols = dict(boom_provider_stack_walk_general_pool=8, boom_stack_walk_frame_metadata=240,
                            boom_mhn_method_pool=304)
        struct.pack_into('<4I', self.buf, 8, 0x53574750, 1, 1, 128)
        struct.pack_into('<Q', self.buf, 152, self.base + 240)
        struct.pack_into('<Q', self.buf, 200, 31)
        struct.pack_into('<Q', self.buf, 216, self.base + 304)
        struct.pack_into('<4I2Q2IQ', self.buf, 240, 0x4d465753, 1, 24, 8, self.base + 640,
                         self.base + 896, 1152, 6, 31)
        struct.pack_into('<3I', self.buf, 304, 0x4d48524d, 1, 512)
        struct.pack_into('<Q', self.buf, 392, self.base + 544)
        struct.pack_into('<2I', self.buf, 512, 6, 8)
        struct.pack_into('<2I', self.buf, 584, 4, 4)
        methods, offset = [], 0
        for i, (access, name, desc) in enumerate(LINK.M.S.METHODS, 4):
            methods.append(dict(id=i, class_id=5, access=access, name=name, descriptor=desc,
                                code_length=i + 5, frame_flags=8))
            struct.pack_into('<4I4H', self.buf, 640 + i * 24, 5, 0, offset, offset + 2 * len(name),
                             len(name), len(desc), i + 5, 8)
            text = (name + desc).encode('utf-16-le')
            self.buf[896 + offset:896 + offset + len(text)] = text
            offset += len(text)
        self.record = dict(type_id=5, methods=methods)

    def test_stack_walk_includes_private_replacement(self):
        self.assertEqual(LINK.stack_walk(self, self.symbols, self.record),
                         dict(first_method=4, count=4, types=6, methods=8))

    def test_private_frame_survives_another_batch(self):
        struct.pack_into('<I', self.buf, 252, 11)
        struct.pack_into('<I', self.buf, 276, 7)
        struct.pack_into('<2I', self.buf, 512, 7, 11)
        added = dict(type_id=6, methods=[dict(class_id=6, id=i) for i in range(8, 11)])
        result = LINK.stack_walk(self, self.symbols, self.record, following=[added])
        self.assertEqual(result, dict(first_method=4, count=4, types=7, methods=11))
        with self.assertRaises(ValueError):
            LINK.stack_walk(self, self.symbols, self.record)
        for pos in (252, 276, 512, 516, 584, 640 + 7 * 24):
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                self.buf[pos] ^= 1
                LINK.stack_walk(self, self.symbols, self.record, following=[added])
            self.buf[pos] ^= 1
        added['methods'][0]['id'] += 1
        with self.assertRaises(ValueError):
            LINK.stack_walk(self, self.symbols, self.record, following=[added])

    def test_reject_inconsistent_frames_and_method_ranges(self):
        for pos in (152, 200, 216, 252, 276, 280, 288, 512, 516, 584, 588, 736, 756, 758, 804, 896):
            with self.subTest(offset=pos), self.assertRaises(ValueError):
                self.buf[pos] ^= 1
                LINK.stack_walk(self, self.symbols, self.record)
            self.buf[pos] ^= 1


if __name__ == '__main__':
    unittest.main()
