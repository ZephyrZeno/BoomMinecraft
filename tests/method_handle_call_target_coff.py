"""Full object-level coverage of ready, pending and absent raw Java targets."""
import struct
import unittest

from management_library import load

C = load('method-handle-call-target-coff')


class Directory:
    def __init__(self):
        self.public = {C.POOL: (C.POOL, 0, 3, 0, 2), C.ROWS: (C.ROWS, 128, 3, 0, 2)}
        self.sections = {3: dict(name='.rdata', id=3, flags=0x40400040, size=224, nrel=5)}
        self.data = bytearray(struct.pack('<4I5Q8I5Q', 0x5443484d, 1, 128, 3, 133, 236, 0, 0, 0,
                                         11, 9, 32, 144, 1, 1, 1, 0, 0, 0, 0, 0, 0))
        for uid, state in ((2, 0), (5, 1), (10, 2)):
            self.data.extend(struct.pack('<4I2Q', uid, 4, 1, state, 0, 0))
        self.targets = [(32, 1, 8, ('boom_normal_method_pool', 0, 0, 0, 2)),
                        (40, 1, 8, ('boom_mhn_method_pool', 0, 0, 0, 2)),
                        (48, 1, 8, self.public[C.ROWS]),
                        (176, 1, 8, ('boom_m5', 0, 0, 0, 2)),
                        (216, 1, 8, ('boom_m10', 0, 0, 0, 2))]

    def bytes(self, section, offset, size):
        return self.data[offset:offset + size]

    def relocations(self, section):
        return iter(self.targets)


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.obj = Directory()
        self.model = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
                          row_bytes=32, source_epoch=133, namespace_token=236,
                          original_method_capacity=11, original_Class_count=9,
                          row_counts=dict(ready=1, pending=1, gap=1),
                          rows=[[2, 4, 1, 0, None, None], [5, 4, 1, 1, 'boom_m5', None],
                                [10, 4, 1, 2, None, 'boom_m10']])

    def test_valid_directory(self):
        self.assertEqual(C.verify(self.obj, self.model),
                         dict(rows=3, relocations=5, ready=1, pending=1, gap=1))

    def test_every_byte_including_all_addends(self):
        for pos in range(len(self.obj.data)):
            self.obj.data[pos] ^= 1
            self.assertRaises(ValueError, C.verify, self.obj, self.model)
            self.obj.data[pos] ^= 1

    def test_missing_extra_and_reordered_relocations(self):
        rows = self.obj.targets
        for changed in (rows[:-1], rows + rows[-1:], rows[::-1], rows[:3] + rows[4:]):
            self.obj.targets = changed
            self.assertRaises(ValueError, C.verify, self.obj, self.model)

    def test_state_specific_relocation_slot_width_and_target(self):
        off, kind, width, sym = self.obj.targets[-1]
        for change in ((off - 8, kind, width, sym), (off, 4, 4, sym),
                       (off, kind, width, ('boom_m5', 0, 0, 0, 2)),
                       (off, kind, width, ('boom_m10', 0, 3, 0, 2))):
            self.obj.targets[-1] = change
            self.assertRaises(ValueError, C.verify, self.obj, self.model)

    def test_wrong_permissions_or_export(self):
        for flags in (0x80000000, 0xc0000000, 0x60000000):
            self.obj.sections[3]['flags'] = flags
            self.assertRaises(ValueError, C.verify, self.obj, self.model)
        self.obj.sections[3]['flags'] = 0x40000000
        self.obj.public.pop(C.ROWS)
        self.assertRaises(ValueError, C.verify, self.obj, self.model)

    def test_model_must_bind_state_to_own_uid(self):
        self.model['rows'][0][4] = 'boom_m2'
        self.assertRaises(ValueError, C.verify, self.obj, self.model)
