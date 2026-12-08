"""Decode the read-only post-Main report; never manufacture VM load facts."""
import struct
import unittest


def require(value, message):
    if not value:
        raise ValueError(message)


def decode(raw, *, source_epoch):
    require(len(raw) == 192, 'Complete native report required')
    require(struct.unpack_from('<4I', raw) == (0x4644534e, 1, 192, 1), 'Original-entry observer ABI required')
    require(raw[16:48] == raw[48:80], 'Read-only observer changed the original Context')
    require(raw[152:] == bytes(40), 'Reserved report bytes must remain zero')
    require(0 < source_epoch < 2**64 and struct.unpack_from('<Q', raw, 136)[0] == source_epoch,
            'Current source epoch required')
    require(struct.unpack_from('<3I', raw, 124) == (116049, 53590, 3), 'Current type/name/loader domain required')
    kind, pc, uid, depth, pending, opaque = struct.unpack_from('<4I2Q', raw, 16)
    rows = []
    for i, cid in enumerate([116048, 5222, 4761, 4770]):
        entry, phase = struct.unpack_from('<2I', raw, 88 + 8*i)
        require(phase in (0, 1, 2, 3), 'Unknown native definition phase')
        require(entry in (0, cid+1), 'Loaded entry names another Class')
        require(phase != 2 or entry == cid+1, 'Committed definition lacks its actual entry')
        rows.append(dict(class_id=cid, loaded_entry=entry, definition_phase=phase))
    mirror, = struct.unpack_from('<Q', raw, 80)
    require(rows[0]['definition_phase'] != 2 or mirror != 0, 'Committed definition lacks its actual Class mirror')
    return dict(verified=True, original_Context=dict(kind=kind, PC=pc, UID=uid, depth=depth, pending=pending, opaque=opaque),
                observer_Context_unchanged=True, generated_Class_mirror=mirror, rows=rows,
                generated_Class_committed=rows[0]['definition_phase'] == 2,
                generated_clinit_state=struct.unpack_from('<I', raw, 120)[0],
                original_Main_return=struct.unpack_from('<Q', raw, 144)[0], Source_epoch=source_epoch,
                executable_policy4_inferred=False, full_game_ready=False)


class NativeReportTests(unittest.TestCase):
    def report(self, committed=True):
        raw = bytearray(192)
        struct.pack_into('<4I', raw, 0, 0x4644534e, 1, 192, 1)
        context = struct.pack('<4I2Q', 20, 122, 50646, 0, 0, 0)
        raw[16:48] = raw[48:80] = context
        struct.pack_into('<Q', raw, 80, 0x100000 if committed else 0)
        for i, cid in enumerate([116048, 5222, 4761, 4770]):
            yes = committed or i != 0
            struct.pack_into('<2I', raw, 88 + 8*i, cid+1 if yes else 0, 2 if yes else 0)
        struct.pack_into('<3I', raw, 124, 116049, 53590, 3)
        struct.pack_into('<Q', raw, 136, 789)
        return raw

    def test_real_committed_rows_do_not_imply_execution_or_game_success(self):
        result = decode(self.report(), source_epoch=789)
        self.assertTrue(result['generated_Class_committed'])
        self.assertFalse(result['executable_policy4_inferred'])
        self.assertFalse(result['full_game_ready'])

    def test_unchanged_old_stop_is_valid_observation_not_progress(self):
        result = decode(self.report(False), source_epoch=789)
        self.assertFalse(result['generated_Class_committed'])
        self.assertEqual(result['original_Context']['UID'], 50646)

    def test_allocated_mirror_without_commit_is_not_definition_success(self):
        raw = self.report(False)
        struct.pack_into('<Q', raw, 80, 0x100000)
        result = decode(raw, source_epoch=789)
        self.assertFalse(result['generated_Class_committed'])
        self.assertNotEqual(result['generated_Class_mirror'], 0)

    def test_truncation_header_and_reserved_bytes_fail(self):
        for offset in [0, 4, 8, 12, 152, 191]:
            raw = self.report(); raw[offset] ^= 1
            with self.assertRaises(ValueError): decode(raw, source_epoch=789)
        with self.assertRaises(ValueError): decode(self.report()[:-1], source_epoch=789)

    def test_context_mutation_and_stale_epoch_fail(self):
        raw = self.report(); raw[48] ^= 1
        with self.assertRaises(ValueError): decode(raw, source_epoch=789)
        with self.assertRaises(ValueError): decode(self.report(), source_epoch=788)

    def test_wrong_domain_or_wrong_Class_entry_fail(self):
        for offset, value in [(88, 116048), (96, 5222), (124, 116048), (128, 53589), (132, 4)]:
            raw = self.report(); struct.pack_into('<I', raw, offset, value)
            with self.assertRaises(ValueError): decode(raw, source_epoch=789)

    def test_incomplete_or_unknown_commit_report_fails(self):
        for offset, value in [(88, 0), (80, 0), (92, 99)]:
            raw = self.report(); struct.pack_into('<I', raw, offset, value)
            with self.assertRaises(ValueError): decode(raw, source_epoch=789)


if __name__ == '__main__':
    unittest.main()
