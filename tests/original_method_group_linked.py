"""Read linked entries and pending diagnostics from the MethodHandle directory."""
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-method-group-linked.py'
spec = importlib.util.spec_from_file_location('original_method_group_source', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.buf = bytearray(768)
        struct.pack_into('<4I', self.buf, 128, 0x5443484D, 1, 128, 3)
        struct.pack_into('<Q', self.buf, 128 + 48, self.base + 512)
        struct.pack_into('<4I2Q', self.buf, 512, 7, 3, 1, 1, self.base + 40, 0)
        struct.pack_into('<4I2Q', self.buf, 544, 8, 3, 1, 0, 0, 0)
        struct.pack_into('<4I2Q', self.buf, 576, 9, 5, 17, 2, 0, self.base + 64)

    def at(self, offset, size):
        if not 0 <= offset <= len(self.buf) - size:
            raise ValueError('Outside test image')
        return self.buf[offset:offset+size]


class MethodGroup(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.symbols = dict(boom_mhn_call_target_pool=128, boom_m7=40, boom_m9=64)
        self.model = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
                          row_bytes=32, rows=[[7, 3, 1, 1, 'boom_m7', None],
                                              [8, 3, 1, 0, None, None],
                                              [9, 5, 17, 2, None, 'boom_m9']])
        self.selected = {'7': dict(class_id=3, name='call', code_sha256='code', source_sha256='class')}

    def verify(self, ids=(9, 7)):
        return M.verify(self.image, self.symbols, self.model, ids, self.selected)

    def test_sparse_group_in_request_order(self):
        pending, ready = self.verify()
        self.assertEqual((pending['UID'], pending['index'], pending['entry_RVA'],
                          pending['diagnostic_RVA']), (9, 2, 0, 64))
        self.assertEqual((ready['UID'], ready['Class'], ready['entry_RVA'],
                          ready['diagnostic_RVA']), (7, 3, 40, 0))

    def test_rejects_every_changed_record_byte(self):
        for start in (512, 576):
            for offset in range(start, start+32):
                self.image.buf[offset] ^= 1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    self.verify()
                self.image.buf[offset] ^= 1

    def test_wrong_pool_and_shifted_rows(self):
        for offset in (*range(128, 144), *range(176, 184)):
            self.image.buf[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.verify()
            self.image.buf[offset] ^= 1

    def test_wrong_abi(self):
        self.model['row_bytes'] = 16
        with self.assertRaises(ValueError):
            self.verify()

    def test_invalid_inventory(self):
        for ids in ([], [7, 7], [7, 81], [True], [-1], [7.0]):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                self.verify(ids)
        self.model['rows'][1] = self.model['rows'][0]
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_or_stale_target(self):
        self.symbols['boom_m7'] = 41
        with self.assertRaises(ValueError):
            self.verify()
        del self.symbols['boom_m7']
        with self.assertRaises(ValueError):
            self.verify()

    def test_cannot_relabel_diagnostic_as_code(self):
        self.selected['9'] = dict(self.selected['7'], class_id=5)
        with self.assertRaises(ValueError):
            self.verify()
        del self.selected['9']
        self.model['rows'][2][3:] = [1, 'boom_m9', None]
        struct.pack_into('<I2Q', self.image.buf, 588, 1, self.image.base + 64, 0)
        with self.assertRaises(ValueError):
            self.verify()

    def test_original_method_identity(self):
        orig = self.selected['7']
        for bad in (dict(class_id=2), dict(name='<init>'), dict(name='<clinit>'),
                    dict(source_sha256=''), dict(code_sha256='')):
            self.selected['7'] = dict(orig, **bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.verify()
