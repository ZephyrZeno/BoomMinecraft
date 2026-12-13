"""Join original receiver evidence with a small relocated dispatch and MethodHandle image."""
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-receiver-group-linked.py'
spec = importlib.util.spec_from_file_location('original_receiver_group', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.buf = bytearray(1024)
        struct.pack_into('<4I', self.buf, 128, 0x5443484D, 1, 128, 3)
        struct.pack_into('<Q', self.buf, 176, self.base + 256)
        for i, target in enumerate((32, 48, 64)):
            state = 1 if i < 2 else 2
            entry = self.base + target
            struct.pack_into('<4I2Q', self.buf, 256 + i * 32, 7 + i, 2 + i, 1, state,
                             entry if state == 1 else 0, entry if state == 2 else 0)
        struct.pack_into('<4I2Q2I', self.buf, 512, 0x56445350, 1, 5, 0, self.base + 552, 0, 13, 0)
        for i, target in enumerate((32, 48, 64, 32, 0)):
            struct.pack_into('<2IQ', self.buf, 552 + i * 16, 2 + i, 0 if target else 14,
                             self.base + target if target else 0)
        struct.pack_into('<2Q', self.buf, 640, self.base + 80, self.base + 80)

    def virtual_section(self, *_):
        return dict(flags=0x40000040)

    def at(self, start, size):
        return self.buf[start:start + size]


class Receivers(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.symbols = dict(boom_mhn_call_target_pool=128, boom_m7=32, boom_m8=48, boom_m9=64, boom_t1=80)
        self.symbols[M.DISPATCH.TABLE + '4'] = 512
        self.symbols[M.DISPATCH.CONSTRAINT + 'site'] = 640
        self.model = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128, row_bytes=32,
                          rows=[[7, 2, 1, 1, 'boom_m7', None], [8, 3, 1, 1, 'boom_m8', None],
                                [9, 4, 1, 2, None, 'boom_m9']])
        method = dict(name='convert', descriptor='()I')
        self.old = {'7': dict(method, class_id=2, source_sha256='a', code_sha256='b')}
        self.new = dict(self.old, **{'8': dict(method, class_id=3, source_sha256='c', code_sha256='d')})
        key = dict(caller=42, PC=6, site='site', table=4)
        error = dict(receiver=6, target=None, error=14)
        self.discovery = dict(verified=True, source_only=True, linked=False,
                              sites=[dict(key, member=method, error_rows=[dict(error)])],
                              original_method_roots=[dict(method, UID=8, ClassID=3, origin=dict(sha256='c'),
                                                          Code_SHA256='d'), dict(method, UID=9, ClassID=4)],
                              dispatch_sources=[dict(key, UID=7, receivers=[2, 5], status='selected'),
                                                dict(key, UID=8, receivers=[3], status='request'),
                                                dict(key, UID=9, receivers=[4], status='request')])
        rows = [dict(receiver=i, target=uid, error=0) for i, uid in enumerate((7, 8, 9, 7), 2)]
        self.tables = {'4': dict(id=4, rows=rows + [error], array_target=None, array_error=13, interface=False)}
        self.sites = dict(site=dict(label='site', table=4, descriptor='()I', opcode=182, caller_methods=[42],
                                    dispatch=dict(symbolic_owner=1, receiver_constraint=1)))

    def verify(self, deferred=(9,)):
        return M.verify(self.image, self.symbols, self.model, self.discovery, self.old, self.new,
                        deferred, self.tables, self.sites)

    def test_shared_implementation_and_deferred_receiver(self):
        result = self.verify()
        self.assertEqual((result['retained'], result['promoted'], result['deferred']), ([7], [8], [9]))
        self.assertEqual([r['state'] for r in result['entries']], [1, 1, 2])

    def test_omitted_inherited_receiver(self):
        self.discovery['dispatch_sources'][0]['receivers'].pop()
        with self.assertRaises(ValueError):
            self.verify()

    def test_omitted_error_row(self):
        self.discovery['sites'][0]['error_rows'].clear()
        with self.assertRaises(ValueError):
            self.verify()

    def test_deferred_is_exact_and_excludes_observed_target(self):
        for deferred in ((), (8, 9), (9, 9)):
            with self.subTest(deferred=deferred), self.assertRaises(ValueError):
                self.verify(deferred)

    def test_wrong_caller(self):
        self.sites['site']['caller_methods'] = [41]
        with self.assertRaises(ValueError):
            self.verify()

    def test_unselected_method_cannot_change_owner(self):
        self.discovery['original_method_roots'][1]['ClassID'] = 3
        with self.assertRaises(ValueError):
            self.verify()

    def test_stale_method_code(self):
        self.new['8']['code_sha256'] = 'old'
        with self.assertRaises(ValueError):
            self.verify()

    def test_both_physical_directories_are_checked(self):
        for offset in (256 + 2 * 32 + 24, 552 + 2 * 16 + 8, 640):
            self.image.buf[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.verify()
            self.image.buf[offset] ^= 1


if __name__ == '__main__':
    unittest.main()
