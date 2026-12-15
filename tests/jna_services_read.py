"""Coverage for service slot checks and the native read report."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_services_read', Path(__file__).resolve().parents[1] / 'scripts/jna-services-read.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class ServicesRead(unittest.TestCase):
    def setUp(self):
        self.com = dict(initialized=1, closed=1, owner=42, drain_thread=42)
        self.connection = dict(created=1, thread=42)
        self.words = [0x52534e4a, 1, 64, 20, 4, 1, 1, 2, 42, 0, 0, 2, 0, 0, 0, 0]

    def read(self):
        return S.decode(struct.pack('<16I', *self.words), self.com, self.connection)

    @staticmethod
    def table():
        names = ['QueryInterface', 'AddRef', 'Release'] + [f'Method{i}' for i in range(3, 20)] + ['ExecQuery']
        declarations = [f"{'ULONG' if i in (1, 2) else 'HRESULT'} (STDMETHODCALLTYPE *{name}) ();"
                        for i, name in enumerate(names)]
        return ('typedef struct IWbemServicesVtbl { /* annotation; */ ' +
                ' '.join(declarations) + '} IWbemServicesVtbl;').encode()

    def test_sdk_slot(self):
        self.assertEqual(S.sdk_slot(self.table()), 20)

    def test_slot_shift(self):
        extra = b'HRESULT (STDMETHODCALLTYPE *Another) (); '
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table().replace(b'HRESULT (STDMETHODCALLTYPE *Exec', extra + b'HRESULT (STDMETHODCALLTYPE *Exec'))

    def test_ambiguous_declarations(self):
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table() * 2)

    def test_wrong_inherited_slot(self):
        with self.assertRaises(ValueError):
            S.sdk_slot(self.table().replace(b'Release', b'Other'))

    def test_read_after_misses(self):
        report = self.read()
        self.assertEqual((report['tables'], report['queries'], report['unmatched']), (1, 1, 2))

    def test_no_reads(self):
        self.words[4:] = [0] * 12
        self.assertEqual(self.read()['requests'], 0)

    def test_closed_thread_rejection(self):
        self.words[4:] = [1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0]
        self.assertEqual(self.read()['inactive'], 1)

    def test_inconsistent_report(self):
        for i in range(16):
            self.words[i] ^= 1
            with self.subTest(index=i), self.assertRaises(ValueError):
                self.read()
            self.words[i] ^= 1

    def test_wrong_owner(self):
        self.connection['thread'] += 1
        with self.assertRaises(ValueError):
            self.read()

    def test_no_service(self):
        self.connection['created'] = 0
        with self.assertRaises(ValueError):
            self.read()

    def test_no_apartment(self):
        self.com['initialized'] = 0
        with self.assertRaises(ValueError):
            self.read()

    def test_no_spurious_owner(self):
        self.words[4:] = [0] * 12
        self.words[8] = 42
        with self.assertRaises(ValueError):
            self.read()


if __name__ == '__main__':
    unittest.main()
