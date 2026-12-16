"""Win64 WMI Release contracts, lifetimes and independent drain accounting."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'wbem_release', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-release.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
W, Q, N = (R._load('jna-wbem-' + name) for name in ('connect', 'query', 'next'))


def pack(words):
    return struct.pack('<' + str(len(words)) + 'I', *words)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.com = dict(initialized=1, closed=1, owner=34, drain_thread=34)
        self.report = [0x52494e4a, 1, 64, 2, 3, 3, 3, 0, 1, 1, 1, 34, 0x80000001, 0, 0, 0]
        self.service = [0x43574e4a, 1, 96, 3, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 34, 0, 0, 1, 1, 1, 0, 0, 1, 1]
        self.query = [0x58514e4a, 1, 112, 20, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 34, 0,
                      0, 1, 1, 1, 0, 0, 1, 1, 1, 1, 48, 0]
        self.row = [0x4e574e4a, 1, 128, 4, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 34, 0,
                    0, 1, 2, 2, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0]

    def decode(self):
        explicit = R.decode(pack(self.report), self.com)
        service = W.decode(pack(self.service), self.com, explicit=explicit)
        query = Q.decode(pack(self.query), self.com, service, explicit=explicit)
        row = N.decode(pack(self.row), self.com, query, explicit=explicit)
        return service, query, row

    def test_three_interfaces(self):
        for owner in self.decode():
            self.assertEqual((owner['released'], owner['explicit_releases'], owner['drain_thread']), (1, 1, 0))
        self.assertEqual(R.decode(pack(self.report), self.com)['result'], 0x80000001)

    def test_two_results_one_fallback(self):
        for i in (4, 5, 8, 9, 11, 17, 18, 19, 22, 23, 24, 25, 27):
            self.row[i] *= 2
        self.row[15] = 34
        row = self.decode()[-1]
        self.assertEqual((row['released'], row['explicit_releases']), (2, 1))

    def test_multiple_connections_lower_peak(self):
        for i in (4, 5, 8, 9, 11, 17, 18, 19, 22, 23):
            self.service[i] *= 2
        self.service[15] = 34
        self.assertEqual(self.decode()[0]['peak'], 1)
        self.assertRaises(ValueError, W.decode, pack(self.service), self.com)

    def test_missing_release_evidence(self):
        self.report[4:] = [0] * 12
        self.assertRaises(ValueError, self.decode)
        for data in (self.service, self.query, self.row):
            data[15] = 34
        self.assertTrue(all('explicit_releases' not in r for r in self.decode()))

    def test_unobserved_result(self):
        self.row[27] = 0
        self.assertRaises(ValueError, self.decode)

    def test_double_release(self):
        for data in (self.row, self.query, self.service):
            data[15] = 34
            self.assertRaises(ValueError, self.decode)
            data[15] = 0

    def test_owner_and_counts(self):
        for index in (0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15):
            words = self.report.copy()
            words[index] += 1
            with self.subTest(index=index):
                self.assertRaises(ValueError, R.decode, pack(words), self.com)
        self.assertRaises(ValueError, R.decode, pack(self.report), dict(self.com, closed=0))
        self.assertRaises(ValueError, R.decode, bytes(60), self.com)

    def test_rejected_requests(self):
        self.report[5] += 2
        self.report[7] += 2
        self.report[14:] = [1, 1]
        self.assertEqual(R.decode(pack(self.report), self.com)['refused'], 2)

    def test_abi(self):
        header = b''.join(('typedef struct {0}Vtbl {{ HRESULT (STDMETHODCALLTYPE *QueryInterface)(); '
                           'ULONG (STDMETHODCALLTYPE *AddRef)(); ULONG (STDMETHODCALLTYPE *Release)'
                           '({0} *This); }} {0}Vtbl;'.format(owner)).encode() for owner in R.INTERFACES)
        R.check_header(header)
        for bad in (header + header, header.replace(b'AddRef', b'Other', 1),
                    header.replace(b'IWbemServices *This', b'IWbemClassObject *This'),
                    header.replace(b'*Release)(', b'*Release)(int count, ')):
            self.assertRaises(ValueError, R.check_header, bad)


if __name__ == '__main__':
    unittest.main()
