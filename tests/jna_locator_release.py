"""Tests for locator ownership and IUnknown.Release accounting."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_locator_release', Path(__file__).resolve().parents[1] / 'scripts/jna-locator-release.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)


class LocatorRelease(unittest.TestCase):
    def setUp(self):
        self.apartment = dict(initialized=1, closed=1, owner=22, drain_thread=22)
        self.locator = [0x4c574e4a, 1, 96, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 1, 22, 0, 0, 1, 3, 3, 0, 0, 0, 0]
        self.release = [0x52574e4a, 1, 64, 2, 1, 1, 1, 0, 0, 1, 22, 0x80000001, 0, 0, 0, 0]

    def read(self):
        return L.decode(struct.pack('<16I', *self.release), struct.pack('<24I', *self.locator), self.apartment)

    def test_unsigned_reference_count_and_explicit_release(self):
        r, loc = self.read()
        self.assertEqual(r['result'], 0x80000001)
        self.assertEqual((loc['released'], loc['drained'], loc['drain_thread']), (1, 0, 0))

    def test_exit_drain_only(self):
        self.release[4:] = [0] * 12
        self.locator[11], self.locator[15] = 1, 22
        r, loc = self.read()
        self.assertEqual((r['released'], loc['released'], loc['drained']), (0, 1, 1))

    def test_mixed_release_owners(self):
        self.locator[4:6] = [2, 2]
        self.locator[8:10] = [2, 2]
        self.locator[11], self.locator[15], self.locator[17] = 1, 22, 2
        self.locator[18:20] = [6, 6]
        r, loc = self.read()
        self.assertEqual((r['released'], loc['released'], loc['drained']), (1, 2, 1))

    def test_early_exit(self):
        self.release[4:] = [0] * 12
        self.locator[4:] = [0] * 20
        self.apartment = {}
        self.assertEqual(self.read()[1]['released'], 0)

    def test_reject_leak_double_release_and_wrong_owner(self):
        with self.assertRaises(ValueError):
            self.locator[11], self.locator[15] = 1, 22
            self.read()
        self.locator[11], self.locator[15] = 0, 0
        for i in [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15]:
            with self.subTest(index=i), self.assertRaises(ValueError):
                self.release[i] += 1
                try:
                    self.read()
                finally:
                    self.release[i] -= 1
        self.release[4:] = [0] * 12
        with self.assertRaises(ValueError):
            self.read()

    def test_keep_connect_and_restrict_release_reads(self):
        shared = ('JWC_PEER EQU 0\nJLR_CONNECT_SLOT EQU 3\n' + L.R.KERNEL.read_text('utf8')
                  + ' call jwl_release_all\n cmp QWORD PTR [rdi+JII_LIBRARY],0\n jne jii_unknown\n'
                    ' lock dec jii_requests\n mov rcx,rbx\n mov rdx,[rsi+24]\n mov r8,r14\n'
                    ' call boom_jna_wbem_invoke\nEND\n')
        entry = (' lea rcx,jlr_report_name\n lea rdx,boom_jna_locator_read_report\n mov r8d,48\n'
                 ' call WriteFile\n cmp eax,48\n call CloseHandle\n lea rcx,jbv_report_name\nEND\n')
        proof = dict(verified=True, samples=2, contract=dict(slot=2, offset=16, reads=[5, 16]))
        result, report = L.project(shared, entry, proof)
        self.assertEqual(result.count(' call boom_jna_wbem_invoke\n'), 1)
        self.assertEqual(result.count(' call QWORD PTR [rax+8*JRL_RELEASE_SLOT]\n'), 1)
        self.assertIn(' cmp rdi,[rax+8*JRL_RELEASE_SLOT]', result)
        self.assertNotIn(' call rdi\n', result)
        self.assertLess(result.index(' dec jwl_live'), result.index(' call QWORD PTR [rax+8*JRL_RELEASE_SLOT]'))
        self.assertIn(' lea rdx,' + L.REPORT + '\n mov r8d,64\n', report)
        with self.assertRaises(ValueError):
            L.project(result, report, proof)
        proof['contract']['slot'] = 1
        with self.assertRaises(ValueError):
            L.project(shared, entry, proof)
