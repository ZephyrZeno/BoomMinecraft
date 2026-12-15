"""Check the observed process call and reject unsupported native argument shapes."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest

import jna_com_source as apartment


spec = importlib.util.spec_from_file_location(
    'com_process', Path(__file__).resolve().parents[1] / 'scripts/jna-com-process-source.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


class ComProcess(unittest.TestCase):
    def setUp(self):
        fixture = apartment.ComOwner()
        fixture.setUp()
        self.prior = fixture.prior
        self.apartment = fixture.binding
        self.apartment['helper']['class_id'] = 80
        self.owner = P.C.project(fixture.owner(), self.apartment, self.prior)
        request = dict(self.apartment['samples'][0]['request'], function_name=P.API, argument_count=9,
                       argument_types=[None, 4, None, None, 4, 4, None, 4, None], integer_and_nulls=list(P.VALUES))
        self.binding = dict(verified=True, original_native_binding_retained=True, platform_uid=113, caller=114,
                            helper=dict(class_id=80), site=dict(opcode=185, member=P.MEMBER, constant=4, PC=47),
                            values=list(P.VALUES), observations=[dict(pid=i, request=deepcopy(request),
                            same_startup_reports=True, invoke_int_same=True, apartment_initialized=True)
                            for i in (200, 201)])

    def validate(self, binding):
        P.validate(binding, self.prior, self.apartment)

    def test_exact_values(self):
        self.validate(self.binding)
        for i in range(9):
            changed = deepcopy(self.binding)
            changed['values'][i] = 1
            for observation in changed['observations']:
                observation['request']['integer_and_nulls'][i] = 1
            with self.subTest(slot=i), self.assertRaises(ValueError):
                self.validate(changed)

    def test_reject_drift_between_observations(self):
        for key, value in [('pid', 200), ('same_startup_reports', False),
                           ('invoke_int_same', False), ('apartment_initialized', False)]:
            b = deepcopy(self.binding)
            b['observations'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.validate(b)

    def test_reject_different_peer_module_or_argument_count(self):
        for key, value in [('peer_matches', False), ('library', 'OleAuto'), ('argument_count', 8),
                           ('argument_array', 31), ('passed_flags', 0), ('function_name', 'CoInitializeEx'),
                           ('argument_types', [None]*9), ('integer_and_nulls', list(P.VALUES)[:-1])]:
            b = deepcopy(self.binding)
            b['observations'][0]['request'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.validate(b)

    def test_project_one_call(self):
        def project(text):
            return P.project(text, self.binding, self.prior, self.apartment)
        code = project(self.owner)
        self.assertIn(' JCS_SELECT\n cmp edx,JCO_LENGTH', code)
        self.assertIn(' inc jsl_busy\n JCS_DISPATCH\n JCO_DISPATCH\n JPQ_DISPATCH', code)
        for name in ('CoInitializeSecurity', 'CoInitializeEx', 'CoUninitialize', 'VerifyVersionInfoW'):
            self.assertEqual(code.count(f' call {name}\n'), 1)
        self.assertIn(' cmp QWORD PTR [rsi-16],72', code)
        self.assertLess(code.index(' call ReleaseSRWLockExclusive\n call GetCurrentThreadId'),
                        code.index(' call CoInitializeSecurity\n'))
        with self.assertRaises(ValueError):
            project(code)
        for text in ('JII_I32 EQU 0', ' call jsym_wait', ' JCO_DISPATCH', 'JCO_OLE_INDEX EQU 10'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                project(self.owner.replace(text, ''))

    def test_entry_preserves_the_existing_apartment_report(self):
        base = (' call boom_jna_com_drain\n call boom_jna_com_drain\n lea rcx,jco_report_name\n'
                ' lea rdx,boom_jna_com_report\n mov r8d,96\n call WriteFile\n'
                ' cmp DWORD PTR [boom_vm_entry_written],96\n call CloseHandle\n jz vpe_io_failed\nEND\n')
        new = P.project_entry(base)
        self.assertEqual(new.count(' call boom_jna_com_drain\n'), 2)
        self.assertEqual(new.count(' call WriteFile\n'), 2)
        self.assertIn(' lea rdx,boom_jna_com_process_report\n mov r8d,64\n', new)
        with self.assertRaises(ValueError):
            P.project_entry(new)

    def decode(self, words):
        return P.decode(struct.pack('<16I', *words), dict(initialized=1, owner=21, last_thread=21))

    def test_windows_result_preserved(self):
        words = [0x50434e4a, 1, 64, 1, 1, 1, 0, 0, 21, 0, 0xffffffff, 0, 3, 0, 0, 0]
        self.assertEqual(self.decode(words)['completed'], 1)
        words[9] = P.RPC_E_TOO_LATE
        with self.assertRaises(ValueError):
            self.decode(words)
        words[14:] = [1, 1]
        self.assertEqual(self.decode(words)['hresult'], P.RPC_E_TOO_LATE)
        for idx, value in [(4, 2), (8, 22), (10, 0), (11, 1), (12, 2), (13, 8), (15, 0)]:
            bad = list(words)
            bad[idx] = value
            with self.subTest(index=idx), self.assertRaises(ValueError):
                self.decode(bad)

    def test_no_call_requires_zero_payload(self):
        words = [0x50434e4a, 1, 64, 1] + [0]*12
        self.assertEqual(self.decode(words)['completed'], 0)
        words[8] = 21
        with self.assertRaises(ValueError):
            self.decode(words)


if __name__ == '__main__':
    unittest.main()
