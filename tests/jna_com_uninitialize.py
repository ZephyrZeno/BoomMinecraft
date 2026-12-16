"""COM balancing across Java calls, exit cleanup and a second initialization."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'com_exit', Path(__file__).resolve().parents[1] / 'scripts/jna-com-uninitialize.py')
U = importlib.util.module_from_spec(spec)
spec.loader.exec_module(U)
C = U._load('jna-com-source')


class ComExitTests(unittest.TestCase):
    def setUp(self):
        self.calls = [0x55434e4a, 1, 64, 1, 1, 1, 0, 0, 1, 1, 1, 51, 0, 0, 0, 0]
        self.apartment = [0x4f434e4a, 1, 96, 1, 51, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 51, 0, 0, 51, 0, 1, 1, 0]

    def decode(self):
        explicit = U.decode(struct.pack('<16I', *self.calls))
        return C.decode(struct.pack('<24I', *self.apartment), explicit=explicit)

    def test_original_call(self):
        sample = self.decode()
        self.assertEqual((sample['explicit_uninitializations'], sample['drained']), (1, 0))

    def test_shutdown_only(self):
        self.calls[4:] = [0] * 12
        self.assertNotIn('explicit_uninitializations', self.decode())

    def test_reopen_and_drain(self):
        for i in (5, 6, 11, 15):
            self.apartment[i] = 2
        owner = self.decode()
        self.assertEqual((owner['peak_owned'], owner['drained']), (1, 1))
        self.assertRaises(ValueError, C.decode, struct.pack('<24I', *self.apartment))

    def test_nested(self):
        for i in (5, 6, 11, 15, 22):
            self.apartment[i] = 2
        self.apartment[12] = self.apartment[18] = 1
        self.assertEqual(self.decode()['drained'], 1)

    def test_invalid_release_history(self):
        for i in (4, 5, 8, 9, 10):
            self.calls[i] = 2
        self.assertRaises(ValueError, self.decode)

    def test_refusals(self):
        self.calls[4] += 4
        self.calls[7] = 4
        self.calls[8] += 2
        self.calls[9] += 2
        self.calls[12:] = [1, 1, 1, 1]
        self.assertEqual(self.decode()['uninitialized'], 1)
        self.calls[15] += 1
        self.assertRaises(ValueError, self.decode)

    def test_malformed(self):
        for i in range(16):
            with self.subTest(word=i):
                self.calls[i] += 1
                self.assertRaises(ValueError, self.decode)
                self.calls[i] -= 1
        self.assertRaises(ValueError, U.decode, bytes(60))

    def test_void_dispatch(self):
        shared = ('JCO_OLE_INDEX EQU 10\nJIL_ARGS TEXTEQU <boom_t58257>\n call CoUninitialize\n'
                  + U.V.KERNEL.read_text('utf8') + 'END\n')
        entry = (' lea rcx,jir_report_name\n lea rdx,' + U.R.REPORT + '\n mov r8d,64\n'
                 ' call WriteFile\n cmp DWORD PTR [boom_vm_entry_written],64\n'
                 ' call CloseHandle\n lea rcx,jrl_report_name\nEND\n')
        contract = dict(verified=True, executed=False, module_index=10, original_call=U.MEMBER,
                        native=dict(method=223808, operation=13))
        code, reports = U.project(shared, entry, contract)
        self.assertEqual(code.count(' call CoUninitialize\n'), 2)
        self.assertEqual(code.count(' call jbv_free\n'), 1)
        self.assertIn(' inc jsl_busy\n JCU_DISPATCH\n inc jbv_active\n', code)
        self.assertEqual(reports.count(' call WriteFile\n'), 2)
        self.assertRaises(ValueError, U.project, code, reports, contract)
        for field, value in [('module_index', 11), ('executed', True), ('original_call', dict(name='Other'))]:
            self.assertRaises(ValueError, U.project, shared, entry, {**contract, field: value})


if __name__ == '__main__':
    unittest.main()
