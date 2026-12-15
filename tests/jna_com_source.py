"""COM admission, assembly and quiescent lifetime reports."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest

import jna_invoke_int_source as integer


spec = importlib.util.spec_from_file_location(
    'com_source', Path(__file__).resolve().parents[1] / 'scripts/jna-com-source.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


class ComOwner(unittest.TestCase):
    def setUp(self):
        fixture = integer.InvokeIntContract()
        fixture.setUp()
        self.prior = fixture.proof
        sample = dict(original_method=90, library='Ole32', function_name=C.API, passed_flags=63,
                      stored_flags=63, peer_matches=True, library_handle_present=True, argument_array=30,
                      argument_count=2, argument_types=[None, 4], rejection_in_assembly_service=True)
        self.binding = dict(verified=True, original_native_binding_retained=True, native=self.prior['entries'][0],
                            helper=dict(UID=111, site=dict(opcode=185, PC=5, constant=10, member=C.MEMBER),
                                        code_sha256='f'*64),
                            export=dict(UID=112, member=C.MEMBER, class_sha256='b'*64),
                            samples=[dict(pid=p, request=deepcopy(sample), same_startup_reports=True)
                                     for p in (100, 101)])

    def owner(self):
        layout = self.prior['layout']
        header = 'option casemap:none\nEXTERN GetCurrentThreadId:PROC\n call jsym_wait\n'
        header += ''.join(f'JII_{k} TEXTEQU <boom_layout{v}>\n' for k, v in layout['classes'].items())
        header += ''.join(f'JII_{k} EQU {v}\n' for k, v in layout['offsets'].items())
        return header + 'JII_ARGS TEXTEQU <boom_t30>\n' + C.Q.query_dispatch(C.F.KERNEL.read_text('utf8')) + 'END\n'

    def test_matching_independent_calls(self):
        C.validate(self.binding, self.prior)
        for key, value in [('pid', 100), ('same_startup_reports', False)]:
            bound = deepcopy(self.binding)
            bound['samples'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                C.validate(bound, self.prior)

    def test_reject_different_abi_or_foreign_library(self):
        for key, value in [('original_method', 91), ('argument_array', 31), ('argument_types', [4, 4]),
                           ('argument_count', 3), ('library', 'OleAuto'), ('peer_matches', False),
                           ('stored_flags', 0), ('passed_flags', 0), ('library_handle_present', False),
                           ('function_name', 'CoInitialize'), ('rejection_in_assembly_service', False)]:
            bound = deepcopy(self.binding)
            for row in bound['samples']:
                row['request'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                C.validate(bound, self.prior)

    def test_extended_adapter_preserves_other_branches(self):
        code = C.project(self.owner(), self.binding, self.prior)
        for call in ('CoInitializeEx', 'CoUninitialize', 'VerifyVersionInfoW', 'jsym_wait'):
            self.assertEqual(code.count(f' call {call}\n'), 1)
        self.assertIn(' JCO_DISPATCH\n JPQ_DISPATCH\n inc jii_active\n', code)
        self.assertIn('jii_check_module:\n call GetModuleHandleW\n cmp rax,r13', code)
        self.assertIn(' JCO_SELECT\n cmp eax,JII_KERNEL_INDEX', code)
        self.assertIn(' cmp QWORD PTR [rsi],0\n jne jco_finish', code)
        self.assertIn(' dec QWORD PTR [r13]\n jnz jco_record', code)
        with self.assertRaises(ValueError):
            C.project(code, self.binding, self.prior)

    def test_drifted_assembly_not_extended(self):
        for line in (' call jsym_wait\n', ' call GetModuleHandleW\n', ' JPQ_DISPATCH\n',
                     'JII_I32 EQU 0\n', 'JII_ARGS TEXTEQU <boom_t30>\n', ' cmp rax,r14\n'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                C.project(self.owner().replace(line, ''), self.binding, self.prior)

    def test_entry_and_drain_order(self):
        old = ('EXTERN GetCurrentThreadId:PROC\n mov DWORD PTR [boom_vm_entry_report],052454D56h\n'
               ' call boom_vm_call_game_main\nvpe_native_owners_clear:\n call boom_jna_system_drain\n'
               'vpe_report:\n call boom_windows_directory_write_report\n lea rcx,jpq_report_name\n'
               ' lea rdx,boom_jna_processor_query_report\n mov r8d,96\n call WriteFile\n'
               ' cmp DWORD PTR [boom_vm_entry_written],96\n call CloseHandle\n jz vpe_io_failed\nEND\n')
        entry = C.project_entry(old)
        self.assertIn(' call GetCurrentThreadId\n mov DWORD PTR [boom_jna_com_report+16],eax\n', entry)
        self.assertLess(entry.index(' call boom_vm_call_game_main'), entry.index(' call ' + C.DRAIN))
        self.assertLess(entry.index(' call ' + C.DRAIN), entry.index(' call boom_jna_system_drain'))
        self.assertEqual(entry.count(' call ' + C.DRAIN), 2)
        self.assertIn('vpe_report:\n cmp DWORD PTR [boom_jna_com_report+84],0', entry)
        self.assertEqual(entry.count(' lea rdx,boom_jna_com_report\n'), 1)
        with self.assertRaises(ValueError):
            C.project_entry(entry)

    def report(self, **changes):
        words = [0x4f434e4a, 1, 96, 1, 42, 3, 3, 0, 0, 0, 1, 2, 1, 1, 0, 2, 42, 2,
                 0x80010106, 42, 0, 1, 2, 0]
        for pos, value in changes.items():
            words[int(pos)] = value
        return struct.pack('<24I', *words)

    def test_hresult_failure_is_not_an_adapter_error(self):
        result = C.decode(self.report())
        self.assertEqual(result['failed'], 1)
        self.assertEqual(result['unsupported'], 0)
        self.assertEqual(result['initialized'], result['uninitialized'])
        self.assertEqual(result['repeated'], 1)

    def test_corrupt_counter_and_thread_mismatch(self):
        for index, value in [(1, 2), (4, 0), (5, 4), (9, 1), (11, 3), (12, 3), (14, 1),
                             (15, 1), (16, 21), (17, 1), (19, 21), (20, 170), (21, 0), (23, 1)]:
            with self.subTest(index=index), self.assertRaises(ValueError):
                C.decode(self.report(**{str(index): value}))

    def test_no_initialization_before_main(self):
        data = [0x4f434e4a, 1, 96, 1, 42] + [0]*14 + [42, 0, 1, 0, 0]
        self.assertEqual(C.decode(struct.pack('<24I', *data))['completed'], 0)
        data[18] = 1
        with self.assertRaises(ValueError):
            C.decode(struct.pack('<24I', *data))


if __name__ == '__main__':
    unittest.main()
