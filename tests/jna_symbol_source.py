"""Portable contracts for Native.findSymbol, its declaration and lifetime checks."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'test_jna_symbols', Path(__file__).resolve().parents[1]/'scripts/jna-symbol-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
F = L.F


class SymbolContract(unittest.TestCase):
    def setUp(self):
        entry = dict(method=30, class_id=7, class_sha256='b'*64, owner=F.J.OWNER, name='findSymbol',
                     descriptor=F.SIGNATURE, loader='vanilla-application', source_id=F.J.JAR,
                     access=264, operation=8, diagnostic_row=None)
        site = dict(UID=32, Class=F.CALLER, name='getSymbolAddress', descriptor=F.CALLER_SIG,
                    opcode=184, constant=2, PC=2, member=dict(owner=F.J.OWNER, name='findSymbol',
                                                           descriptor=F.SIGNATURE, interface=False))
        self.proof = dict(verified=True, entries=[entry], callers=[site], original_declaration=True,
                          class_id=7, class_sha256='b'*64)
        self.previous = 'option casemap:none\n' + F.L.KERNEL.read_text('utf8') + '\nEND\n'
        self.stats = [0x4d59534a, 1, 64, 64, 5, 3, 2, 0, 2, 0, 127, 1, 0, 1, 4, 0]

    def test_static_native_identity(self):
        F.validate(self.proof)
        for k, v in dict(owner='other', name='lookup', loader='bootstrap', operation=7, method=-1,
                         descriptor='(J)V', access=265, class_id=8, diagnostic_row=16).items():
            proof = deepcopy(self.proof)
            proof['entries'][0][k] = v
            self.assertRaises(ValueError, F.validate, proof)

    def test_wrong_caller(self):
        for k, v in dict(Class='Other', UID=30, opcode=185, name='invoke', constant=0, PC=-1,
                         descriptor='()J').items():
            proof = deepcopy(self.proof)
            proof['callers'][0][k] = v
            self.assertRaises(ValueError, F.validate, proof)

    def test_install_keeps_other_stops(self):
        source = dict(selected_methods={}, selected_runtime_provider_natives={},
                      unprovided_diagnostic_symbols=['boom_m20', 'boom_m30'])
        out = F.install(source, self.proof, 'file')
        self.assertEqual(out['unprovided_diagnostic_symbols'], ['boom_m20'])
        self.assertEqual(out['selected_runtime_provider_natives']['30']['qualified_Source'], 'file')
        self.assertEqual(len(source['unprovided_diagnostic_symbols']), 2)
        self.assertRaises(ValueError, F.install, out, self.proof, 'file')
        source['selected_methods']['30'] = {}
        self.assertRaises(ValueError, F.install, source, self.proof, 'file')

    def test_service_and_wait(self):
        out = F.project(self.previous, self.proof)
        self.assertEqual(out.count(' call GetProcAddress\n'), 1)
        self.assertIn(' mov r9d,8\n jmp ' + F.SERVICE, out)
        self.assertLess(out.index('jsl_release:'), out.index(' call jsym_wait'))
        self.assertLess(out.index(' call jsym_wait'), out.index(' call FreeLibrary'))
        self.assertRaises(ValueError, F.project, out, self.proof)
        self.assertRaises(ValueError, F.project, self.previous.replace('jsl_release:', 'other:'), self.proof)

    def test_report_projection(self):
        previous = F.L.project_entry(' call boom_provider_threads_close\nvpe_native_owners_clear:\n'
                    'vpe_current_heap_teardown_ready:\nvpe_native_memory_report_done:\n'
                    ' call boom_main_jimage_write_report\nEND\n')
        text = F.project_entry(previous)
        self.assertEqual(text.count(' call WriteFile\n'), 2)
        self.assertIn(' lea rdx,' + F.REPORT + '\n mov r8d,64\n', text)
        self.assertLess(text.index(' call ' + F.L.DRAIN), text.index(' lea rdx,' + F.REPORT))
        self.assertRaises(ValueError, F.project_entry, text)
        self.assertRaises(ValueError, F.project_entry, previous.replace(',96\n', ',97\n'))

    def test_report(self):
        data = struct.pack('<16I', *self.stats)
        self.assertEqual(F.decode(data)['hits'], 3)
        self.assertRaises(ValueError, F.decode, data[:-1])
        for index, value in ((0, 7), (1, 2), (2, 52), (3, 12), (5, 0), (6, 3), (7, 1),
                             (8, 6), (12, 2), (13, 3), (14, 1024), (15, 1)):
            words = self.stats.copy()
            words[index] = value
            self.assertRaises(ValueError, F.decode, struct.pack('<16I', *words))


if __name__ == '__main__':
    unittest.main()
