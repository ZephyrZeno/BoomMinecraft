"""Verify the original Void native boundary and explicit BSTR release counters."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest

import jna_invoke_pointer as pointer_tests


spec = importlib.util.spec_from_file_location(
    'invoke_void', Path(__file__).resolve().parents[1] / 'scripts/jna-invoke-void.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


class VoidInvocation(unittest.TestCase):
    def setUp(self):
        pointer = pointer_tests.PointerInvocation()
        pointer.setUp()
        self.prior = pointer.proof
        ids = {k: v for k, v in pointer.ids.items() if k not in (V.P.MEMORY, V.P.STRING_MEMORY)}
        native = dict(self.prior['entries'][0], method=96, name='invokeVoid', descriptor=V.DESCRIPTOR,
                      operation=13, diagnostic_row=107)
        self.proof = dict(verified=True, original_declaration=True, entries=[native], ids=ids,
                          caller=dict(UID=97, PC=44, constant=86, member=dict(owner=V.J.OWNER,
                              name='invokeVoid', descriptor=V.DESCRIPTOR, interface=False)),
                          platform_method=98, connect=95, member=V.MEMBER.copy(),
                          sites=[112, 122, 132, 142, 152, 167, 177, 187, 197, 207],
                          layout=deepcopy(self.prior['layout']))
        self.counts = [0x56494e4a, 1, 64, 1, 5, 5, 0, 0, 5, 1, 4, 0, 0, 0, 0, 1]
        self.bstr = dict(created=1, freed=1, live=0)

    def test_native_signature_and_both_paths(self):
        self.assertEqual(V.validate(self.proof, self.prior)['method'], 96)
        for key, value in [('sites', self.proof['sites'][:5]), ('member', V.P.MEMBER),
                           ('caller', dict(self.proof['caller'], PC=271)),
                           ('ids', dict(self.proof['ids'], **{V.L.POINTER: 33})),
                           ('entries', [dict(self.proof['entries'][0], descriptor=V.L.DESCRIPTOR)])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                V.validate({**self.proof, key: value}, self.prior)

    def test_retire_only_void_declaration(self):
        selection = dict(selected_methods={}, selected_runtime_provider_natives={'92': self.prior['entries'][0]},
                         unprovided_diagnostic_symbols=['boom_m96', 'boom_m100'])
        retired = dict(verified=True, retired=[dict(symbol='boom_m96', row=107)])
        result = V.install(selection, self.proof, self.prior, 'artifact', retired)
        self.assertEqual(result['unprovided_diagnostic_symbols'], ['boom_m100'])
        self.assertEqual(result['selected_runtime_provider_natives']['96']['operation'], 13)
        self.assertEqual(result['selected_runtime_provider_natives']['92'], self.prior['entries'][0])
        self.assertNotIn('96', selection['selected_runtime_provider_natives'])
        with self.assertRaises(ValueError):
            V.install(result, self.proof, self.prior, 'artifact', retired)

    def test_module_check_and_detach_before_import(self):
        text = V.KERNEL.read_text('utf8')
        self.assertIn(' cmp rax,r14\n jne jbv_release', text)
        self.assertNotIn(' call r14', text)
        self.assertLess(text.index(' call GetProcAddress'), text.index(' call jbv_free'))
        self.assertLess(text.index(' cmp jbp_active,0'), text.index('jbv_detach:'))
        self.assertLess(text.index(' mov [rdx],rax'), text.index(' call SysFreeString'))
        self.assertEqual(text.count(' call SysFreeString\n'), 2)

    def test_single_shutdown_and_report(self):
        entry = (' call boom_jna_bstr_drain\n lea rcx,jlr_report_name\n lea rdx,boom_jna_locator_read_report\n'
                 ' mov r8d,48\n call WriteFile\n cmp eax,48\n call CloseHandle\n lea rcx,jwc_report_name\nEND\n')
        result = V.project_entry(entry)
        self.assertEqual(result.count(' call boom_jna_bstr_drain\n'), 1)
        self.assertIn(' lea rdx,' + V.REPORT + '\n mov r8d,64\n', result)
        with self.assertRaises(ValueError):
            V.project_entry(result)

    def test_explicit_and_exit_release_are_distinct(self):
        active = V.decode(struct.pack('<16I', *self.counts), self.bstr)
        self.assertEqual((active['nonnull'], active['nulls'], active['drained']), (1, 4, 0))
        idle = V.decode(struct.pack('<16I', *self.counts[:4], *([0] * 12)), self.bstr)
        self.assertEqual((idle['nonnull'], idle['drained']), (0, 1))

    def test_reject_mismatched_counts_and_owners(self):
        for index in range(16):
            values = self.counts.copy()
            values[index] = 0 if index == 15 else values[index] + 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                V.decode(struct.pack('<16I', *values), self.bstr)
        for invalid in [dict(freed=0, created=0, live=0), dict(freed=1, created=2, live=1)]:
            with self.assertRaises(ValueError):
                V.decode(struct.pack('<16I', *self.counts), invalid)
