"""Source, ownership and result checks for the Win64 pointer-return path."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest

import jna_invoke_long_source as long_tests


spec = importlib.util.spec_from_file_location(
    'invoke_pointer', Path(__file__).resolve().parents[1] / 'scripts/jna-invoke-pointer.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)


class PointerInvocation(unittest.TestCase):
    def setUp(self):
        fixture = long_tests.InvokeLongContract()
        fixture.setUp()
        self.prior = fixture.proof
        self.ids = {P.J.OWNER: 89, P.L.FUNCTION: 1, P.L.NATIVE_LIBRARY: 2, P.L.POINTER: 6, P.MEMORY: 8,
                    P.STRING_MEMORY: 9, P.OLE: 10, P.LOCATOR: 11}
        native = dict(self.prior['entries'][0], name='invokePointer', method=92,
                      operation=12, diagnostic_row=110)
        self.proof = dict(verified=True, original_declaration=True, entries=[native], ids=self.ids,
                          caller=dict(UID=93, PC=7, constant=142, member=dict(owner=P.J.OWNER,
                              name='invokePointer', descriptor=P.L.DESCRIPTOR, interface=False)),
                          platform_method=94, connect=95, member=P.MEMBER.copy(), sites=[4, 15, 26, 38, 50],
                          offsets=dict(ADDRESS=16, SIZE=24), layout=deepcopy(self.prior['layout']))
        self.fields = [dict(member=dict(owner=owner, name=name, descriptor='J'), storage_bytes=8,
                            reference=False, offset=offset) for owner, name, offset in [(6, 'peer', 16), (8, 'size', 24)]]
        self.storage = dict(class_id=9, name=P.STRING_MEMORY, defining_loader='vanilla-application',
                            candidate={'class': 9, 'fields': self.fields, 'payload_bytes': 32})

    def test_string_memory_inherited_layout(self):
        self.assertEqual(P.memory_offsets(self.storage, self.ids), self.proof['offsets'])
        for key, value in [('storage_bytes', 4), ('reference', True), ('offset', 20),
                           ('offset', 16), ('offset', 32)]:
            bad = deepcopy(self.storage)
            bad['candidate']['fields'][1][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                P.memory_offsets(bad, self.ids)

    def test_reject_wrong_owner_or_duplicate_peer(self):
        self.fields[0]['member']['owner'] = 8
        with self.assertRaises(ValueError):
            P.memory_offsets(self.storage, self.ids)
        self.fields[0]['member']['owner'] = 6
        self.fields.append(self.fields[0])
        with self.assertRaises(ValueError):
            P.memory_offsets(self.storage, self.ids)

    def test_reject_changed_signature_call_or_offset(self):
        self.assertEqual(P.validate(self.proof, self.prior)['method'], 92)
        for k, v in [('member', dict(P.MEMBER, name='SysFreeString')), ('sites', [4]),
                     ('caller', dict(self.proof['caller'], PC=374)), ('offsets', dict(ADDRESS=8, SIZE=16))]:
            with self.subTest(k=k), self.assertRaises(ValueError):
                P.validate({**self.proof, k: v}, self.prior)

    def test_install_only_observed_native(self):
        selection = dict(selected_methods={}, selected_runtime_provider_natives={},
                         unprovided_diagnostic_symbols=['boom_m92', 'boom_m93'])
        retired = dict(verified=True, retired=[dict(symbol='boom_m92', row=110)])
        new = P.install(selection, self.proof, self.prior, 'source', retired)
        self.assertEqual(new['unprovided_diagnostic_symbols'], ['boom_m93'])
        self.assertEqual(new['selected_runtime_provider_natives']['92']['operation'], 12)
        self.assertEqual(len(selection['unprovided_diagnostic_symbols']), 2)
        retired['retired'][0]['row'] += 1
        with self.assertRaises(ValueError):
            P.install(selection, self.proof, self.prior, 'source', retired)

    def test_module_peer_lease_and_typed_import(self):
        text = P.KERNEL.read_text('utf8')
        self.assertIn(' cmp rax,r14\n jne jbp_release', text)
        self.assertNotIn(' call r14', text)
        self.assertLess(text.index(' call GetProcAddress'), text.index(' call jbp_copy'))
        self.assertEqual(text.count(' call boom_native_memory_service\n'), 2)
        self.assertIn(' repne scasw\n jne jbp_unpin', text)
        self.assertIn(' call SysFreeString', text)

    def test_report_and_drain_order(self):
        previous = (' call boom_jna_system_drain\n lea rcx,jws_report_name\n lea rdx,boom_jna_wide_store_report\n'
                    ' mov r8d,48\n call WriteFile\n cmp eax,48\n call CloseHandle\n'
                    ' call boom_main_jimage_write_report\nEND\n')
        text = P.project_entry(previous)
        self.assertLess(text.index(' call ' + P.DRAIN), text.index(' call boom_jna_system_drain'))
        self.assertEqual(text.count(' call WriteFile\n'), 2)
        self.assertEqual(text.count(',96\n'), 2)
        with self.assertRaises(ValueError):
            P.project_entry(text)

    def test_report_distinguishes_null_from_rejection(self):
        self.assertEqual(P.decode(struct.pack('<24I', 0x50494e4a, 1, 96, 1, *([0]*20)))['calls'], 0)
        words = [0x50494e4a, 1, 96, 1, 3, 2, 0, 1, 2, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 1, 8, 1, 0]
        result = P.decode(struct.pack('<24I', *words))
        self.assertEqual((result['nonnull'], result['nulls'], result['unsupported']), (1, 1, 1))
        for i in (0, 2, 4, 5, 11, 12, 13, 15, 17, 18, 19, 22, 23):
            bad = words[:]
            bad[i] += 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                P.decode(struct.pack('<24I', *bad))
