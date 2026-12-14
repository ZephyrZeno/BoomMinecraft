"""Portable source and reporting checks for the Win64 JNA version check adapter."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'invoke_int', Path(__file__).resolve().parents[1] / 'scripts/jna-invoke-int-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class InvokeIntContract(unittest.TestCase):
    def setUp(self):
        classes = dict(FUNCTION=1, NATIVE_LIBRARY=2, LONG=3, INTEGER=4, BYTE=5, STRUCTURE=6)
        offsets = dict(LIBRARY=0, NAME=8, PEER=32, FLAGS=40, LIBNAME=8, HANDLE=56, I64=0, I32=0, I8=0,
                       ADDRESS=8, BYTES=16)
        layout = dict(classes=classes, args=30, offsets=offsets)
        request = dict(original_method=90, caller_UID=91, caller_return_in_original_frame=True,
                       library='kernel32', function_name=F.API, passed_flags=63, stored_flags=63,
                       peer_matches=True, library_handle_present=True, argument_array=30, argument_count=3,
                       caller_PC=25, argument_types=[6, 4, 3])
        entry = dict(owner=F.J.OWNER, name='invokeInt', descriptor=F.DESCRIPTOR, access=264, operation=10,
                     loader='vanilla-application', source_id=F.J.JAR, diagnostic_row=100, method=90, class_id=89)
        caller = dict(UID=91, Class=F.FUNCTION, name='invoke', descriptor=F.CALLER, opcode=184, PC=25,
                      constant=10, member=dict(owner=F.J.OWNER, name='invokeInt',
                                               descriptor=F.DESCRIPTOR, interface=False))
        self.proof = dict(verified=True, original_declaration=True, entries=[entry], callers=[caller],
                          platform_method=dict(Class=F.KERNEL32, name=F.API, descriptor=F.SIGNATURE),
                          layout=layout, request=request,
                          caller_sites=[dict(PC=pc, opcode=184, constant=10, member=caller['member'])
                                        for pc in (1, 7, 13, 19, 25)],
                          helper_call=dict(PC=117, constant=16, opcode=185, member=dict(
                              owner=F.KERNEL32, name=F.API, descriptor=F.SIGNATURE, interface=True)))

    def test_source_layout_and_inherited_fields(self):
        from unittest.mock import patch
        layout = self.proof['layout']
        classes = {key: dict(id=i, name=key, origin=dict(loader='vanilla-application', source_id=F.J.JAR,
                                                        sha256='a' * 64))
                   for i, key in enumerate([F.STRUCTURE, F.MEMORY, F.POINTER], 6)}
        fields = [dict(member=dict(name=name, owner=owner, descriptor='J', access=4),
                       reference=False, storage_bytes=8, offset=offset)
                  for name, owner, offset in [('cleanable', 7, 0), ('peer', 8, 8), ('size', 7, 16)]]
        data = {'class': 6, 'payload_bytes': 24, 'reference_prefix': 1, 'fields': fields}
        rows = {6: dict(class_id=6, diagnostic=None, name=F.STRUCTURE, source_sha256='a' * 64,
                        defining_loader='vanilla-application', candidate=data)}
        with patch.object(F.L, 'layout_bindings', return_value=deepcopy(layout)):
            self.assertEqual(F.layout_bindings(classes, rows, {}), layout)
            for row, key, value in [(fields[2], 'offset', 8), (fields[1], 'storage_bytes', 4),
                                    (fields[1]['member'], 'owner', 6), (fields[2]['member'], 'access', 8),
                                    (data, 'payload_bytes', 20), (data, 'reference_prefix', 0),
                                    (classes[F.STRUCTURE]['origin'], 'loader', 'bootstrap')]:
                before = row[key]
                row[key] = value
                self.assertRaises(ValueError, F.layout_bindings, classes, rows, {})
                row[key] = before

    def test_selected_site_and_interface_invocation(self):
        F.validate(self.proof)
        for record, key, value in [(self.proof['request'], 'caller_PC', 19),
                                   (self.proof['caller_sites'][2], 'constant', 12),
                                   (self.proof['caller_sites'][3], 'PC', 25),
                                   (self.proof['helper_call'], 'opcode', 184),
                                   (self.proof['layout']['offsets'], 'BYTES', 8),
                                   (self.proof['layout']['classes'], 'STRUCTURE', 1)]:
            saved = record[key]
            record[key] = value
            self.assertRaises(ValueError, F.validate, self.proof)
            record[key] = saved

    def test_observed_request_is_required(self):
        for key, value in (('argument_types', [3, 5, 4]), ('argument_count', 4), ('argument_array', 1),
                           ('library', 'user32'), ('function_name', 'VerifyVersionInfoA'), ('passed_flags', 0),
                           ('caller_return_in_original_frame', False), ('peer_matches', False),
                           ('library_handle_present', False)):
            proof = deepcopy(self.proof)
            proof['request'][key] = value
            self.assertRaises(ValueError, F.validate, proof)

    def test_java_declaration_and_interface(self):
        for key, value in (('operation', 8), ('descriptor', '()J'), ('access', 265)):
            proof = deepcopy(self.proof)
            proof['entries'][0][key] = value
            self.assertRaises(ValueError, F.validate, proof)
        proof = deepcopy(self.proof)
        proof['callers'][0]['member']['interface'] = True
        self.assertRaises(ValueError, F.validate, proof)
        self.proof['platform_method']['descriptor'] = '(JII)J'
        self.assertRaises(ValueError, F.validate, self.proof)

    def test_only_observed_declaration_is_retired(self):
        selection = dict(selected_runtime_provider_natives={}, selected_methods={},
                         unprovided_diagnostic_symbols=['boom_m90', 'boom_m92'])
        retired = dict(verified=True, retired=[dict(row=100, symbol='boom_m90')])
        new = F.install(selection, self.proof, 'binding', retired)
        self.assertEqual(new['unprovided_diagnostic_symbols'], ['boom_m92'])
        self.assertEqual(len(selection['unprovided_diagnostic_symbols']), 2)
        self.assertRaises(ValueError, F.install, new, self.proof, 'binding', retired)
        retired['retired'][0]['row'] = 99
        self.assertRaises(ValueError, F.install, selection, self.proof, 'binding', retired)

    def test_named_import_and_read_lease(self):
        src = ('option casemap:none\n call jsym_wait\n' + F.S.KERNEL.read_text('utf8')
               + F.L.KERNEL.read_text('utf8') + '\nEND\n')
        out = F.project(src, self.proof)
        self.assertIn('JII_STRUCTURE TEXTEQU <boom_layout6>', out)
        self.assertIn(' mov r9d,10\n jmp ' + F.SERVICE, out)
        body = out.split(F.SERVICE + ' PROC FRAME')[1].split(F.SERVICE + ' ENDP')[0]
        parts = body.split(' call boom_native_memory_service')
        self.assertEqual(len(parts), 3)
        self.assertIn(' call GetProcAddress', parts[0])
        self.assertIn(' mov DWORD PTR [rcx+68],1', parts[0])
        self.assertIn(' call VerifyVersionInfoW', parts[1])
        self.assertIn(' call GetLastError', parts[1])
        self.assertIn(' mov DWORD PTR [rcx+72],9', parts[1])
        self.assertIn(' dec QWORD PTR [r15]', parts[2])
        self.assertRaises(ValueError, F.project, out, self.proof)
        self.assertRaises(ValueError, F.project, src.replace(' call jsym_wait', ''), self.proof)

    def test_report_writer(self):
        previous = (' lea rcx,jat_report_name\n lea rdx,boom_jna_array_transfer_report\n mov r8d,96\n'
                    ' call WriteFile\n cmp eax,96\n call boom_main_jimage_write_report\nEND\n')
        text = F.project_entry(previous)
        self.assertEqual(text.count(' call WriteFile\n'), 2)
        self.assertLess(text.index(' lea rdx,' + F.REPORT), text.index(' call boom_main_jimage_write_report'))
        self.assertRaises(ValueError, F.project_entry, text)
        self.assertRaises(ValueError, F.project_entry, previous.replace(',96\n', ',32\n'))

    def test_result_error_and_counters(self):
        words = [0x49494e4a, 1, 96, 1, 7, 3, 2, 2, 0, 2, 2, 1, 284, 6, 2, 0, (1 << 63) | 7, 35, 1, 0, 0, 0, 0]
        encode = lambda values: struct.pack('<16IQ6I', *values)
        self.assertEqual(F.decode(encode(words))['condition_mask'], words[16])
        self.assertRaises(ValueError, F.decode, encode(words)[:-1])
        for index, value in ((0, 0), (1, 2), (2, 64), (3, 2), (5, 4), (6, 1), (7, 3), (8, 1), (9, 8),
                             (9, 0), (10, 0), (11, 0), (12, 156), (15, 65536), (18, 0), (19, 1150),
                             (20, 3), (21, 1), (22, 1)):
            bad = words.copy()
            bad[index] = value
            self.assertRaises(ValueError, F.decode, encode(bad))
        words[18:20] = [0, 1150]
        self.assertEqual(F.decode(encode(words))['error'], 1150)
        words[19] = 87
        self.assertRaises(ValueError, F.decode, encode(words))


if __name__ == '__main__':
    unittest.main()
