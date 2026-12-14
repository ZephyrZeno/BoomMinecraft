"""Portable source and reporting checks for the Win64 JNA long-return adapter."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'invoke_long', Path(__file__).resolve().parents[1] / 'scripts/jna-invoke-long-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class InvokeLongContract(unittest.TestCase):
    def setUp(self):
        self.classes, self.rows = {}, {}
        names = (*F.LAYOUTS.values(), F.POINTER, 'java/lang/Object')
        for cid, name in enumerate(names, 1):
            loader = 'bootstrap' if name.startswith('java/') else 'vanilla-application'
            origin = dict(sha256=str(cid) * 64, source_id=F.J.JAR, loader=loader)
            self.classes[name] = dict(id=cid, name=name, origin=origin)
            self.rows[cid] = dict(class_id=cid, name=name, source_sha256=origin['sha256'],
                                  defining_loader=loader, diagnostic=None,
                                  candidate={'class': cid, 'fields': [], 'payload_bytes': 0, 'reference_prefix': 0})
        for _, name, owner, field, desc, width in F.FIELDS:
            layout = self.rows[self.classes[name]['id']]['candidate']
            ref = desc.startswith('L')
            layout['fields'].append(dict(offset=layout['payload_bytes'], storage_bytes=width, reference=ref,
                member=dict(owner=self.classes[owner]['id'], name=field, descriptor=desc, access=0)))
            layout['payload_bytes'] += width
            layout['reference_prefix'] += int(ref)
        self.array = dict(id=30, descriptor='[Ljava/lang/Object;', defining_loader='bootstrap',
                          component={'LinkedObject': 7}, stack_type={'MetadataReference': 30})
        layout = self.bind()
        request = dict(original_method=90, caller_UID=91, caller_return_in_original_frame=True,
                       library='kernel32', function_name=F.API, passed_flags=63, stored_flags=63,
                       peer_matches=True, library_handle_present=True, argument_array=30, argument_count=3,
                       argument_types=[3, 4, 5])
        entry = dict(owner=F.J.OWNER, name='invokeLong', descriptor=F.DESCRIPTOR, access=264, operation=9,
                     loader='vanilla-application', source_id=F.J.JAR, diagnostic_row=100, method=90, class_id=89)
        caller = dict(UID=91, Class=F.FUNCTION, name='invoke', descriptor=F.CALLER, opcode=184, PC=25,
                      constant=10, member=dict(owner=F.J.OWNER, name='invokeLong',
                                               descriptor=F.DESCRIPTOR, interface=False))
        self.proof = dict(verified=True, original_declaration=True, entries=[entry], callers=[caller],
                          platform_method=dict(Class=F.KERNEL32, name=F.API, descriptor='(JIB)J'),
                          layout=layout, request=request)

    def bind(self):
        return F.layout_bindings(self.classes, self.rows, self.array)

    def test_layouts_are_derived(self):
        bindings = self.bind()
        self.assertEqual(bindings['classes']['FUNCTION'], 1)
        self.assertEqual(bindings['offsets']['PEER'], 16)
        self.assertEqual(bindings['offsets']['FLAGS'], 24)
        self.assertEqual(bindings['offsets']['HANDLE'], 8)

    def test_wrong_owner_width_and_overlap(self):
        field = self.rows[1]['candidate']['fields'][2]
        for record, key, value in ((field['member'], 'owner', 1), (field['member'], 'access', 8),
                                   (field, 'storage_bytes', 4), (field, 'offset', 17),
                                   (field, 'offset', 8), (field, 'reference', True),
                                   (self.rows[4]['candidate'], 'payload_bytes', 8)):
            saved = record[key]
            record[key] = value
            self.assertRaises(ValueError, self.bind)
            record[key] = saved

    def test_wrong_class_or_array(self):
        for record, key, value in ((self.rows[1], 'source_sha256', '0' * 64), (self.rows[2], 'diagnostic', 'x'),
                                   (self.array, 'descriptor', '[B'), (self.array, 'component', {'LinkedObject': 1}),
                                   (self.classes['java/lang/Byte']['origin'], 'loader', 'vanilla-application')):
            saved = record[key]
            record[key] = value
            self.assertRaises(ValueError, self.bind)
            record[key] = saved

    def test_observed_request_is_required(self):
        for key, value in (('argument_types', [3, 5, 4]), ('argument_count', 4), ('argument_array', 1),
                           ('library', 'user32'), ('function_name', 'VerifyVersionInfoW'), ('passed_flags', 0),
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

    def test_projection_uses_named_import_and_live_reader(self):
        src = 'option casemap:none\n call jsym_wait\n' + F.S.KERNEL.read_text('utf8') + '\nEND\n'
        out = F.project(src, self.proof)
        self.assertIn('JIL_FUNCTION TEXTEQU <boom_layout1>', out)
        self.assertIn('JIL_PEER EQU 16', out)
        self.assertIn(' mov r9d,9\n jmp ' + F.SERVICE, out)
        body = out.split(F.SERVICE + ' PROC FRAME')[1].split(F.SERVICE + ' ENDP')[0]
        self.assertLess(body.index(' inc QWORD PTR [r15]'), body.index(' call GetProcAddress'))
        self.assertLess(body.index(' call GetProcAddress'), body.index(' call VerSetConditionMask'))
        self.assertLess(body.index(' call VerSetConditionMask'), body.index(' dec QWORD PTR [r15]'))
        self.assertRaises(ValueError, F.project, out, self.proof)
        self.assertRaises(ValueError, F.project, src.replace(' call jsym_wait', ''), self.proof)

    def test_report_after_drain(self):
        source = F.S.L.project_entry(' call boom_provider_threads_close\nvpe_native_owners_clear:\n'
                                    'vpe_current_heap_teardown_ready:\nvpe_native_memory_report_done:\n'
                                    ' call boom_main_jimage_write_report\nEND\n')
        previous = F.S.project_entry(source)
        text = F.project_entry(previous)
        self.assertEqual(text.count(' call WriteFile\n'), 3)
        self.assertLess(text.index(' call ' + F.S.L.DRAIN), text.index(' lea rdx,' + F.REPORT))
        self.assertRaises(ValueError, F.project_entry, text)
        self.assertRaises(ValueError, F.project_entry, previous.replace(',64\n', ',32\n'))

    def test_report_preserves_long_result(self):
        words = [0x4c494e4a, 1, 64, 1, 7, 3, 2, 2, 0, 2, 32, 3, 1 << 63, (1 << 63) | 7]
        encode = lambda values: struct.pack('<12I2Q', *values)
        self.assertEqual(F.decode(encode(words))['result'], words[-1])
        self.assertRaises(ValueError, F.decode, encode(words)[:-1])
        for index, value in ((0, 0), (1, 2), (2, 68), (3, 2), (5, 4), (6, 1), (7, 3),
                             (8, 1), (9, 8), (9, 0), (11, 256)):
            bad = words.copy()
            bad[index] = value
            self.assertRaises(ValueError, F.decode, encode(bad))


if __name__ == '__main__':
    unittest.main()
