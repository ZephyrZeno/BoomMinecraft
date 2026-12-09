"""Original declaration, callback and metadata guards; no native/game execution."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


API = load('hostname_contract_tests', ROOT / 'scripts/inet-local-hostname-source.py')
FIX = load('hostname_Class_fixture', ROOT / 'tests/test_stack_trace_elements_source.py')
IR = API.load('verify-translation-ir')


class HostnameSourceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.records = {}
        self.paths = {}
        self.selection = dict(selected_classes=[], selected_methods={}, selected_function_sha256={})
        self.trace = ''
        self.diagnostics = ''
        specs = [(API.HOSTS[0], 'getLocalHostName', '()Ljava/lang/String;', 0x101, None),
                 (API.HOSTS[1], 'getLocalHostName', '()Ljava/lang/String;', 0x101, None)]
        specs += [(owner, name, desc, access, b'\xb1' if name == '<init>' else b'\x01\xb0')
                  for _, owner, name, desc, access in API.CALLBACKS]
        for cid, (owner, name, desc, access, code) in enumerate(specs, 1):
            fields = [('value', '[B', 0x12), ('coder', 'B', 0x12)] if owner == 'java/lang/String' else []
            rec = FIX.record(owner, cid, fields, [dict(name=name, descriptor=desc, access=access, code=code)])
            rec['Class']['origin']['java_class_major'] = 65
            self.records[owner] = rec
            path = Path(self.directory.name) / (str(cid) + '.class')
            path.write_bytes(rec['bytes'])
            self.paths[owner] = path
            uid = cid * 100
            self.selection['selected_classes'].append(dict(class_id=cid, source_sha256=rec['Class']['origin']['sha256']))
            flags = 32 if code is None else 0
            self.trace += (f'boom_trace_method{uid} DWORD {uid},{flags}\n QWORD OFFSET boom_t{cid}\n'
                           f' DWORD {len(code or b"")},{cid}\n QWORD 0\n')
            if code is None:
                row = cid
                self.diagnostics += (f'boom_diagnostic_row{row} DWORD {row},2,{cid},{uid},0,0\n'
                    f'PUBLIC boom_m{uid}\nboom_m{uid} PROC\n lea rdx,boom_diagnostic_row{row}\n'
                    f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m{uid} ENDP\n')
            else:
                self.selection['selected_methods'][str(uid)] = dict(class_id=cid, name=name, descriptor=desc,
                    code_sha256=hashlib.sha256(code).hexdigest(), source_sha256=rec['Class']['origin']['sha256'])
                self.selection['selected_function_sha256']['boom_m' + str(uid)] = '1' * 64
        string = self.records['java/lang/String']
        shape = dict(class_id=3, source_sha256=string['Class']['origin']['sha256'], value_offset=0,
                     coder_offset=8, reference_prefix=1, payload_bytes=9)
        self.layout = copy.deepcopy(string['layout'])
        self.layout_path = Path(self.directory.name) / 'layouts.jsonl'
        self.summary = dict(string_literals=dict(source_layout=shape, compact_strings=True))

    def qualify(self):
        self.layout_path.write_text(json.dumps(self.layout) + '\n', encoding='utf8')
        self.summary['layouts'] = API.A.artifact(self.layout_path)
        outer = self

        class Sources:
            summary = outer.summary

            def lookup(self, loader, name):
                return outer.records[name]['Class'] if loader == 'bootstrap' and name in outer.records else None

            def raw(self, host):
                return IR.Source(outer.records[host['name']]['bytes'])

        def original(summary, host):
            return self.records[host['name']]['bytes'], [API.A.artifact(self.paths[host['name']])]

        with patch.object(API, 'references', return_value=[]), patch.object(API.A, 'original_class', side_effect=original):
            return API.qualify(Sources(), self.selection, self.trace, self.diagnostics, {})

    def test_original_native_and_selected_callbacks(self):
        proof = self.qualify()
        self.assertEqual([row['method'] for row in proof['methods']], [100, 200])
        self.assertEqual({key: row['method'] for key, row in proof['callbacks'].items()},
                         dict(constructor=300, charset=400, encoding=500))
        self.assertFalse(proof['Native_executed'])

    def test_derived_pool_and_independent_native_boundaries(self):
        proof = self.qualify()
        text = API.assembly(proof)
        self.assertIn('DWORD 7,0,8,9', text)
        self.assertIn('HNAM_STRING_CLASS EQU 3', text)
        self.assertNotIn('wtz_m', text)
        self.assertEqual(text.count('call gethostname\n'), 1)
        self.assertIn('hnam_m100_leave:', text)
        self.assertIn('hnam_m200_leave:', text)
        self.assertEqual(API.ENCODINGS[-1], ('utf-16le', 4))

    def test_wrong_native_access(self):
        rec = self.records[API.HOSTS[0]]
        rec['bytes'] = FIX.classfile(API.HOSTS[0], [], [dict(name='getLocalHostName',
            descriptor='()Ljava/lang/String;', access=0x109, code=None)])
        with self.assertRaises(ValueError):
            self.qualify()

    def test_generated_or_transformed_class(self):
        for key in ('generated', 'transformed'):
            self.records[API.HOSTS[0]]['Class']['origin'][key] = dict(kind='fixture')
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.qualify()
            del self.records[API.HOSTS[0]]['Class']['origin'][key]

    def test_foreign_loader(self):
        self.records[API.HOSTS[0]]['Class']['origin']['loader'] = 'application'
        with self.assertRaises(ValueError):
            self.qualify()

    def test_callback_selection_required(self):
        del self.selection['selected_methods']['400']
        with self.assertRaises(ValueError):
            self.qualify()

    def test_callback_real_entry_required(self):
        del self.selection['selected_function_sha256']['boom_m400']
        with self.assertRaises(ValueError):
            self.qualify()

    def test_changed_callback_code_identity(self):
        self.selection['selected_methods']['400']['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.qualify()

    def test_diagnostic_cannot_supply_callback(self):
        self.diagnostics += ('PUBLIC boom_m400\nboom_m400 PROC\n lea rdx,boom_diagnostic_row3\n'
            ' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m400 ENDP\n')
        with self.assertRaises(ValueError):
            self.qualify()

    def test_native_trace_flags_and_diagnostic_category(self):
        original = self.trace
        self.trace = original.replace('boom_trace_method100 DWORD 100,32', 'boom_trace_method100 DWORD 100,0')
        with self.assertRaises(ValueError):
            self.qualify()
        self.trace = original
        self.diagnostics = self.diagnostics.replace('DWORD 1,2,1,100', 'DWORD 1,1,1,100')
        with self.assertRaises(ValueError):
            self.qualify()

    def test_callback_trace_code_length(self):
        self.trace = self.trace.replace(' DWORD 2,4\n', ' DWORD 1,4\n')
        with self.assertRaises(ValueError):
            self.qualify()

    def test_string_scalar_cannot_overlap_reference(self):
        self.summary['string_literals']['source_layout']['coder_offset'] = 0
        with self.assertRaises(ValueError):
            self.qualify()

    def test_string_layout_source_and_field_mapping(self):
        self.layout['candidate']['fields'][1]['offset'] = 7
        with self.assertRaises(ValueError):
            self.qualify()

    def test_selected_class_state_required(self):
        self.selection['selected_classes'] = self.selection['selected_classes'][:-1]
        with self.assertRaises(ValueError):
            self.qualify()

    def test_compact_setting_must_be_explicit_boolean(self):
        self.summary['string_literals']['compact_strings'] = 1
        with self.assertRaises(ValueError):
            self.qualify()

    def test_duplicate_native_owner(self):
        stub = ('PUBLIC boom_m100\nboom_m100 PROC\n lea rdx,boom_diagnostic_row1\n'
                ' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m100 ENDP\n')
        self.diagnostics += stub
        with self.assertRaises(ValueError):
            self.qualify()

    def test_reference_digest_cannot_be_relabelled(self):
        refs = {}
        for name in API.REFERENCES:
            path = Path(self.directory.name) / name
            path.write_bytes(b'independent fixture, not the upstream reference')
            refs[name] = API.A.artifact(path)
        with self.assertRaisesRegex(ValueError, 'Locked upstream'):
            API.references(refs)

    def test_encoding_rule_mutation_rejected(self):
        proof = self.qualify()
        proof['encodings'] = copy.deepcopy(API.ENCODINGS)
        proof['encodings'][-1] = ('utf-16le', 0)
        with self.assertRaises(ValueError):
            API.assembly(proof)

    def test_saved_model_round_trip_preserves_complete_assembly(self):
        proof = self.qualify()
        self.assertEqual(API.assembly(json.loads(json.dumps(proof))), API.assembly(proof))


if __name__ == '__main__':
    unittest.main()
