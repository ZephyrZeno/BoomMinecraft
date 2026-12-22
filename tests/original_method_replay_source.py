"""Source-reader regressions, not runtime or missing-Class execution tests."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('original_replay_test_API', ROOT / 'scripts/original-method-replay-source.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)


def fixture(interface=False, *, code=None):
    def utf(value):
        raw = value.encode('utf8')
        return b'\1' + struct.pack('>H', len(raw)) + raw
    cp = [utf('p/Owner'), b'\7\0\1', utf('java/lang/Object'), b'\7\0\3',
          utf('run'), utf('()V'), utf('Code'), utf('p/Missing'), b'\7\0\10',
          utf('absent'), b'\14\0\12\0\6', b'\12\0\11\0\13']
    if interface:
        cp[-1] = b'\13\0\11\0\13'
    if code is None:
        code = b'\xb9\0\x0c\1\0\xb1' if interface else b'\xb8\0\x0c\xb1'
    attribute = struct.pack('>HHI', 0, 0, len(code)) + code + b'\0\0\0\0'
    blob = (b'\xca\xfe\xba\xbe\0\0\0A' + struct.pack('>H', len(cp) + 1) + b''.join(cp)
            + struct.pack('>7H', 33, 2, 4, 0, 0, 1, 9)
            + struct.pack('>4HI', 5, 6, 1, 7, len(attribute)) + attribute + b'\0\0')
    return blob, code


class ReplaySourceTests(unittest.TestCase):
    def setUp(self):
        self.blob, code = fixture()
        digest = hashlib.sha256(self.blob).hexdigest()
        code_sha = hashlib.sha256(code).hexdigest()
        self.classes = [dict(id=0, name='p/Owner', access=33, superclass='java/lang/Object',
                             interfaces=[], method_ids=[0], origin=dict(sha256=digest, java_class_major=65))]
        self.requests = [dict(class_id=0, method_id=0, class_sha256=digest, code_sha256=code_sha,
                              name='run', descriptor='()V')]
        self.binding = dict(label='boom_batch_missing_class_0_12_184', kind='missing_class_resolution',
                            caller_class=0, caller_method=0, constant=12, opcode=184,
                            descriptor='()V', implemented=False, protocol='p/Missing')
        self.report = dict(schema=1, mode='original_method_replay_unlinked',
                           locked_original_inputs_rechecked=True, nominal_ids_preserved=True,
                           runtime_admission_complete=False, full_game_ready=False,
                           requests=1, nominal_classes=1, nominal_methods=1, assembly_emitted=1, failed_methods=0,
                           methods=[dict(class_id=0, class_sha256=digest, original_method_index=0,
                           original_code_bytes=4, assembly=dict(path='pinned-by-caller'),
                           method=dict(id=0, name='run', descriptor='()V', code_sha256=code_sha,
                           assembly_emitted=True, operand_verified=True, stage='assembly_emitted_unlinked',
                           diagnostic=None, references=[dict(pc=0)], bindings=[self.binding], deferred_types=[]))])
        self.asm = '''option casemap:none
EXTERN boom_batch_missing_class_0_12_184:PROC
PUBLIC boom_m0
PUBLIC boom_m0_body
.code
boom_m0 PROC
    jmp boom_m0_body
boom_m0 ENDP
boom_m0_body PROC FRAME
boom_m0_body_L0:
    mov DWORD PTR [rcx+4],0
    mov DWORD PTR [rcx+8],0
    call boom_batch_missing_class_0_12_184
    ret
boom_m0_body ENDP
END
'''
    def qualify(self):
        return API.qualify(self.report, self.requests, self.classes, lambda row: self.blob, lambda ref: self.asm)

    def test_original_code_and_sites_keep_global_identity_without_runtime_claim(self):
        before = copy.deepcopy((self.report, self.requests, self.classes))
        out = self.qualify()
        self.assertEqual(out['original_methods'][0]['Code_hex'], 'b8000cb1')
        self.assertEqual(out['missing_class_call_sites'][0]['PC'], 0)
        self.assertFalse(out['complete_classpath_negative_proven'])
        self.assertFalse(out['method_machine_admitted'])
        self.assertEqual(before, (self.report, self.requests, self.classes))

    def literal(self, opcode, cp):
        tail = b'\xb1' if opcode == 184 else b'\x57\xb1'
        code = bytes([opcode]) + cp.to_bytes(1 if opcode == 18 else 2, 'big') + tail
        self.blob, _ = fixture(code=code)
        record = self.report['methods'][0]
        record['original_code_bytes'] = len(code)
        record['class_sha256'] = self.requests[0]['class_sha256'] = self.classes[0]['origin']['sha256'] = API.sha(self.blob)
        record['method']['code_sha256'] = self.requests[0]['code_sha256'] = API.sha(code)
        label = f'boom_batch_missing_class_0_{cp}_{opcode}'
        self.asm = self.asm.replace(self.binding['label'], label)
        self.binding.update(opcode=opcode, constant=cp, label=label, descriptor='p/Missing')

    def test_ldc_and_ldc_w_require_original_class_constant(self):
        for opcode in (18, 19):
            self.literal(opcode, 9)
            site, = self.qualify()['missing_class_call_sites']
            self.assertEqual((site['PC'], site['binding']['opcode']), (0, opcode))
            self.assertFalse(site['negative_proof_qualified'])

    def indirect(self, opcode=18):
        self.literal(opcode, 9)
        self.classes[0]['origin']['loader'] = 'vanilla-application'
        self.binding.update(protocol='q/Unavailable', resolution_path=[1, 2])
        self.dependencies = {}

        def add(name, parent, interfaces, loader):
            cp = []
            for text in [name, parent, *interfaces]:
                raw = text.encode('ascii')
                cp.extend([b'\1' + struct.pack('>H', len(raw)) + raw,
                           b'\7' + struct.pack('>H', len(cp) + 1)])
            blob = (bytes.fromhex('cafebabe00000041') + struct.pack('>H', 1 + len(cp))
                    + b''.join(cp) + struct.pack('>HHHH', 33, 2, 4 if parent else 0, len(interfaces))
                    + (b'\0\6' if interfaces else b'') + bytes(6))
            cid = len(self.classes)
            self.classes.append(dict(id=cid, name=name, access=33, superclass=parent, interfaces=interfaces,
                                     method_ids=[], origin=dict(loader=loader, sha256=API.sha(blob),
                                                                 java_class_major=65)))
            self.dependencies[cid] = blob

        add('p/Missing', 'p/Base', [], 'vanilla-application')
        add('p/Base', 'java/lang/Object', ['q/Unavailable'], 'platform')
        add('java/lang/Object', '', [], 'bootstrap')
        self.report['nominal_classes'] = len(self.classes)

    def checked_indirect(self):
        return API.qualify(self.report, self.requests, self.classes,
                           lambda row: self.dependencies.get(row['id'], self.blob), lambda ref: self.asm)

    def test_missing_interface_preserves_the_present_owner_and_defining_loaders(self):
        for opcode in (18, 19, 187, 189, 192, 193):
            self.setUp()
            self.indirect(opcode)
            call, = self.checked_indirect()['missing_class_call_sites']
            self.assertEqual([r['internal_name'] for r in call['definition_path']], ['p/Missing', 'p/Base'])
            self.assertEqual(call['definition_path'][-1]['defining_loader'], 'platform')
            self.assertEqual(call['binding']['protocol'], 'q/Unavailable')
            self.assertFalse(call['negative_proof_qualified'])

    def test_missing_interface_requires_the_entire_original_path(self):
        self.indirect()
        for path in ([], [1], [1, 2, 1], [2, 1], [1, 3], [True, 2], [1, 999]):
            self.binding['resolution_path'] = path
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.checked_indirect()
        self.binding['resolution_path'] = [1, 2]
        self.binding['protocol'] = 'q/Wrong'
        self.assertRaises(ValueError, self.checked_indirect)
        del self.binding['resolution_path']
        self.binding['protocol'] = self.binding['descriptor']
        self.assertRaises(ValueError, self.checked_indirect)

    def test_missing_interface_checks_both_original_definitions(self):
        self.indirect()
        for cid in (1, 2, 3):
            blob = self.dependencies[cid]
            self.dependencies[cid] = blob[:-1] + b'\1'
            self.assertRaises(ValueError, self.checked_indirect)
            self.dependencies[cid] = blob
        self.classes[2]['interfaces'] = ['q/Changed']
        self.binding['protocol'] = 'q/Changed'
        self.assertRaises(ValueError, self.checked_indirect)

    def test_member_reference_cannot_claim_an_unverified_supertype_chain(self):
        self.binding['resolution_path'] = [0]
        self.assertRaises(ValueError, self.qualify)

    def test_present_member_owner_requires_the_exact_class_path_and_member_signature(self):
        self.indirect()
        self.literal(184, 12)
        self.binding.update(descriptor='()V', resolution_owner='p/Missing')
        site, = self.checked_indirect()['missing_class_call_sites']
        self.assertEqual(site['binding']['descriptor'], '()V')
        self.assertEqual([r['class_id'] for r in site['definition_path']], [1, 2])
        expected = self.binding.copy()
        for changes in (dict(resolution_owner='p/Base', resolution_path=[2]),
                        dict(resolution_path=[1]), dict(descriptor='()I'),
                        dict(protocol='p/Missing'), dict(resolution_owner=None)):
            self.binding.update(expected)
            self.binding.update(changes)
            self.assertRaises(ValueError, self.checked_indirect)
        self.binding.update(expected)
        del self.binding['resolution_path']
        self.assertRaises(ValueError, self.checked_indirect)
        del self.binding['resolution_owner']
        self.binding['protocol'] = 'p/Missing'
        self.assertRaises(ValueError, self.checked_indirect)

    def test_class_reference_cannot_borrow_a_member_owner(self):
        self.indirect()
        self.binding['resolution_owner'] = 'p/Missing'
        self.assertRaises(ValueError, self.checked_indirect)

    def test_ldc_rejects_missing_target_or_member_constant(self):
        self.literal(18, 9)
        self.binding['descriptor'] = 'Ljava/lang/Class;'
        self.assertRaises(ValueError, self.qualify)
        self.literal(19, 12)
        self.assertRaises(ValueError, self.qualify)

    def test_allocations_and_casts_resolve_class_constants(self):
        for opcode in (187, 189, 192, 193):
            with self.subTest(opcode=opcode):
                self.literal(opcode, 9)
                site, = self.qualify()['missing_class_call_sites']
                self.assertEqual((site['PC'], site['binding']['opcode']), (0, opcode))
                self.assertFalse(site['negative_proof_qualified'])
                self.binding['protocol'] = 'p/Other'
                self.assertRaises(ValueError, self.qualify)
                self.binding['protocol'] = 'p/Missing'

    def test_new_and_checkcast_reject_member_constants(self):
        for opcode in (187, 192):
            self.literal(opcode, 12)
            self.assertRaises(ValueError, self.qualify)

    def test_changed_raw_source_is_rejected(self):
        self.blob = self.blob[:-1] + b'\1'
        with self.assertRaises(ValueError): self.qualify()

    def test_serializer_may_omit_an_empty_deferred_type_list(self):
        self.report['methods'][0]['method'].pop('deferred_types')
        self.assertEqual(self.qualify()['original_methods'][0]['deferred_types'], [])

    def test_code_and_owner_are_not_taken_on_trust_from_receipt(self):
        self.requests[0]['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError): self.qualify()
        self.requests[0]['code_sha256'] = self.report['methods'][0]['method']['code_sha256']
        self.classes[0]['method_ids'] = [1]
        with self.assertRaises(ValueError): self.qualify()

    def test_duplicate_or_omitted_request_result_is_rejected(self):
        self.report['methods'].append(copy.deepcopy(self.report['methods'][0]))
        with self.assertRaises(ValueError): self.qualify()
        self.report['methods'] = []
        with self.assertRaises(ValueError): self.qualify()

    def test_missing_class_binding_never_becomes_implemented(self):
        self.binding['implemented'] = True
        with self.assertRaises(ValueError): self.qualify()

    def test_binding_must_match_original_constant_pool(self):
        self.binding['protocol'] = 'p/Invented'
        with self.assertRaises(ValueError): self.qualify()

    def test_interface_operand_uses_original_constant_and_preserves_its_encoding(self):
        self.blob, code = fixture(interface=True)
        digest, code_sha = hashlib.sha256(self.blob).hexdigest(), hashlib.sha256(code).hexdigest()
        self.classes[0]['origin']['sha256'] = digest
        self.requests[0].update(class_sha256=digest, code_sha256=code_sha)
        row = self.report['methods'][0]
        row.update(class_sha256=digest, original_code_bytes=len(code))
        row['method']['code_sha256'] = code_sha
        self.binding.update(label='boom_batch_missing_class_0_12_185', opcode=185)
        self.asm = self.asm.replace('_12_184', '_12_185')
        self.assertEqual(self.qualify()['missing_class_call_sites'][0]['binding']['opcode'], 185)

    def test_identical_repeated_binding_is_retained_but_contradictions_fail(self):
        bindings = self.report['methods'][0]['method']['bindings']
        bindings.append(copy.deepcopy(self.binding))
        self.assertEqual(len(self.qualify()['original_methods'][0]['bindings']), 2)
        bindings[-1]['descriptor'] = '(I)V'
        with self.assertRaises(ValueError): self.qualify()

    def test_missing_class_call_must_remain_at_its_original_pc(self):
        self.asm = self.asm.replace('_body_L0:', '_body_L3:')
        with self.assertRaises(ValueError): self.qualify()

    def test_context_uid_and_pc_cannot_be_rewritten(self):
        self.asm = self.asm.replace('[rcx+8],0', '[rcx+8],99')
        with self.assertRaises(ValueError): self.qualify()

    def test_missing_extern_or_unrecognized_procedure_is_rejected(self):
        self.asm = self.asm.replace('EXTERN boom_batch_missing_class_0_12_184:PROC', '')
        with self.assertRaises(ValueError): self.qualify()
        self.setUp()
        self.asm += '\ninvented PROC\n ret\ninvented ENDP\n'
        with self.assertRaises(ValueError): self.qualify()

    def test_false_runtime_claim_and_count_are_rejected(self):
        self.report['runtime_admission_complete'] = True
        with self.assertRaises(ValueError): self.qualify()
        self.report['runtime_admission_complete'] = False
        self.report['assembly_emitted'] = 2
        with self.assertRaises(ValueError): self.qualify()

    def test_failed_methods_stay_explicit_and_contribute_no_code(self):
        row = self.report['methods'][0]
        row['assembly'] = None
        row['method'].update(assembly_emitted=False, diagnostic='original verifier failure')
        self.report.update(assembly_emitted=0, failed_methods=1)
        out = self.qualify()
        self.assertEqual(out['original_methods'], [])
        self.assertEqual(out['failed_methods'], [dict(UID=0, diagnostic='original verifier failure')])
        row['method']['diagnostic'] = None
        with self.assertRaises(ValueError): self.qualify()


if __name__ == '__main__':
    unittest.main()
