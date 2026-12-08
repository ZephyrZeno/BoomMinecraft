"""Structural native definition is not executable-policy or startup admission."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    s = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


S = load('named_structure_test_API', ROOT / 'scripts/named-structure-definition-source.py')
F = load('named_structure_Class_fixture', ROOT / 'tests/named_generated_class_namespace_source.py')


class QualificationTests(unittest.TestCase):
    def setUp(self):
        self.raw = F.class_bytes('p/Generated', 'java/lang/Object', 33, methods=[('run', 9)])
        sha = hashlib.sha256(self.raw).hexdigest(); code_sha = hashlib.sha256(b'\xb1').hexdigest()
        method = dict(id=10, ordinal=0, name='run', descriptor='()V', access=9, code_sha256=code_sha)
        self.record = dict(type_id=3, class_id=3, definition_profile=S.N.PROFILE, hidden=False, class_data_present=False,
                           runtime_admission_complete=False, source_sha256=sha, raw_class_name='p/Generated',
                           runtime_class_name='p.Generated', defined_name='p.Generated', access_domain_alias=3,
                           ordinary_name_has_no_hidden_suffix=True, fields=[], methods=[method],
                           class_mirror=dict(type_id=3, loader=0, module=65, flags=0, major=65, raw_access=33))
        body = dict(max_stack=0, max_locals=0, code_length=1, instructions=list(S.V.stream(b'\xb1')), handlers=[],
                    blocks=[dict(start=0, end=1, first_instruction=0, instruction_count=1, successors=[], handlers=[])],
                    contains_legacy_subroutines=False)
        self.template = dict(name='p/Generated', superclass='java/lang/Object', interfaces=[], major=65, access=33, fields=[], key='key',
                             methods=[dict(method, body=body)])
        asm = 'boom_m10 PROC\n ret\nboom_m10 ENDP\n'
        emitted = dict(ordinal=0, method_uid=10, name='run', descriptor='()V', access=9, original_code_sha256=code_sha,
                       original_pcs=[0], assembly=asm, assembly_sha256=hashlib.sha256(asm.encode()).hexdigest())
        self.emission = dict(schema=1, bytecode_type_verified=True, assembly_emitted=True, native_providers_linked=False,
                             runtime_admission_complete=False, runtime_type_id=3, logical_class_id=3, template_key='key', methods=[emitted],
                             assembly=asm, assembly_sha256=emitted['assembly_sha256'], pending_provider_methods=[77])
    def qualify(self): return S.qualify(self.record, self.template, self.emission, self.raw)

    def test_pending_provider_identity_survives_structural_qualification(self):
        before = copy.deepcopy((self.record, self.template, self.emission))
        q = self.qualify()
        self.assertEqual(q['policy'], 6); self.assertEqual(q['pending_provider_methods'], [77])
        self.assertFalse(q['Java_execution_admitted']); self.assertFalse(q['class_initialization_admitted'])
        self.assertFalse(q['executable_policy4_granted']); self.assertFalse(q['VM_definition_executed'])
        self.assertEqual(before, (self.record, self.template, self.emission))

    def test_hidden_loader_module_pd_and_header_mismatch_fail(self):
        original = copy.deepcopy(self.record)
        for mutation in [lambda r: r.update(hidden=True), lambda r: r.update(class_data_present=True),
                         lambda r: r['class_mirror'].update(loader=2), lambda r: r['class_mirror'].update(module=0),
                         lambda r: r.update(access_domain_alias=2), lambda r: r.update(defined_name='p.Other')]:
            self.record = copy.deepcopy(original); mutation(self.record)
            with self.assertRaises(ValueError): self.qualify()

    def test_complete_original_code_pc_and_handlers_are_required(self):
        saved = copy.deepcopy(self.template)
        self.template['methods'][0]['body']['instructions'][0]['opcode'] = 0
        with self.assertRaises(ValueError): self.qualify()
        self.template = saved
        self.emission['methods'][0]['original_pcs'] = []
        with self.assertRaises(ValueError): self.qualify()

    def test_missing_method_native_declaration_and_source_digest_fail(self):
        self.record['methods'] = []
        with self.assertRaises(ValueError): self.qualify()
        self.setUp(); self.record['source_sha256'] = '0' * 64
        with self.assertRaises(ValueError): self.qualify()
        self.setUp(); self.emission['methods'][0]['original_code_sha256'] = '0' * 64
        with self.assertRaises(ValueError): self.qualify()

    def test_false_emission_runtime_admission_is_rejected(self):
        self.emission['runtime_admission_complete'] = True
        with self.assertRaises(ValueError): self.qualify()

    def test_only_one_matching_policy_zero_row_is_changed(self):
        q = self.qualify()
        row = dict(class_id=3, policy=0, ordinary_generated=True, executable_admission_pending=True, name='p/Generated',
                   defining_loader=0, module=65, original_Class_SHA256=q['original_Class_SHA256'], definition_state_initialized=False)
        old = dict(rows=[dict(class_id=0, policy=0), row], Source_epoch=1)
        new = S.admit_definition(old, q)
        self.assertEqual(old['rows'][1]['policy'], 0); self.assertEqual(new['rows'][1]['policy'], 6)
        self.assertEqual(new['rows'][0], old['rows'][0]); self.assertTrue(new['rows'][1]['executable_admission_pending'])
        old['rows'][1]['policy'] = 4
        with self.assertRaises(ValueError): S.admit_definition(old, q)
        old['rows'][1]['policy'] = 0; old['rows'].append(copy.deepcopy(row))
        with self.assertRaises(ValueError): S.admit_definition(old, q)


class KernelProjectionTests(unittest.TestCase):
    def setUp(self):
        self.original = ('option casemap:none\n.code\n'
                         'boom_class_define_bootstrap_acquire PROC\n ret\nboom_class_define_bootstrap_acquire ENDP\n'
                         ' cmp DWORD PTR [r12+16],4\n je cdb_native_bootstrap_policy\n'
                         ' cmp DWORD PTR [r12+16],4\n jne cdb_native_parents_ready\n'
                         ' cmp DWORD PTR [r12+16],4\n jne cdb_bd_gap\nEND\n')
    def test_whole_inverse_preserves_all_existing_transaction_bytes(self):
        text, proof = S.project(self.original)
        self.assertEqual(S.restore(text, proof), self.original)
        self.assertEqual(text.count('cmp DWORD PTR [r12+16],6'), 3)
        self.assertFalse(proof['class_initialization_requested']); self.assertTrue(proof['policy4_semantics_unchanged'])
    def test_wrong_prior_kernel_and_duplicate_site_fail(self):
        with self.assertRaises(ValueError): S.project(self.original.replace('jne cdb_bd_gap', 'jne other'))
        with self.assertRaises(ValueError): S.project(self.original.replace('END\n', ' cmp DWORD PTR [r12+16],4\n jne cdb_bd_gap\nEND\n'))
    def test_mutated_result_does_not_restore_a_different_old_kernel(self):
        text, proof = S.project(self.original)
        with self.assertRaises(ValueError): S.restore(text.replace(' ret\n', ' xor eax,eax\n ret\n'), proof)


if __name__ == '__main__': unittest.main()
