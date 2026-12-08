import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('named_domain_test', ROOT/'scripts/named-generated-protection-domain-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class OwnedDomainProjectionTests(unittest.TestCase):
    def setUp(self):
        self.prior = ('OPTION CASEMAP:NONE\n.code\n cmp DWORD PTR [r12+16],6\n'
                      ' mov rcx,rbx\n lea rdx,[rsp+144]\n mov r8,QWORD PTR [rsi+64]\n'
                      ' xor r9d,r9d\n call boom_class_protection_domain_service\nEND\n')
        self.pd = 'cpd_pool_valid PROC PRIVATE\n cmp DWORD PTR [rcx+4],3\n ret\ncpd_pool_valid ENDP\n'
        self.access = ('nac_acquire_exclusive PROC PRIVATE\n lock bts QWORD PTR [rcx],63\n ret\nnac_acquire_exclusive ENDP\n'
                       'nac_release_exclusive PROC PRIVATE\n mov QWORD PTR [rcx],0\n ret\nnac_release_exclusive ENDP\n')
        self.fragment = (ROOT/'native/providers/named_generated_bootstrap_domain.asm.inc').read_text(encoding='utf8')

    def project(self):
        return S.project(self.prior, self.pd, self.access, self.fragment)

    def test_complete_inverse_and_only_policy6_hook(self):
        text, proof = self.project()
        self.assertEqual(S.restore(text, proof), self.prior)
        self.assertEqual(text.count(' call cdb_bind_generated_bootstrap_null'), 1)
        self.assertIn('cmp DWORD PTR [r12+16],6\n jne cdb_t_PD_ready', text)
        self.assertTrue(proof['generic_Access_binder_and_Class_PD_reader_unchanged'])
        self.assertFalse(proof['Source_state_seeded'])

    def test_missing_or_duplicate_transaction_seam_fails(self):
        self.prior = self.prior.replace('lea rdx,[rsp+144]', 'lea rdx,[rsp+128]')
        with self.assertRaises(ValueError): self.project()
        self.setUp(); self.prior = self.prior.replace('END\n', self.prior.split('.code\n')[1])
        with self.assertRaises(ValueError): self.project()

    def test_legacy_or_missing_alias_validator_fails(self):
        self.pd = self.pd.replace('[rcx+4],3', '[rcx+4],2')
        with self.assertRaises(ValueError): self.project()
        self.pd = ''
        with self.assertRaises(ValueError): self.project()

    def test_duplicate_native_helper_fails(self):
        self.access += self.access
        with self.assertRaises(ValueError): self.project()

    def test_public_fragment_or_foreign_standalone_unit_fails(self):
        self.fragment = 'PUBLIC bypass\n'+self.fragment
        with self.assertRaises(ValueError): self.project()
        self.setUp(); self.fragment += 'END\n'
        with self.assertRaises(ValueError): self.project()

    def test_mutating_preserved_code_breaks_inverse(self):
        text, proof = self.project()
        with self.assertRaises(ValueError): S.restore(text.replace('lea rdx,[rsp+144]', 'lea rdx,[rsp+128]'), proof)

    def test_native_source_requires_real_token_owner_and_uncommitted_cell(self):
        for check in ['cmp DWORD PTR [r15+20],1', 'cmp rax,QWORD PTR [r15]', 'cmp rax,QWORD PTR [r15+8]',
                      'cmp DWORD PTR [r15+16],ebp', 'cmp QWORD PTR [r15+24],0', 'cmp DWORD PTR [r10+rax*4],0']:
            self.assertIn(check, self.fragment)
        self.assertLess(self.fragment.index('call AcquireSRWLockExclusive'), self.fragment.index('call cdbpd_acquire_exclusive'))
        self.assertLess(self.fragment.index('call cdbpd_release_exclusive'), self.fragment.index('call ReleaseSRWLockExclusive'))

    def test_native_source_does_not_initialize_Class_or_publish_definition(self):
        calls = [line.strip() for line in self.fragment.splitlines() if line.strip().startswith('call ')]
        self.assertEqual(calls, ['call cdb_pool_valid', 'call cdb_row_lookup', 'call cdbpd_pool_valid', 'call AcquireSRWLockExclusive',
                                 'call cdbpd_acquire_exclusive', 'call cdbpd_release_exclusive', 'call ReleaseSRWLockExclusive'])
        self.assertIn('cmp QWORD PTR [r12+40],0', self.fragment)
        self.assertIn('cmp DWORD PTR [rax+rbp*4],ebp', self.fragment)
        self.assertNotIn('mov DWORD PTR [r15+20]', self.fragment)
        self.assertNotIn('mov DWORD PTR [r10+rax*4]', self.fragment)


if __name__ == '__main__':
    unittest.main()
