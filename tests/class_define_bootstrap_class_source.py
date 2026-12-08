"""Whole source inverse and admission-boundary regressions for VM acquisition."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('boot_class_kernel_tests',ROOT/'scripts/class-define-bootstrap-class-source.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)


class BootstrapKernelTests(unittest.TestCase):
    def setUp(self):
        self.before='OPTION CASEMAP:NONE\n.code\nold PROC\n ret\nold ENDP\n'+''' mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 mov r9,QWORD PTR [rdi]
 call cdb_dependencies_and_module
END
'''

    def test_complete_inverse_and_independent_policy_grants(self):
        text,proof=A.project(self.before)
        self.assertEqual(A.restore(text,proof),self.before)
        self.assertEqual(proof['native_policy4_rows_admitted'],0)
        self.assertEqual(proof['trusted_policy5_rows_admitted'],0)
        self.assertIn(' cmp DWORD PTR [r12+16],4\n jne cdb_native_parents_ready',text)
        self.assertFalse(proof['original_Java_Code_execution_admitted'])
        self.assertIn(' call cdb_define_transaction',text)
        self.assertIn(' cmp r12d,128\n jae cdb_ba_gap',text)

    def test_missing_or_duplicated_boundary_is_rejected(self):
        for text in [self.before.replace('call cdb_dependencies_and_module','call another'),self.before+self.before]:
            with self.assertRaises(ValueError):A.project(text)

    def test_reapplying_projection_is_rejected(self):
        text,_=A.project(self.before)
        with self.assertRaises(ValueError):A.project(text)

    def test_inverse_rejects_changed_appended_kernel(self):
        text,proof=A.project(self.before)
        with self.assertRaises(ValueError):A.restore(text.replace(' cmp DWORD PTR [r12+16],5',' cmp DWORD PTR [r12+16],4'),proof)

    def test_each_public_entry_checks_both_Context_channels(self):
        kernel=A.KERNEL.read_text(encoding='utf8')
        for name in ['boom_class_define_bootstrap_class','boom_class_define_bootstrap_acquire','boom_class_define_bootstrap_dependencies']:
            body=kernel.split(name+' PROC',1)[1].split(name+' ENDP',1)[0]
            self.assertTrue('cmp DWORD PTR [rbx],0'in body or'cmp DWORD PTR [rcx],0'in body)
            self.assertTrue('cmp QWORD PTR [rbx+16],0'in body or'cmp QWORD PTR [rcx+16],0'in body)
        self.assertNotIn('call boom_m',kernel)

    def test_entry_projection_accepts_prefixed_and_lowercase_directive(self):
        spec=importlib.util.spec_from_file_location('boot_class_entry_test',ROOT/'tests/bootstrap_class_definition_entry.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        for directive in ['OPTION CASEMAP:NONE','option casemap:none']:
            before='EXTERN already_present:BYTE\n'+directive+'\n.code\n call boom_vm_call_game_main\n test eax,eax\nEND\n'
            text,proof=module.project_entry(before)
            self.assertTrue(proof['complete_Source_inverse']);self.assertTrue(text.startswith('EXTERN already_present:BYTE\n'))
            self.assertEqual(text.count('call boom_vm_call_game_main'),1)

    def test_fixture_uses_register_base_for_indexed_64bit_Context_address(self):
        spec=importlib.util.spec_from_file_location('boot_class_fixture_address_test',ROOT/'tests/bootstrap_class_definition_entry.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        text=module.assembly([dict(class_id=cid,name_id=i)for i,cid in enumerate([4591,4434,5222,4761,4770,5222])])
        self.assertNotIn('[boom_vm_entry_context+rcx]',text)
        self.assertEqual(text.count('lea r10,boom_vm_entry_context'),2)


if __name__=='__main__':unittest.main()
