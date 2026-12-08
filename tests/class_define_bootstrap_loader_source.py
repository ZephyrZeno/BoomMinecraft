"""Source-preserving bootstrap native-loader extension, without VM admission."""
import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('bootstrap_definition_Source',ROOT/'scripts/class-define-bootstrap-loader-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
BASE='OPTION CASEMAP:NONE\nEXTERN unchanged:PROC\n.code\n'+''.join(a for a,_ in S.changes())+'unchanged_VM_entry PROC\n ret\nunchanged_VM_entry ENDP\nEND\n'
class SourceTests(unittest.TestCase):
    def test_whole_roundtrip(self):
        text,proof=S.project(BASE);self.assertEqual(S.restore(text,proof),BASE);self.assertIn('unchanged_VM_entry PROC\n ret\nunchanged_VM_entry ENDP',text)
    def test_bootstrap_has_no_Java_loader_initialization(self):
        text,_=S.project(BASE);block=text.split('cdb_native_bootstrap_loader:',1)[1].split('cdb_native_loader_ready:',1)[0];self.assertNotIn('call ',block);self.assertIn('cmp QWORD PTR [rax],0',block)
    def test_native_policy_is_separate(self):
        text,proof=S.project(BASE);self.assertEqual((proof['bootstrap_native_policy'],proof['old_nonnull_policy'],proof['old_bootstrap_reference_policy']),(4,1,0));self.assertIn('cmp DWORD PTR [r12+16],0\n je cdb_gap',text)
    def test_bootstrap_PD_compares_original_argument(self):
        text,_=S.project(BASE);block=text.split('cdb_t_native_boot_PD:',1)[1].split('cdb_t_boot_PD:',1)[0];self.assertIn('cmp rax,QWORD PTR [rdi+40]',block);self.assertNotIn('call ',block);self.assertIn('jmp cdb_t_commit',block)
    def test_each_missing_boundary_rejected(self):
        for before,_ in S.changes():
            with self.subTest(before=before):
                with self.assertRaises(ValueError):S.project(BASE.replace(before,'; changed boundary\n'))
    def test_each_duplicate_boundary_rejected(self):
        for before,_ in S.changes():
            with self.subTest(before=before):
                with self.assertRaises(ValueError):S.project(BASE+before)
    def test_inverse_rejects_modified_guard(self):
        text,proof=S.project(BASE)
        with self.assertRaises(ValueError):S.restore(text.replace('cmp QWORD PTR [rax],0','cmp QWORD PTR [rax],1'),proof)
    def test_formal_kernel_is_exact_projection(self):
        current=(ROOT/'native/providers/class_define_builtin.asm.inc').read_text();prior=current
        for before,after in reversed(S.changes()):self.assertEqual(prior.count(after),1);prior=prior.replace(after,before)
        text,proof=S.project(prior);self.assertEqual(text,current);self.assertEqual(S.restore(text,proof),prior)
if __name__=='__main__':unittest.main()
