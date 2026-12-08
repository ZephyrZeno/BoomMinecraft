"""Source-bound acquisition wiring, not native/game or race-case acceptance."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('archive_dependency_source_API',ROOT/'scripts/class-archive-dependency-source.py');A=importlib.util.module_from_spec(s);s.loader.exec_module(A)


class ArchiveDependencyTests(unittest.TestCase):
    def setUp(self):self.previous=(ROOT/'native/providers/class_shared_archive.asm.inc').read_text(encoding='utf8')+'\nEND\n'
    def test_entry_preserves_current_owner_lifetime_and_failure_cleanup(self):
        text,proof=A.derive_entry(self.previous)
        self.assertIn('call csar_dependency',text);self.assertNotIn('call csar_acquire_row',text)
        self.assertNotIn('call boom_class_loading_find',text)
        self.assertTrue(proof['original_owner_heap_cookie_epoch_and_cleanup_retained'])
        self.assertIn('cmp eax,3',text);self.assertIn('cmp QWORD PTR [r10+rax*8],0',text)
        self.assertIn('cmp QWORD PTR [csar_control+24],r9',text)
    def test_explicit_fragment_and_whole_previous_unit_are_exact(self):
        fragment,proof=A.derive_entry(self.previous);text,p=A.project_archive(self.previous,fragment)
        self.assertEqual((ROOT/'native/providers/class_archive_dependency.asm.inc').read_text(encoding='utf8'),fragment)
        self.assertEqual(text.replace(p['addition'],'',1),self.previous)
        self.assertEqual(p['new_oop_roots'],0);self.assertFalse(p['new_mutable_state'])
        self.assertIn('call csar_dependency',text)
    def test_changed_fragment_duplicate_entry_or_missing_owner_guard_is_rejected(self):
        fragment,proof=A.derive_entry(self.previous)
        with self.assertRaises(ValueError):A.project_archive(self.previous,fragment.replace('cmp eax,3','cmp eax,4'))
        with self.assertRaises(ValueError):A.project_archive(self.previous+fragment,fragment)
        with self.assertRaises(ValueError):A.derive_entry(self.previous.replace(' lock cmpxchg DWORD PTR [csar_control],edi\n',''))
    def test_definition_only_changes_nonnull_acquisition_branch(self):
        lookup=' mov r8d,DWORD PTR [rdx+4]\n mov r9d,DWORD PTR [rdx]\n mov rdx,rax\n mov rcx,rbx\n call boom_class_loading_find\n'
        previous='OPTION CASEMAP:NONE\n.code\ncdb_dependencies_and_module PROC PRIVATE FRAME\n'+lookup+' cmp DWORD PTR [rbx],0\n jne cdb_d_fail\n cmp QWORD PTR [rbx+16],0\n jne cdb_d_fail\ncdb_dependencies_and_module ENDP\nEND\n'
        text,proof=A.project_definition(previous)
        self.assertEqual(text.removeprefix(proof['extern_prefix']).replace(proof['after'],proof['before'],1),previous)
        self.assertIn('mov r8d,DWORD PTR [rsp+40]',text);self.assertIn('mov r9d,DWORD PTR [rdi+8]',text)
        self.assertIn('cdb_d_original_bootstrap_lookup:\n call boom_class_loading_find',text)
        self.assertTrue(proof['post_call_Context_and_canonical_Class_checks_unchanged'])
        self.assertFalse(proof['coverage_granted'])
    def test_changed_definition_lookup_or_already_extended_unit_is_rejected(self):
        with self.assertRaises(ValueError):A.project_definition('cdb_dependencies_and_module PROC PRIVATE FRAME\n ret\ncdb_dependencies_and_module ENDP\nEND\n')
        with self.assertRaises(ValueError):A.project_definition(A.ENTRY)


if __name__=='__main__':unittest.main()
