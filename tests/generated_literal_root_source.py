import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('literal_root_test_API',ROOT/'scripts/generated-literal-root-source.py');A=importlib.util.module_from_spec(s);s.loader.exec_module(A)


class LiteralRootTests(unittest.TestCase):
    def setUp(self):
        self.model=dict(schema='generated_original_String_literals_v1',root_symbol='new_roots',root_cells=2,unique_values=[[1]],roots_registered=False,root_registration_required=True)
        self.before='''option casemap:none
.const
boom_selected_provider_root_spans LABEL QWORD
 QWORD OFFSET old_roots,2
PUBLIC boom_selected_provider_root_span_count
boom_selected_provider_root_span_count QWORD 1
boom_selected_provider_root_cell_count QWORD 2
.code
original_Main PROC
 ret
original_Main ENDP
boom_provider_native_roots_full_snapshot PROC FRAME
 sub rsp,104
 .allocstack 104
 .endprolog
 lea rax,base_roots
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],1
 lea rax,other_roots
 mov QWORD PTR [rsp+64],rax
 mov QWORD PTR [rsp+72],1
 lea rax,old_roots
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+88],2
 lea rcx,[rsp+48]
 mov edx,3
 call boom_provider_native_roots_snapshot
 add rsp,104
 ret
boom_provider_native_roots_full_snapshot ENDP
END
'''
    def test_complete_inverse_and_both_span_directories(self):
        text,p=A.project(self.before,self.model,3)
        self.assertEqual(A.restore(text,p),self.before);self.assertEqual(p['span_count'],4)
        self.assertIn(' QWORD OFFSET new_roots,2',text)
        self.assertIn('mov QWORD PTR [rsp+96],rax',text)
        self.assertIn('mov QWORD PTR [rsp+104],2',text)
        self.assertIn('sub rsp,120\n .allocstack 120',text)
        self.assertIn('original_Main PROC\n ret\noriginal_Main ENDP',text)
    def test_missing_old_span_store_or_wrong_actual_count_is_rejected(self):
        with self.assertRaises(ValueError):A.project(self.before.replace(' mov QWORD PTR [rsp+72],1\n',''),self.model,3)
        with self.assertRaises(ValueError):A.project(self.before,self.model,4)
    def test_wrong_root_shape_and_duplicate_bank_are_rejected(self):
        self.model['root_cells']=1
        with self.assertRaises(ValueError):A.project(self.before,self.model,3)
        self.model['root_cells']=2;self.model['root_symbol']='old_roots'
        with self.assertRaises(ValueError):A.project(self.before,self.model,3)
    def test_mismatched_existing_selected_counts_are_rejected(self):
        with self.assertRaises(ValueError):A.project(self.before.replace('cell_count QWORD 2','cell_count QWORD 3'),self.model,3)
    def test_inverse_catches_unrelated_procedure_changes(self):
        text,p=A.project(self.before,self.model,3)
        with self.assertRaises(ValueError):A.restore(text.replace('original_Main PROC\n ret','original_Main PROC\n nop\n ret'),p)


if __name__=='__main__':unittest.main()
