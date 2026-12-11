"""Source regressions for the real-VM JRT fixture, separate from execution."""
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('jrt_entry_source_fixture',ROOT/'tests/runtime_module_class_loading_entry.py')
A=importlib.util.module_from_spec(s);s.loader.exec_module(A)


class RuntimeModuleEntrySourceTests(unittest.TestCase):
    def test_bare_and_existing_observer_chains_are_preserved(self):
        for tail in [' test eax,eax\n',' mov QWORD PTR [old_main_result],rax\n call old_observer\n']:
            before='EXTERN old:BYTE\noption casemap:none\n.code\n call boom_vm_call_game_main\n'+tail+'END\n'
            text,proof=A.project_entry(before)
            self.assertEqual(text.replace(proof['after'],proof['before'],1).replace(proof['declaration'],'',1),before)
            self.assertIn(tail,text);self.assertEqual(text.count('call boom_vm_call_game_main'),1)
            self.assertFalse(proof['original_Context_writes'])

    def test_missing_duplicate_or_already_projected_entry_is_rejected(self):
        before='OPTION CASEMAP:NONE\n.code\n call boom_vm_call_game_main\nEND\n'
        for value in [before.replace('boom_vm_call_game_main','other'),before+before]:
            with self.assertRaises(ValueError):A.project_entry(value)
        text,_=A.project_entry(before)
        with self.assertRaises(ValueError):A.project_entry(text)

    def test_actual_names_and_bounds_drive_cases(self):
        rows=A.cases(10,40,9);self.assertEqual(len(rows),12)
        self.assertEqual(sum(row[6]for row in rows),3)
        self.assertIn((1,40,0,0,0,7,0),rows)
        self.assertIn((1,10,20,1,0,20,0),rows)
        for args in [(10,10,9),(10,40,10),(10,40,40)]:
            with self.assertRaises(ValueError):A.cases(*args)

    def test_fixture_calls_actual_service_without_replacing_VM_state(self):
        text=A.assembly(dict(class_id=77,name_id=10,defining_loader=1,module=8,policy=1),name_capacity=40,other_name_id=9)
        self.assertIn('call boom_runtime_module_class_find',text)
        self.assertIn('jrt_fixture_report BYTE 1232 DUP(?)',text)
        self.assertNotIn('call cdb_define_transaction',text)
        self.assertNotIn('call boom_java_class_load',text)
        self.assertNotIn('call boom_class_definition_commit',text)
        self.assertNotIn('mov QWORD PTR [boom_vm_entry_context',text)
        self.assertNotIn('[boom_vm_entry_context+rcx]',text)
        self.assertIn('mov DWORD PTR [r13+88],eax',text)
        self.assertIn('mov DWORD PTR [r13+92],eax',text)

    def test_non_JRT_definition_cannot_be_used_for_native_positive(self):
        for change in [dict(defining_loader=0),dict(module=0),dict(policy=0)]:
            row=dict(class_id=77,name_id=10,defining_loader=1,module=8,policy=1);row.update(change)
            with self.assertRaises(ValueError):A.assembly(row,name_capacity=40,other_name_id=9)


if __name__=='__main__':unittest.main()
