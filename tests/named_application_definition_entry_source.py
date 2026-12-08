import importlib.util
from pathlib import Path
import unittest

s=importlib.util.spec_from_file_location('application_entry_test_API',Path(__file__).with_name('named_application_definition_entry.py'));A=importlib.util.module_from_spec(s);s.loader.exec_module(A)


class ApplicationEntryTests(unittest.TestCase):
    def test_second_observer_is_only_after_old_post_Main_observer(self):
        before='option casemap:none\n call boom_vm_call_game_main\n call boom_named_structure_observe\n mov rax,QWORD PTR [boom_named_structure_main_result]\n test eax,eax\n'
        text,proof=A.project_entry(before)
        self.assertTrue(proof['original_game_call_and_return_preserved']);self.assertEqual(proof['definition_helper_calls'],0)
        self.assertIn('call boom_named_structure_observe\n call boom_named_application_observe\n mov rax',text)
        self.assertEqual(text.replace(proof['after'],proof['before'],1).replace(proof['imports'],'',1),before)
    def test_report_reads_second_proxy_and_actual_named_parent_entries(self):
        old=[dict(class_id=i,name_id=n)for i,n in zip([116048,5222,4761,4770],[10,11,12,13])]
        new=[dict(class_id=i,name_id=n,defining_loader=l)for i,n,l in zip([116049,5222,51138,4761],[14,11,15,12],[2,0,2,0])]
        text=A.assembly(old,new)
        self.assertIn('[r10+116049*8]',text);self.assertIn('EXTERN boom_class116049:BYTE',text)
        self.assertNotIn('PUBLIC boom_named_structure_main_result',text)
        self.assertIn('EXTERN boom_named_structure_main_result:QWORD',text)
        self.assertIn('PUBLIC boom_named_application_observe',text)
        self.assertNotIn('call boom_class_define',text)
        self.assertIn('[r10+107196*4]',text)
        self.assertIn('[r11+107197*32+20]',text)
    def test_wrong_entry_boundary_or_parent_set_is_rejected(self):
        with self.assertRaises(ValueError):A.project_entry('option casemap:none\n call Main\n')
        with self.assertRaises(ValueError):A.assembly([],[])
    def test_loader_major_slots_follow_the_supplied_name_capacity(self):
        old=[dict(class_id=i,name_id=n)for i,n in zip([116048,5222,4761,4770],[10,11,12,13])]
        new=[dict(class_id=i,name_id=n,defining_loader=l)for i,n,l in zip([116049,5222,51138,4761],[14,11,15,12],[2,0,1,0])]
        text=A.assembly(old,new,name_capacity=100)
        self.assertIn('[r10+214*4]',text)
        self.assertIn('[r11+115*32+20]',text)
        self.assertIn('[r10+11*4]',text)
        self.assertNotIn('[r10+14*4]',text)
    def test_missing_loader_or_out_of_range_name_is_rejected(self):
        old=[dict(class_id=i,name_id=n)for i,n in zip([116048,5222,4761,4770],[10,11,12,13])]
        new=[dict(class_id=i,name_id=n,defining_loader=l)for i,n,l in zip([116049,5222,51138,4761],[14,11,15,12],[2,0,2,0])]
        for key,value in [('defining_loader',3),('defining_loader',-1),('defining_loader',True),('name_id',100),('name_id',-1)]:
            invalid=[dict(row)for row in new];invalid[0][key]=value
            with self.assertRaises(ValueError):A.assembly(old,invalid,name_capacity=100)
        del new[0]['defining_loader']
        with self.assertRaises(ValueError):A.assembly(old,new,name_capacity=100)


if __name__=='__main__':unittest.main()
