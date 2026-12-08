"""Exact field-map data edits with inherited-offset rejection cases."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('named_map_tests',ROOT/'scripts/named-generated-inherited-field-source.py')
API=importlib.util.module_from_spec(spec);spec.loader.exec_module(API)


class InheritedMapTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        path=Path(self.temp.name)/'input.asm'
        self.original='''option casemap:none
.const
boom_batch_field_record81 DWORD 0464D4150h,1,1,8,1,0
 QWORD OFFSET boom_batch_field_rows81
boom_batch_field_rows81 LABEL DWORD
 DWORD 2,0
.code
boom_field_map81 PROC
 lea r8,boom_batch_field_record81
 lea r9,boom_runtime_type_map
 jmp boom_field_address
boom_field_map81 ENDP
END
'''
        path.write_text(self.original,encoding='utf8',newline='\n')
        self.unit=dict(role='retained-fmap',assembly=API.R.artifact(path),object=API.R.artifact(path))
        self.record=dict(definition_profile='ordinary-generated-named-Class-v1',hidden=False,type_id=4,
            inherited_fields=[dict(member=dict(owner=2,index=3),offset=0,storage_bytes=8,reference=True)])
        self.binding=dict(kind='InstanceField',field_id=81,holder=2,declared_slot=3,offset=0,storage_bytes=8)

    def project(self):return API.project(self.unit,self.record,self.binding)

    def test_only_receiver_count_and_tail_change(self):
        plan,model=self.project()
        self.assertTrue(plan['exact_complete_source_inverse'])
        self.assertEqual(len(plan['edits']),2)
        self.assertEqual((model['previous_receiver_count'],model['receiver_count']), (1,2))
        self.assertEqual(model['address_map_id'],81)
        self.assertIn(' DWORD 2,0\n DWORD 4,0\n.code',plan['text'])
        self.assertEqual(plan['text'].split('.code\n')[1],self.original.split('.code\n')[1])

    def test_wrong_owner_slot_and_offset_rejected(self):
        for key,value in [('holder',1),('declared_slot',2),('offset',8),('storage_bytes',4)]:
            saved=copy.deepcopy(self.binding);self.binding[key]=value
            with self.assertRaises(ValueError):self.project()
            self.binding=saved

    def test_duplicate_and_existing_receiver_rejected(self):
        self.record['inherited_fields']*=2
        with self.assertRaises(ValueError):self.project()
        self.record['inherited_fields']=self.record['inherited_fields'][:1]
        self.record['type_id']=2
        with self.assertRaises(ValueError):self.project()

    def test_changed_mapper_body_and_count_are_rejected(self):
        for before,after in [('1,1,8,1,0','1,2,8,1,0'),('jmp boom_field_address','ret')]:
            path=Path(self.unit['assembly']['path']);path.write_text(self.original.replace(before,after),encoding='utf8',newline='\n')
            self.unit['assembly']=API.R.artifact(path)
            with self.assertRaises(ValueError):self.project()


if __name__=='__main__':unittest.main()
