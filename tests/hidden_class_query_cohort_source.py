"""Synthetic directory tests for independent cohort, row-width and ID counts."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import importlib.util,tempfile,unittest

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('hidden_query_cohort_tests',ROOT/'scripts/hidden-class-query-cohort-source.py')
Q=importlib.util.module_from_spec(s);s.loader.exec_module(Q)

class QueryCohortTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(prefix='query-cohort-test-',dir=ROOT/'.boom');self.folder=Path(self.temporary.name)
        self.assertTrue(self.folder.resolve().is_relative_to((ROOT/'.boom').resolve()))
    def tearDown(self):self.temporary.cleanup()
    def units(self,old):
        definitions=[
            ('enclosing-method-service',f'boom_enclosing_method_pool DWORD 0454E434Dh,1,{old},32\nencm_rows LABEL BYTE\n',' DWORD 0,4294967295\n QWORD 0,0\n DWORD 0,0\n','encm_END LABEL BYTE\n'),
            ('declaring-class-service',f'boom_declaring_class_pool DWORD 044434C52h,1,{old},32\ndclr_rows LABEL BYTE\n',' DWORD 0,4294967295\n QWORD 0\n DWORD 0,0\n QWORD 0\n','dclr_END LABEL BYTE\n'),
            ('class-raw-annotations-service',f'boom_class_raw_annotations_pool DWORD 04E4E4152h,1,64,{old}\nboom_class_raw_annotations_rows LABEL BYTE\n',' DWORD 1,0\n QWORD 0\n','boom_class_raw_annotations_bytes LABEL BYTE\n'),
            ('class-permitted-subclasses-service',f'boom_class_permitted_subclasses_pool DWORD 043535043h,1,80,{old}\nboom_class_permitted_subclasses_rows LABEL BYTE\n',' DWORD 1,0\n QWORD 0\n','boom_class_permitted_subclasses_ids LABEL DWORD\n'),
            ('class-interfaces-service',f'boom_class_interfaces_pool DWORD 043464943h,1,80,{old}\n DWORD 3,16,7,0\nboom_class_interfaces_rows LABEL BYTE\n',' DWORD 1,0\n QWORD 3\n','boom_class_interfaces_ids LABEL DWORD\n DWORD 11,12,13\n')]
        units={};object_=self.folder/'synthetic.obj';object_.write_bytes(b'Source fixture, not COFF')
        for role,header,row,tail in definitions:
            path=self.folder/(role+'.asm');path.write_text(header+row*old+tail+'END\n',encoding='utf8',newline='\n')
            units[role]=dict(role=role,assembly=Q.R.artifact(path),object=Q.R.artifact(object_))
        return units
    def cohort(self,namespace):
        old,new=namespace['old_type_capacity'],namespace['type_capacity']
        records=[dict(type_id=i,class_file=dict(path='Source-only synthetic Class',digest=dict(size=0,sha256='0'*64)))for i in range(old,new)]
        return records,SimpleNamespace(name='java/lang/invoke/LambdaForm$MH',attrs=[],interfaces=[])
    def test_every_directory_appends_cohort_size_not_row_width(self):
        for count in (1,3,4,8,9):
            with self.subTest(count=count):
                units=self.units(2);ns=dict(old_type_capacity=2,type_capacity=2+count,slots=[{}]*count)
                with patch.dict(Q._project.__globals__,cohort=self.cohort):plans,model=Q.project_units(ns,units)
                self.assertEqual(len(plans),5);self.assertTrue(model['all_five_complete_physical_directories'])
                for plan in plans:self.assertEqual(Q.row_counts(plan['text'],plan['role']),2+count)
                interface=next(p['text']for p in plans if p['role']=='class-interfaces-service')
                self.assertIn(' DWORD 3,16,7,0\n',interface);self.assertIn(' DWORD 11,12,13\n',interface)
    def test_incomplete_source_rows_are_rejected_not_zero_filled(self):
        units=self.units(2);role='class-raw-annotations-service';path=Path(units[role]['assembly']['path'])
        path.write_text(path.read_text(encoding='utf8').replace(' DWORD 1,0\n QWORD 0\n','',1),encoding='utf8',newline='\n');units[role]['assembly']=Q.R.artifact(path)
        with self.assertRaises(ValueError):Q.project_units(dict(old_type_capacity=2,type_capacity=10,slots=[{}]*8),units)
    def test_partial_row_and_duplicate_directory_are_rejected(self):
        role='class-raw-annotations-service';start='boom_class_raw_annotations_rows LABEL BYTE\n';end='boom_class_raw_annotations_bytes LABEL BYTE\n'
        with self.assertRaises(ValueError):Q.row_counts(start+' DWORD 1,0\n'+end,role)
        with self.assertRaises(ValueError):Q.row_counts(start+start+end,role)

if __name__=='__main__':unittest.main()
