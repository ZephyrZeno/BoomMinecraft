"""Ordinary raw-query rows preserve absent attributes and direct interfaces."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
API=load('named_query_test_API',ROOT/'scripts/named-generated-class-queries-source.py')
F=load('named_query_namespace_fixture',ROOT/'tests/named_generated_class_members_source.py')


class NamedQueryTests(unittest.TestCase):
    def setUp(self):
        F.NamedMemberTests.setUp(self);self.directory=tempfile.TemporaryDirectory();self.addCleanup(self.directory.cleanup)
        self.units={}
        def source(role,text):
            path=Path(self.directory.name)/(role+'.asm');path.write_text(text,encoding='utf8',newline='\n')
            self.units[role]=dict(role=role,assembly=API.R.artifact(path),object=API.R.artifact(path))
        source('enclosing-method-service','option casemap:none\n.const\nboom_enclosing_method_pool DWORD 0454E434Dh,1,4,32\nencm_rows LABEL BYTE\n'+
            ' DWORD 0,4294967295\n QWORD 0,0\n DWORD 0,0\n'*4+'.code\nold_enclosing PROC\n ret\nold_enclosing ENDP\nEND\n')
        source('declaring-class-service','option casemap:none\n.const\nboom_declaring_class_pool DWORD 044434C52h,1,4,32\ndclr_rows LABEL BYTE\n'+
            ' DWORD 0,4294967295\n QWORD 0\n DWORD 0,0\n QWORD 0\n'*4+'.code\nold_declaring PROC\n ret\nold_declaring ENDP\nEND\n')
        for role,pool,magic,rows,end,size in [('class-raw-annotations-service','boom_class_raw_annotations_pool','04E4E4152h','boom_class_raw_annotations_rows','boom_class_raw_annotations_bytes LABEL BYTE\n BYTE 0\n',64),
            ('class-permitted-subclasses-service','boom_class_permitted_subclasses_pool','043535043h','boom_class_permitted_subclasses_rows','boom_class_permitted_subclasses_ids LABEL DWORD\n DWORD 0\n',80)]:
            source(role,f'option casemap:none\n.const\n{pool} DWORD {magic},1,{size},4\n{rows} LABEL BYTE\n'+' DWORD 1,0\n QWORD 0\n'*4+end+'.code\nold_query PROC\n ret\nold_query ENDP\nEND\n')
        source('class-interfaces-service','option casemap:none\n.const\nboom_class_interfaces_pool DWORD 043464943h,1,80,4\n DWORD 1,16,3,0\nboom_class_interfaces_rows LABEL BYTE\n'+
            ' DWORD 1,0\n QWORD 0\n'*4+'boom_class_interfaces_ids LABEL DWORD\n DWORD 2\n.code\nold_interface PROC\n ret\nold_interface ENDP\nEND\n')
    def project(self):return API.project_units(self.namespace,self.types,self.units)
    def test_five_queries_append_exact_source_rows(self):
        plans,model=self.project();self.assertEqual(len(plans),5);self.assertEqual(model['direct_interfaces'],[2])
        for plan in plans:self.assertTrue(plan['exact_complete_source_inverse'])
        interfaces=plans[-1]['text']
        self.assertIn(' DWORD 1,1\n QWORD 1\nboom_class_interfaces_ids',interfaces)
        self.assertIn('boom_class_interfaces_ids LABEL DWORD\n DWORD 2,2\n',interfaces)
        self.assertIn(' DWORD 2,16,3,0',interfaces)
    def test_no_inherited_interface_is_invented(self):
        self.namespace['named_additions'][0]['type']['ancestors'].append(3)
        _,model=self.project();self.assertEqual(model['direct_interfaces'],[2])
    def test_missing_interface_binding_is_rejected(self):
        self.types.pop('Lp/I;')
        with self.assertRaises(ValueError):self.project()
    def test_partial_or_inconsistent_old_id_directory_rejected(self):
        unit=self.units['class-interfaces-service'];path=Path(unit['assembly']['path'])
        path.write_text(path.read_text().replace(' DWORD 1,16,3,0',' DWORD 2,16,3,0'),encoding='utf8',newline='\n')
        unit['assembly']=API.R.artifact(path)
        with self.assertRaises(ValueError):self.project()


if __name__=='__main__':unittest.main()
