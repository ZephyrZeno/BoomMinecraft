"""Real generated Classfile frame facts and retained STE ROM source guards."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
API=load('named_STE_tests',ROOT/'scripts/named-generated-stack-trace-source.py')
F=load('named_STE_fixture',ROOT/'tests/named_generated_class_namespace_source.py')


class NamedStackTraceTests(unittest.TestCase):
    def setUp(self):
        F.NamedNamespaceTests.setUp(self);self.namespace=F.NamedNamespaceTests.reserve(self)
        self.directory=tempfile.TemporaryDirectory();self.addCleanup(self.directory.cleanup)
        self.text='''option casemap:none
.const
boom_stack_trace_elements_pool DWORD 050455453h,1,1,128
ste_methods LABEL BYTE
 DWORD 0,0,0,1
 QWORD OFFSET boom_trace_method0,OFFSET old_name,0,0
 DWORD 3,0,0,0
old_name LABEL WORD
 WORD 111,108,100
END
'''
        trace=''
        for method in self.namespace['named_additions'][0]['methods']:
            uid=method['id'];trace+=f'PUBLIC boom_trace_method{uid}\nboom_trace_method{uid} DWORD {uid},{method["frame_flags"]}\n QWORD OFFSET boom_t4\n DWORD 1,4\n QWORD 0\n'
        trace+='boom_trace_pool DWORD 05452504Ch,3,0,0FFFFFFFFh\n DWORD 3,0\n'
        self.rom=self.unit('rom',self.text);self.trace=self.unit('trace',trace)
    def unit(self,role,text):
        path=Path(self.directory.name)/(role+'.asm');path.write_text(text,encoding='utf8',newline='\n')
        return dict(role=role,assembly=API.R.artifact(path),object=API.R.artifact(path))
    def test_visible_constructor_and_methods_preserve_actual_names_and_no_sourcefile(self):
        plan,rows=API.project(self.namespace,self.rom,self.trace)
        self.assertEqual([r['method_name']for r in rows],['<init>','run','<clinit>'])
        self.assertEqual([r['flags']for r in rows],[1,0,0])
        self.assertTrue(all(r['file_name']is None and r['lines']==[]for r in rows))
        self.assertTrue(plan['exact_complete_source_inverse'])
        self.assertIn(' DWORD 11,4,1,1',plan['text'])
        self.assertIn('old_name LABEL WORD\n WORD 111,108,100',plan['text'])
        self.assertEqual(plan['detail']['new_rows'],4)
    def test_trace_code_and_visibility_flags_are_checked(self):
        path=Path(self.trace['assembly']['path']);path.write_text(path.read_text().replace('DWORD 12,0','DWORD 12,20'),encoding='utf8',newline='\n')
        self.trace['assembly']=API.R.artifact(path)
        with self.assertRaises(ValueError):API.project(self.namespace,self.rom,self.trace)
    def test_preexisting_or_incomplete_rom_uid_is_rejected(self):
        self.rom=self.unit('changed',self.text.replace(' DWORD 0,0,0,1',' DWORD 12,0,0,1'))
        with self.assertRaises(ValueError):API.project(self.namespace,self.rom,self.trace)


if __name__=='__main__':unittest.main()
