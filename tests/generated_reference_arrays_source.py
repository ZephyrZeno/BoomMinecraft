import copy
import importlib.util
from pathlib import Path
import unittest

s=importlib.util.spec_from_file_location('generated_arrays_test_API',Path(__file__).resolve().parents[1]/'scripts/generated-reference-arrays-source.py');A=importlib.util.module_from_spec(s);s.loader.exec_module(A)


class GeneratedArraysTests(unittest.TestCase):
    def test_actual_signatures_and_class_constants_include_return_arrays(self):
        t=dict(fields=[dict(descriptor='[Ljava/lang/Class;')],methods=[dict(descriptor='()[Ljava/lang/String;')],constants=[dict(used_symbol={'Method':dict(descriptor='([Ljava/lang/Object;)V')}),dict(used_symbol={'Class':'[Ljava/lang/String;'}),dict(used_symbol={'StringUtf16':[91,76,70,97,107,101,59]})])
        self.assertEqual(A.descriptors(t),['[Ljava/lang/Class;','[Ljava/lang/Object;','[Ljava/lang/String;'])
    def test_literal_text_and_primitive_arrays_do_not_invent_reference_arrays(self):
        self.assertEqual(A.descriptors(dict(fields=[dict(descriptor='[B')],methods=[dict(descriptor='([I)V')],constants=[dict(used_symbol={'StringUtf16':[91,76,70,97,107,101,59]})])),[])
    def test_nested_or_non_normalized_component_requires_its_own_profile(self):
        for name in('[[Ljava/lang/String;','[Ljava.lang.String;','[L;'):
            with self.assertRaises(ValueError):A.descriptors(dict(fields=[],methods=[],constants=[dict(used_symbol={'Class':name})]))
    def fixture(self):
        component=dict(id=5,name='java/lang/String',origin=dict(loader='bootstrap',source_id='jdk:java.base'))
        row=dict(id=20,defining_loader='bootstrap',descriptor='[Ljava/lang/String;',stack_type={'MetadataReference':20},component={'LinkedObject':5})
        return component,row
    def test_catalogue_binding_preserves_actual_identity_and_component(self):
        component,row=self.fixture();out=A.select('[Ljava/lang/String;',[row],component)
        self.assertEqual((out['runtime_type_id'],out['component_type_id'],out['shift']),(20,5,3))
        self.assertEqual(out['metadata_pointer'],'boom_t20')
    def test_wrong_loader_duplicate_component_or_stack_identity_is_rejected(self):
        component,row=self.fixture()
        for key,value in [('defining_loader','application'),('component',{'LinkedObject':6}),('stack_type',{'MetadataReference':21})]:
            bad=copy.deepcopy(row);bad[key]=value
            with self.assertRaises(ValueError):A.select(row['descriptor'],[bad],component)
        with self.assertRaises(ValueError):A.select(row['descriptor'],[row,row],component)
        component['origin']['loader']='application'
        with self.assertRaises(ValueError):A.select(row['descriptor'],[row],component)


if __name__=='__main__':unittest.main()
