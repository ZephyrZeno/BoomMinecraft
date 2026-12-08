"""Trusted structural qualification boundaries; no Java execution fixtures."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=load('boot_class_source_tests',ROOT/'scripts/bootstrap-original-class-source.py')
F=load('boot_class_raw_fixtures',ROOT/'tests/named_generated_class_namespace_source.py')


class OriginalClassTests(unittest.TestCase):
    def setUp(self):
        blob=F.class_bytes('p/Base','java/lang/Object',33,[('h','Ljava/lang/Object;',4)])
        I=load('boot_class_test_parser',ROOT/'scripts/verify-translation-ir.py');self.raw=I.Source(blob)
        sha=hashlib.sha256(blob).hexdigest()
        self.catalogue=dict(id=1,name='p/Base',access=33,method_ids=[],origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=sha))
        self.fields=[dict(f,constant_symbol=None)for f in self.raw.fields]
        field=dict(member=dict(owner=1,index=0,name='h',descriptor='Ljava/lang/Object;',access=4),offset=0,reference=True,storage_bytes=8)
        self.args=dict(type_record=dict(id=1,name='p/Base',kind=1,parent_component=0,source_sha256=sha,defining_loader='bootstrap'),
            type_row=[1,0,1,0],jcls_source=' QWORD OFFSET boom_t1\n DWORD 4294967295,0,0,0,1,33,65,0\n QWORD 0\n',
            mhrm_source=' DWORD 0,33,0,1,1,1,0,0\n QWORD 0\n DWORD 1,1,0,0\n QWORD 0\n',
            method_range=[0,0],normal_range=[0,0,1,0],normal_rows={},names={},payloads={},method_facts=[],canonical_name='p/Base',
            state=dict(source_sha256=sha,name='p/Base',access=33,fields=[],initializer=None),
            layout=dict(class_id=1,name='p/Base',source_sha256=sha,defining_loader='bootstrap',candidate=dict(payload_bytes=8,reference_prefix=1,fields=[field])),
            runtime=dict(type_id=1,kind=0,payload_bytes=8,reference_prefix=1),direct_dependencies=[0],alias_owner=1,initial_bound=1,nonnull_PD_binding=False)

    def qualify(self):return A.qualify(self.catalogue,self.raw,[],self.fields,**self.args)

    def test_complete_ordinary_structure_grants_only_trusted_policy5(self):
        before=copy.deepcopy(self.args);record=self.qualify();self.assertEqual(self.args,before)
        self.assertEqual(record['definition_policy'],5);self.assertFalse(record['Class_defined'])
        self.assertFalse(record['method_execution_admitted']);self.assertFalse(record['class_initialization_requested'])
        self.assertFalse(record['instance_allocation_admitted']);self.assertTrue(record['metadata_Source_inverse']['whole_original_function_inverse'])
        row=A.definition_row(record,matcher_index=3,dependency_first=9)
        self.assertEqual((row['policy'],row['parent'],row['dependencies'],row['matcher_index']),(5,0,[0],3))

    def test_other_loader_or_generated_origin_is_rejected(self):
        for change in [dict(loader='platform'),dict(generated=True),dict(source_id='jdk:other')]:
            old=copy.deepcopy(self.catalogue['origin']);self.catalogue['origin'].update(change)
            with self.assertRaises(ValueError):self.qualify()
            self.catalogue['origin']=old

    def test_hidden_or_dynamic_module_cannot_use_original_java_base_profile(self):
        old=self.args['jcls_source']
        for replacement in ['0,65,0,33,65,0','0,0,3,33,65,0']:
            self.args['jcls_source']=old.replace('0,0,1,33,65,0',replacement)
            with self.assertRaises(ValueError):self.qualify()

    def test_actual_instance_layout_and_runtime_dimensions_must_match(self):
        self.args['runtime']['payload_bytes']=16
        with self.assertRaises(ValueError):self.qualify()
        self.args['runtime']['payload_bytes']=8;self.args['layout']['candidate']['fields']=[]
        with self.assertRaises(ValueError):self.qualify()

    def test_invented_static_or_initializer_state_is_rejected(self):
        self.args['state']['fields']=[dict(name='invented',descriptor='I',access=8,constant=None)]
        with self.assertRaises(ValueError):self.qualify()
        self.args['state']['fields']=[];self.args['state']['initializer']={}
        with self.assertRaises(ValueError):self.qualify()

    def test_nonnull_PD_or_wrong_alias_is_rejected(self):
        self.args['nonnull_PD_binding']=True
        with self.assertRaises(ValueError):self.qualify()
        self.args['nonnull_PD_binding']=False;self.args['alias_owner']=0
        with self.assertRaises(ValueError):self.qualify()

    def test_dependency_closure_and_cycles_use_independent_trusted_policies(self):
        model=dict(bootstrap_root_ClassID=0,rows=[dict(class_id=0,defining_loader=0,module=0,policy=0,dependencies=[]),
            dict(class_id=1,defining_loader=0,module=0,policy=5,dependencies=[0])])
        self.assertEqual(A.dependency_order(model,[1]),[0,1])
        model['rows'][0]['dependencies']=[1]
        with self.assertRaises(ValueError):A.dependency_order(model,[1])
        model['rows'][0]['dependencies']=[];model['rows'][1]['policy']=4
        with self.assertRaises(ValueError):A.dependency_order(model,[1])

    def test_archive_definition_position_and_matcher_position_both_move(self):
        old=dict(Source_epoch=1,rows=[dict(class_id=5,matcher_index=2)])
        new=dict(Source_epoch=2,rows=[dict(class_id=1,matcher_index=4),dict(class_id=5,matcher_index=3)])
        archive=dict(Source_epoch=1,rows=[dict(class_id=5,definition_index=0,matcher_index=2,byte_offset=777)])
        result=A.reindex_archive(archive,old,new)
        self.assertEqual(result['rows'][0],dict(class_id=5,definition_index=1,matcher_index=3,byte_offset=777))
        archive['rows'][0]['definition_index']=1
        with self.assertRaises(ValueError):A.reindex_archive(archive,old,new)


if __name__=='__main__':unittest.main()
