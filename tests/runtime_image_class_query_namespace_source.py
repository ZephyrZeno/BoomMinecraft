"""Namespace extension retains finite semantics and refreshes all query guards."""
from pathlib import Path
import copy,importlib.util,sys,tempfile,unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('runtime_image_query_namespace_tests',ROOT/'scripts/runtime-image-class-query-source.py')
M=importlib.util.module_from_spec(s);sys.modules[s.name]=M;s.loader.exec_module(M)

class NamespaceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.folder=Path(self.temp.name)
        self.old={};self.new={}
        for key,raw in dict(type_rows=bytes(64),name_rows=bytes(32),name_units=b'A\0B\0').items():
            self.old[key]=self.write('old-'+key,raw)
            self.new[key]=self.write('new-'+key,raw+(bytes(16)if key=='type_rows'else b''))
        self.model=dict(verified=True,Source_only=True,profile='original_platform_runtime_image_loaded_query_v1',
            Source_epoch=100,type_capacity=4,name_capacity=2,loader_count=3,module_count=2,
            source_id='jdk:example',service_name='example/Service',service_class_id=1,candidate_class_ids=[2],
            rows=[dict(loader=1,name_id=1,class_id=2,module=1,flags=1,name='example/Provider',methods=[])],
            excluded=[],original_Class_literals={'2':dict(type_id=2)},inputs=list(self.old.values()))
        self.current=copy.deepcopy(self.model);self.current.update(Source_epoch=101,type_capacity=5,inputs=list(self.new.values()))
        self.asm=M.data_assembly(self.model);self.pin=self.write('selection',b'locked original source')
    def write(self,name,raw):
        path=self.folder/name;path.write_bytes(raw);return M.P.artifact(path)
    def project(self,*,model=None,asm=None,current=None,epoch=101):
        with patch.object(M,'qualify_family',return_value=self.current if current is None else current)as qualify:
            value=M.append_namespace(self.model if model is None else model,self.asm if asm is None else asm,
                previous_tables=self.old,catalogue_ref=self.pin,selection_ref=self.pin,original_reader=lambda _:b'',
                table_refs=self.new,jcls_ref=self.pin,Source_epoch=epoch,literal_ref=self.pin)
            qualify.assert_called_once();self.assertEqual(qualify.call_args.kwargs['Source_epoch'],101)
            self.assertEqual(qualify.call_args.kwargs['source_id'],'jdk:example')
            return value
    def test_refreshes_epoch_capacity_and_whole_original_qualification(self):
        current,asm,proof=self.project();self.assertIn(',101\n',asm);self.assertIn(' DWORD 5,2,3,2\n',asm)
        self.assertEqual(current['rows'],self.model['rows']);self.assertFalse(proof['definition_admitted'])
        self.assertTrue(proof['complete_original_Class_Code_and_JCLS_qualification_replayed'])
    def test_stale_assembly_rejected(self):
        with self.assertRaises(ValueError):self.project(asm=self.asm.replace(',100\n',',99\n'))
    def test_Class_literal_keys_survive_json_round_trip(self):
        current=dict(self.current,original_Class_literals={2:self.current['original_Class_literals']['2']})
        self.assertEqual(self.project(current=current)[0]['type_capacity'],5)
    def test_changed_original_Class_literal_rejected(self):
        current=dict(self.current,original_Class_literals={2:dict(type_id=3)})
        with self.assertRaises(ValueError):self.project(current=current)
    def test_stale_epoch_rejected(self):
        with self.assertRaises(ValueError):self.project(epoch=100)
    def test_invalid_epoch_rejected(self):
        for epoch in(0,True,1<<64):
            with self.subTest(epoch=epoch),self.assertRaises(ValueError):self.project(epoch=epoch)
    def test_changed_type_prefix_rejected(self):
        self.new['type_rows']=self.write('bad-types',b'\1'+bytes(79))
        with self.assertRaises(ValueError):self.project()
    def test_changed_name_prefix_rejected(self):
        self.new['name_rows']=self.write('bad-names',b'\1'+bytes(31))
        with self.assertRaises(ValueError):self.project()
    def test_changed_utf16_prefix_rejected(self):
        self.new['name_units']=self.write('bad-units',b'C\0B\0')
        with self.assertRaises(ValueError):self.project()
    def test_previous_table_identity_rejected(self):
        model=dict(self.model,inputs=[])
        with self.assertRaises(ValueError):self.project(model=model)
    def test_query_rows_cannot_expand(self):
        current=copy.deepcopy(self.current);current['rows'].append(dict(current['rows'][0],class_id=3))
        with self.assertRaises(ValueError):self.project(current=current)
    def test_original_method_facts_cannot_change(self):
        current=copy.deepcopy(self.current);current['rows'][0]['methods']=[dict(uid=99)]
        with self.assertRaises(ValueError):self.project(current=current)
    def test_service_identity_cannot_change(self):
        current=dict(self.current,service_class_id=3)
        with self.assertRaises(ValueError):self.project(current=current)
    def test_exclusions_cannot_silently_disappear(self):
        model=dict(self.model,excluded=[dict(class_id=3,reason='Code unavailable')])
        with self.assertRaises(ValueError):self.project(model=model)
    def test_capacity_must_cover_entire_current_tables(self):
        current=dict(self.current,type_capacity=6)
        with self.assertRaises(ValueError):self.project(current=current)
    def test_dimension_contraction_rejected(self):
        current=dict(self.current,module_count=1)
        with self.assertRaises(ValueError):self.project(current=current)

if __name__=='__main__':unittest.main()
