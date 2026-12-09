"""Mixed namespace/source tests; these do not execute original game Code."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


API=load('after_named_test_api',ROOT/'scripts/normal-lambda-after-named-runtime-source.py')
FIX=load('after_named_class_fixture',ROOT/'tests/named_generated_class_namespace_source.py')


class AfterNamedTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        blob=FIX.class_bytes('p/Named','java/lang/Object',0x31,
            [('method','Ljava/lang/reflect/Method;',0x1a),('array','[Ljava/lang/Object;',0x1a)])
        path=Path(temp.name)/'named.class';path.write_bytes(blob)
        sha=hashlib.sha256(blob).hexdigest();raw=API.S.V.I.Source(blob)
        self.record=dict(definition_profile=API.N.PROFILE,type_id=2,raw_class_name=raw.name,
            class_file=dict(path=str(path),digest=dict(size=len(blob),sha256=sha)),source_sha256=sha,
            own_instance_fields=[],fields=[dict(decl,id=3+i,class_id=2,index=i,reference=True,storage_bytes=8)
                for i,decl in enumerate(raw.fields)])
        self.rows=[{'old':i}for i in range(3)];self.arena=[65];self.ranges=[[0,1],[1,2]]

    def test_reference_static_rows_keep_no_instance_address_map(self):
        old=copy.deepcopy(self.record)
        API.named_fields(self.rows,self.arena,self.ranges,self.record)
        self.assertEqual(self.record,old)
        self.assertEqual(self.ranges,[[0,1],[1,2],[3,2]])
        self.assertEqual([r['id']for r in self.rows[3:]],[3,4])
        self.assertEqual([r['name_offset']for r in self.rows[3:]],[1,7])
        self.assertEqual(self.arena,[65]+list('methodarray'.encode('ascii')))
        self.assertTrue(all(r['address_map']is None and r['reference']and r['kind']==9 for r in self.rows[3:]))

    def test_rejections_leave_caller_buffers_unchanged(self):
        changes=[('id',5),('class_id',1),('index',0),('access',2),('reference',False),
                 ('storage_bytes',4),('descriptor','I'),('name','changed')]
        for key,value in changes:
            with self.subTest(key=key):
                bad=copy.deepcopy(self.record);bad['fields'][1][key]=value
                before=copy.deepcopy((self.rows,self.arena,self.ranges))
                with self.assertRaises(ValueError):API.named_fields(self.rows,self.arena,self.ranges,bad)
                self.assertEqual((self.rows,self.arena,self.ranges),before)

    def test_profile_instance_and_source_identity_rejected(self):
        for key,value in [('definition_profile','hidden'),('own_instance_fields',[{}]),('type_id',3),
                          ('source_sha256','0'*64),('raw_class_name','p/Other')]:
            with self.subTest(key=key):
                bad=copy.deepcopy(self.record);bad[key]=value
                with self.assertRaises(ValueError):API.named_fields(self.rows,self.arena,self.ranges,bad)

    def test_stale_class_bytes_rejected(self):
        Path(self.record['class_file']['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError):API.named_fields(self.rows,self.arena,self.ranges,self.record)

    def test_ledger_projection_has_whole_source_inverse(self):
        self.assertTrue(API.LEDGER_INVERSE['whole_original_function_inverse'])
        self.assertEqual(len(API.LEDGER_INVERSE['edits']),2)

    def test_complete_mixed_ledger_keeps_named_out_of_factory_keys(self):
        def record(cid,uid,fid,binding=None,hidden=False):
            row=dict(type_id=cid,class_id=cid,methods=[dict(id=uid,class_id=cid)])
            field=dict(id=fid)
            if hidden:row['static_field']=field
            elif binding is None:row['fields']=[field]
            else:row.update(layout=dict(fields=[field]),contract=dict(binding_label=binding))
            return row
        prefix=dict(original_ranges=dict(types=1,methods=10,fields=20),
            appended_ranges=dict(types=[1,2],methods=[10,11],fields=[20,21]),
            generated=[record(1,10,20,'prefix')])
        prior=dict(all_slots=[record(2,11,21,hidden=True)],slots=[],templates=[dict(index=0)],
            all_normal_additions=[record(3,12,22,'normal')],all_named_additions=[record(4,13,23)],
            definition_capacity=1,definition_type_base=2,type_capacity=5,method_capacity=14,field_capacity=24)
        result=API.ledger(prefix,prior)
        self.assertEqual(result['prior_named_classes'],1)
        self.assertEqual(result['factory_bindings'],['normal','prefix'])
        self.assertEqual([r['type_id']for r in result['ordered_after_prefix']],[2,3,4])
        for change in ['missing','collision','wrong_holder']:
            bad=copy.deepcopy(prior)
            if change=='missing':bad['all_named_additions']=[]
            elif change=='collision':bad['all_named_additions'][0]['methods'][0]['id']=12
            else:bad['all_named_additions'][0]['methods'][0]['class_id']=3
            with self.subTest(change=change),self.assertRaises(ValueError):API.ledger(prefix,bad)

    def test_clone_does_not_mutate_original_globals(self):
        def original():return len([1,2,3])
        projected=API.clone(original,len=lambda value:17)
        self.assertEqual(projected(),17);self.assertEqual(original(),3)

    def test_query_projection_only_changes_normal_record_eligibility(self):
        module=load('after_named_query_test_api',ROOT/'scripts/normal-lambda-class-queries-source.py')
        self.assertTrue(module.SOURCE_INVERSE['whole_original_function_inverse'])
        self.assertEqual(len(module.SOURCE_INVERSE['edits']),1)

    def test_frame_projection_preserves_hidden_flag_validation(self):
        module=load('after_named_frame_test_api',ROOT/'scripts/normal-lambda-stack-trace-source.py')
        self.assertTrue(module.SOURCE_INVERSE['whole_original_function_inverse'])
        self.assertEqual(len(module.SOURCE_INVERSE['edits']),2)

    def test_receiver_projection_preserves_complete_original_initializer(self):
        module=load('after_named_receiver_test_api',ROOT/'scripts/instance-handle-mixed-dispatch-source.py')
        self.assertTrue(module.SOURCE_INVERSE['whole_original_function_inverse'])
        self.assertEqual(len(module.SOURCE_INVERSE['edits']),1)


if __name__=='__main__':unittest.main()
