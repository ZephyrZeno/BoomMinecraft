"""Mixed STE source guards and actual parent/staged composition fixtures."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
API=load('mixed_STE_test_API',ROOT/'scripts/normal-lambda-mixed-stack-trace-source.py')
FIX=load('mixed_STE_Class_fixture',ROOT/'tests/named_generated_class_namespace_source.py')


class MixedStackTraceTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.folder=Path(temp.name)
        self.ns=dict(old_method_capacity=11,method_capacity=17,type_capacity=6,field_capacity=22,new_normal_additions=[])
        self.prior=dict(type_capacity=4,method_capacity=11,field_capacity=21)
        for index in range(2):
            fields=[('c0','Ljava/lang/Object;',0x1012)] if index==0 else []
            blob=FIX.class_bytes('p/Lambda'+str(index),'java/lang/Object',0x1030,fields,
                [('<init>',0x1002),('$capture',0x1009),('run',0x1011)])
            ref=self.file('lambda'+str(index)+'.class',blob)
            g=dict(type_id=4+index,origin=dict(sha256=ref['digest']['sha256'],generated={'fixture':True}),class_file=ref,
                contract=dict(generated_name='p/Lambda'+str(index),source_token='original-contract'),class_mirror=dict(flags=3),
                layout=dict(fields=[dict(id=21)] if fields else []),methods=[dict(id=11+3*index+i,frame_flags=21 if i==0 else 20,
                    code_length=1)for i in range(3)])
            self.ns['new_normal_additions'].append(g)
        self.trace=self.unit('trace',self.trace_text())
        self.original_blob=FIX.class_bytes('p/Original','java/lang/Object',0x21,(),[('<init>',1),('first',9),('second',9)])
        self.original_cls=dict(id=0,name='p/Original',method_ids=[0,1,2],origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=hashlib.sha256(self.original_blob).hexdigest()))
        old=API.S.frames(self.original_cls,self.original_blob,[dict(id=0,class_id=0,flags=0,code_length=1)])
        text=API.S.data(dict(native=dict(class_id=0)),old,'boom_t0')
        self.actual=self.unit('rom',text)
        stage,frames=API.D.project(self.actual,[dict(Class=self.original_cls,bytes=self.original_blob,traces=[dict(id=1,class_id=0,flags=0,code_length=1)])])
        self.staged=self.unit('rom',stage.pop('text'),suffix='staged')
        records_ref=self.file('stage-records.json',(json.dumps(frames)+'\n').encode())
        self.stage_source=dict(verified=True,plan=stage,assembly=self.staged['assembly'],records=records_ref,
            old_rows=1,new_rows=2,original_Code_UIDs=[1])
        self.sources=types.SimpleNamespace(classes=[self.original_cls],summary={})

    def file(self,name,data):
        p=self.folder/name;p.write_bytes(data);return API.R.artifact(p)
    def unit(self,role,text,suffix=''):
        ref=self.file(role+suffix+'.asm',text.encode());return dict(role=role,assembly=ref,object=ref)
    def trace_text(self):
        text='boom_trace_method1 DWORD 1,0\n QWORD OFFSET boom_t0\n DWORD 1,0\n QWORD 0\n'
        for g in self.ns['new_normal_additions']:
            for m in g['methods']:
                uid=m['id'];text+=f'boom_trace_method{uid} DWORD {uid},{m["frame_flags"]}\n QWORD OFFSET boom_t{g["type_id"]}\n DWORD 1,{g["type_id"]}\n QWORD 0\n'
        return text+'boom_trace_pool DWORD 05452504Ch,3,0,0FFFFFFFFh\n DWORD 7,0\n'
    def validate(self,g,blob,cid,uid,fid):
        API.need(g['contract']['source_token']=='original-contract','changed original/private source contract')
        API.need(g['type_id']==cid and [m['id']for m in g['methods']]==list(range(uid,uid+len(g['methods']))),'wrong exact UID tail')
        API.need([f['id']for f in g['layout']['fields']]==list(range(fid,fid+len(g['layout']['fields']))),'wrong field ID tail')
        API.need(hashlib.sha256(blob).hexdigest()==g['origin']['sha256'],'wrong Class digest')
    def guards(self):
        return patch.multiple(API.M,_source_domain=lambda *a:None,validate_lineage=lambda *a:None,
            validator=lambda authority,**kw:self.validate)
    def qualify(self):
        with self.guards():return API.qualify_records(self.ns,self.trace,{},sources=self.sources,prefix={},prior=self.prior)
    def project(self):
        with self.guards(),patch.object(API.M.C.S,'original_class',return_value=self.original_blob):
            return API.project(self.ns,self.actual,self.staged,self.stage_source,self.trace,{},sources=self.sources,prefix={},prior=self.prior)

    def generated(self):
        with self.guards():
            return API.project_generated(self.ns,self.actual,self.trace,{},sources=self.sources,prefix={},prior=self.prior)

    def test_generated_frames_append_directly_to_the_installed_owner(self):
        plan,records=self.generated()
        self.assertEqual(plan['previous'],self.actual['object'])
        self.assertEqual(plan['replaced_object'],self.actual['object'])
        self.assertEqual(plan['original_assembly'],self.actual['assembly'])
        self.assertTrue(plan['exact_complete_source_inverse'])
        self.assertEqual(sorted(API.rom(plan['text'])['rows']),[0,*range(11,17)])
        self.assertEqual([r['uid']for r in records],list(range(11,17)))
        detail=plan['detail']
        self.assertEqual((detail['old_rows'],detail['new_rows'],detail['new_generated_methods']),(1,7,6))
        self.assertTrue(detail['all_previous_rows_byte_equal'] and detail['all_previous_payload_bytes_equal'])
        self.assertEqual(detail['qualification']['Trace_Source'],self.trace['assembly'])

    def test_generated_frames_reject_changed_capture_method_trace(self):
        self.trace=self.unit('changed',self.trace_text().replace('DWORD 12,20','DWORD 12,0'))
        with self.assertRaises(ValueError):self.generated()

    def test_generated_frames_cannot_be_appended_twice(self):
        plan,_=self.generated()
        self.actual=self.unit('already',plan['text'])
        with self.assertRaises(ValueError):self.generated()

    def test_real_Class_parser_and_hidden_constructor_flags_for_multiple_Classes(self):
        records,proof=self.qualify()
        self.assertEqual([r['uid']for r in records],list(range(11,17)))
        self.assertEqual([r['flags']for r in records],[21,20,20,21,20,20])
        self.assertEqual([r['method_name']for r in records],['<init>','$capture','run']*2)
        self.assertTrue(all(r['file_name']is None and r['lines']==[]for r in records))
        self.assertTrue(proof['generated_origins_preserved'])

    def fourth_method(self):
        g=self.ns['new_normal_additions'][-1]
        blob=FIX.class_bytes('p/Lambda1','java/lang/Object',0x1030,[],
            [('<init>',0x1002),('$capture',0x1009),('compare',0x1011),('writeReplace',0x1002)])
        g['class_file']=self.file('comparator.class',blob)
        g['origin']['sha256']=g['class_file']['digest']['sha256']
        g['methods'].append(dict(id=17,frame_flags=20,code_length=1))
        self.ns['method_capacity']=18
        self.trace=self.unit('mixed',self.trace_text().replace(' DWORD 7,0',' DWORD 8,0'))
        return g

    def test_four_method_class_keeps_the_private_frame(self):
        self.fourth_method()
        records,_=self.qualify()
        self.assertEqual([r['uid']for r in records],list(range(11,18)))
        self.assertEqual([r['method_name']for r in records[-2:]],['compare','writeReplace'])
        plan,_=self.project()
        self.assertEqual(plan['detail']['new_rows'],9)

    def test_missing_or_repeated_final_method_is_rejected(self):
        g=self.fourth_method()
        g['methods'][-1]['id']=16
        with self.assertRaises(ValueError):self.qualify()
        g['methods'].pop()
        self.ns['method_capacity']=17
        with self.assertRaises(ValueError):self.qualify()

    def test_composite_replaces_actual_parent_and_retains_intermediate_rows(self):
        plan,records=self.project()
        self.assertEqual((plan['detail']['old_rows'],plan['detail']['intermediate_rows'],plan['detail']['new_rows']),(1,2,8))
        self.assertEqual(plan['original_assembly'],self.actual['assembly'])
        self.assertEqual(plan['replaced_object'],self.actual['object']);self.assertEqual(plan['previous'],self.actual['object'])
        self.assertNotEqual(plan['replaced_object'],self.staged['object'])
        old=API.rom(API.R.checked(self.staged['assembly']).read_text('utf8'));new=API.rom(plan['text'])
        self.assertTrue(all(new['rows'][uid]==row for uid,row in old['rows'].items()))
        self.assertEqual(len(plan['detail']['stages']),2)
        self.assertTrue(plan['exact_complete_source_inverse'])
        self.assertTrue(plan['detail']['stages'][1]['inverse']['detail']['qualified_queue_frontend_Source_inverse']['whole_original_function_inverse'])

    def test_wrong_method_and_field_tail_are_rejected(self):
        for key in ('method','field'):
            old=copy.deepcopy(self.ns)
            if key=='method':self.ns['new_normal_additions'][1]['methods'][1]['id']+=1
            else:self.ns['new_normal_additions'][0]['layout']['fields'][0]['id']+=1
            with self.subTest(key=key),self.assertRaises(ValueError):self.qualify()
            self.ns=old

    def test_modified_original_or_private_contract_is_not_bypassed(self):
        for index in (0,1):
            old=copy.deepcopy(self.ns);self.ns['new_normal_additions'][index]['contract']['source_token']='modified'
            with self.subTest(index=index),self.assertRaises(ValueError):self.qualify()
            self.ns=old

    def test_changed_Classfile_bytes_are_rejected_before_encoding(self):
        Path(self.ns['new_normal_additions'][0]['class_file']['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError):self.qualify()

    def test_wrong_Trace_Class_flags_and_Code_length_rejected(self):
        original=self.trace_text()
        variants=[original.replace(' QWORD OFFSET boom_t4\n DWORD 1,4',' QWORD OFFSET boom_t5\n DWORD 1,5',1),
            original.replace('DWORD 11,21','DWORD 11,20',1),
            original.replace(' DWORD 1,4',' DWORD 2,4',1)]
        for index,text in enumerate(variants):
            self.trace=self.unit('trace'+str(index),text)
            with self.subTest(index=index),self.assertRaises(ValueError):self.qualify()

    def test_existing_UID_cover_and_unsorted_tail_are_rejected(self):
        records,_=self.qualify();bad=copy.deepcopy(records);bad[0]['uid']=1
        with self.assertRaises(ValueError):API.append(self.staged,bad)
        with self.assertRaises(ValueError):API.append(self.staged,list(reversed(records)))

    def test_prior_Row64_or_payload_change_is_rejected(self):
        before=API.R.checked(self.actual['assembly']).read_text('utf8')
        after=API.R.checked(self.staged['assembly']).read_text('utf8')
        for text in (after.replace(' DWORD 0,0,0,1',' DWORD 0,1,0,1',1),
                     after.replace(' WORD 60,105,110,105,116,62',' WORD 61,105,110,105,116,62',1)):
            with self.subTest(text=text[-40:]),self.assertRaises(ValueError):API.retain(before,text,[1])

    def test_staged_object_cannot_become_the_actual_replacement(self):
        self.stage_source['plan']['replaced_object']=self.staged['object']
        with self.assertRaises(ValueError):self.project()

    def test_missing_stage_or_changed_original_frame_facts_rejected(self):
        self.stage_source['verified']=False
        with self.assertRaises(ValueError):self.project()
        self.stage_source['verified']=True
        ref=self.stage_source['records'];records=json.loads(API.R.checked(ref).read_bytes());records[0]['file_name']='Invented.java'
        self.stage_source['records']=self.file('changed-stage-records.json',json.dumps(records).encode())
        with self.assertRaises(ValueError):self.project()


if __name__=='__main__':unittest.main()
