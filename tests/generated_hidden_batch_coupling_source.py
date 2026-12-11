"""Pure coupling contracts and tiny synthetic CPs; no actual Class admission."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
M=load('batch_coupling_test_API',ROOT/'scripts/generated-hidden-batch-coupling-source.py')
B=load('batch_coupling_test_namespace',ROOT/'tests/generated_hidden_batch_source.py')
C=load('batch_coupling_test_CP',ROOT/'tests/normal_constant_pool_source.py')


def fixture():
 base,locals_=B.fixtures();ns,_=B.M.combine(base,locals_)
 ns['batch_groups']=[dict(ordinal=i,Classfile=g['class_file'])for i,g in enumerate(locals_)]
 return ns


def pools():
 ns=fixture();blobs={}
 for i,view in enumerate(M.partition(ns)):
  blob,_=C.fixture([(1,b'variant-two')]if i else [])
  old=view['class_file'];new=dict(path=old['path'],digest=dict(size=len(blob),sha256=hashlib.sha256(blob).hexdigest()))
  ns['batch_groups'][i]['Classfile']=new;ns['templates'][view['template_index']]['class_file']=new
  for g in ns['slots']:
   if g['template_index']==view['template_index']:g['class_file']=new;g['source_sha256']=new['digest']['sha256']
  blobs[new['path']]=blob
 directory=bytes(24*ns['old_type_capacity']);entry_at=len(directory);raw_at=(entry_at+8+15)&~15
 payload=directory+struct.pack('<II',0xffffffff,0xffffffff)+bytes(raw_at-entry_at-8)+b'oldCPraw'
 meta=dict(type_capacity=ns['old_type_capacity'],derived_class_pools=1,directory_bytes=len(directory),
           entry_section_offset=entry_at,raw_section_offset=raw_at,constant_pool_entries=1,raw_CP_bytes=8,
           readonly_section_bytes=len(payload),readonly_section_sha256=M.sha(payload))
 return ns,blobs,payload,meta


class BatchOwnership(unittest.TestCase):
 def test_complete_partition_and_no_mutation(self):
  ns=fixture();before=copy.deepcopy(ns);views=M.partition(ns)
  self.assertEqual([[g['type_id']for g in v['slots']]for v in views],[[100,101],[102]])
  views[0]['slots'][0]['type_id']=1;self.assertEqual(ns,before)

 def test_no_common_source(self):
  ns=fixture();ns['class_file']=ns['batch_groups'][0]['Classfile']
  with self.assertRaises(ValueError):M.partition(ns)

 def test_empty_batch(self):
  ns=fixture();ns['batch_groups']=[]
  with self.assertRaises(ValueError):M.partition(ns)

 def test_foreign_template(self):
  ns=fixture();ns['slots'][-1]['template_index']=0
  with self.assertRaises(ValueError):M.partition(ns)

 def test_wrong_group_order(self):
  ns=fixture();ns['batch_groups'].reverse()
  with self.assertRaises(ValueError):M.partition(ns)

 def test_wrong_class_source(self):
  ns=fixture();ns['slots'][-1]['class_file']=ns['slots'][0]['class_file']
  with self.assertRaises(ValueError):M.partition(ns)

 def test_wrong_class_hash(self):
  ns=fixture();ns['slots'][-1]['source_sha256']='0'*64
  with self.assertRaises(ValueError):M.partition(ns)

 def test_foreign_method_owner(self):
  ns=fixture();ns['slots'][-1]['methods'][0]['class_id']=100
  with self.assertRaises(ValueError):M.partition(ns)

 def test_noncontiguous_method(self):
  ns=fixture();ns['slots'][-1]['methods'][0]['id']=200
  with self.assertRaises(ValueError):M.partition(ns)

 def test_noncontiguous_field(self):
  ns=fixture();ns['slots'][-1]['static_field']['id']=300
  with self.assertRaises(ValueError):M.partition(ns)

 def test_noncontiguous_class(self):
  ns=fixture();ns['slots'][-1]['type_id']=105
  with self.assertRaises(ValueError):M.partition(ns)

 def test_wrong_root_count(self):
  ns=fixture();ns['new_failure_root_spans'][-1]['count']=4
  with self.assertRaises(ValueError):M.partition(ns)

 def test_root_bank_alias(self):
  ns=fixture();ns['new_failure_root_spans'][-1]['symbol']=ns['new_failure_root_spans'][0]['symbol']
  with self.assertRaises(ValueError):M.partition(ns)

 def test_extra_method(self):
  ns=fixture();ns['slots'][0]['methods'].append(copy.deepcopy(ns['slots'][0]['methods'][0]))
  with self.assertRaises(ValueError):M.partition(ns)

 def test_duplicate_classfile(self):
  ns=fixture();ref=ns['batch_groups'][0]['Classfile'];ns['batch_groups'][1]['Classfile']=ref;ns['templates'][2]['class_file']=ref
  ns['slots'][-1]['class_file']=ref;ns['slots'][-1]['source_sha256']=ref['digest']['sha256']
  with self.assertRaises(ValueError):M.partition(ns)


class CPPreservation(unittest.TestCase):
 def project(self,ns,blobs,payload,meta,resolve=lambda name:1):
  return M.append_constant_pool(payload,meta,ns,read_class=lambda r:blobs[r['path']],resolve_class=resolve)

 def test_all_original_regions_and_input_models_unchanged(self):
  ns,blobs,payload,meta=pools();before=copy.deepcopy((ns,meta));after,m,rows=self.project(ns,blobs,payload,meta)
  self.assertEqual((ns,meta),before);self.assertEqual(after[:meta['directory_bytes']],payload[:meta['directory_bytes']])
  self.assertEqual(after[m['entry_section_offset']:m['entry_section_offset']+8],payload[meta['entry_section_offset']:meta['entry_section_offset']+8])
  self.assertEqual(after[m['raw_section_offset']:m['raw_section_offset']+8],b'oldCPraw')
  self.assertEqual(m['type_capacity'],103);self.assertEqual(m['derived_class_pools'],4);self.assertEqual(len(rows),3)

 def test_distinct_original_pool_dimensions_per_group(self):
  ns,blobs,payload,meta=pools();after,m,_=self.project(ns,blobs,payload,meta)
  rows=[struct.unpack_from('<6I',after,24*g['type_id'])for g in ns['slots']]
  self.assertEqual([r[1]for r in rows],[5,5,6]);self.assertNotEqual(rows[0][4],rows[2][4])
  self.assertEqual(m['constant_pool_entries'],17)

 def test_every_hidden_self_class_has_its_own_identity(self):
  ns,blobs,payload,meta=pools();after,m,bindings=self.project(ns,blobs,payload,meta)
  for g,b in zip(ns['slots'],bindings):
   start=struct.unpack_from('<I',after,24*g['type_id'])[0]
   self.assertEqual(struct.unpack_from('<II',after,m['entry_section_offset']+8*(start+2))[1],g['type_id'])
   self.assertEqual(b['Class_bindings'],{'CPParserFixture':g['type_id'],'java/lang/Object':1})
   self.assertEqual(b['original_Class'],g['class_file'])

 def test_parent_payload_hash_rejected(self):
  ns,blobs,payload,meta=pools()
  with self.assertRaises(ValueError):self.project(ns,blobs,b'X'+payload[1:],meta)

 def test_wrong_original_class_rejected(self):
  ns,blobs,payload,meta=pools();blobs['c']=blobs['b']
  with self.assertRaises(ValueError):self.project(ns,blobs,payload,meta)

 def test_future_parent_resolution_rejected(self):
  ns,blobs,payload,meta=pools()
  with self.assertRaises(ValueError):self.project(ns,blobs,payload,meta,lambda name:100)

 def test_negative_parent_resolution_rejected(self):
  ns,blobs,payload,meta=pools()
  with self.assertRaises(ValueError):self.project(ns,blobs,payload,meta,lambda name:-1)

 def test_boolean_parent_resolution_rejected(self):
  ns,blobs,payload,meta=pools()
  with self.assertRaises(ValueError):self.project(ns,blobs,payload,meta,lambda name:True)

 def test_incomplete_parent_directory_rejected(self):
  ns,blobs,payload,meta=pools();meta['directory_bytes']-=24
  with self.assertRaises(ValueError):self.project(ns,blobs,payload,meta)

 def test_overlapping_parent_regions_rejected(self):
  ns,blobs,payload,meta=pools();meta['raw_section_offset']=meta['entry_section_offset']
  with self.assertRaises(ValueError):self.project(ns,blobs,payload,meta)

 def test_trailing_unbound_parent_bytes_rejected(self):
  ns,blobs,payload,meta=pools();meta['raw_CP_bytes']-=1
  with self.assertRaises(ValueError):self.project(ns,blobs,payload,meta)


def run(output):
 suite=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c)for c in (BatchOwnership,CPPreservation))
 result=unittest.TextTestRunner(verbosity=1).run(suite);assert result.wasSuccessful()
 out=Path(output);out.mkdir();inputs=[B.M.F.A.artifact(p)for p in [__file__,M.__file__,B.__file__,C.__file__]]
 for r in inputs:B.M.F.A.checked(r)
 p=out/'verification.json';p.write_text(json.dumps(dict(verified=True,case_count=result.testsRun,pure_Source_contracts_only=True,
     no_actual_Class_admission_or_execution_claimed=True,inputs=inputs),indent=2)+'\n',encoding='utf8')
 print(json.dumps(dict(verified=True,cases=result.testsRun,receipt=B.M.F.A.artifact(p))),flush=True)
