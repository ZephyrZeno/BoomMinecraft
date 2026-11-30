"""Original Class native declaration guards; no runtime or Guest execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
API=load('class_get_PD_source',ROOT/'scripts/class-get-protection-domain-source.py')
OLD=load('class_get_PD_existing_declaration',ROOT/'scripts/class-protection-domain-source.py')
FRAME=load('class_get_PD_original_Frame',ROOT/'scripts/verify-batch-frames.py')
CF=load('class_get_PD_Classfile_fixture',ROOT/'tests/method_handle_sigpoly_call_source.py')

def fixture(*,access=0x102,code=None,name='getProtectionDomain0',descriptor='()Ljava/security/ProtectionDomain;'):
 c=CF.Classfile('java/lang/Class');c.method(name,descriptor,access,code);raw=c.bytes()
 row=dict(id=17,name='java/lang/Class',method_ids=[7001],origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=hashlib.sha256(raw).hexdigest()))
 return row,raw
def project(row,raw):return API.project(row,raw,FRAME.original_methods,class_domain_api=OLD)

class ClassGetProtectionDomainSourceTests(unittest.TestCase):
 def test_original_private_instance_native_and_source_UID(self):
  row,raw=fixture();native=project(row,raw)
  self.assertEqual((native['method'],native['class_id'],native['access'],native['operation']),(7001,17,0x102,0))
  self.assertIsNone(native['code_sha256'])
 def test_original_input_dictionaries_not_mutated(self):
  row,raw=fixture();before=copy.deepcopy(row);project(row,raw);self.assertEqual(row,before)
 def test_Class_digest_changed_rejected(self):
  row,raw=fixture()
  with self.assertRaisesRegex(ValueError,'Class bytes'):project(row,raw+b'\0')
 def test_nonbootstrap_or_wrong_module_rejected(self):
  for key,value in (('loader','application'),('source_id','jdk:other')):
   row,raw=fixture();row['origin'][key]=value
   with self.subTest(key=key),self.assertRaisesRegex(ValueError,'bootstrap'):project(row,raw)
 def test_public_static_or_non_native_flags_rejected(self):
  for access in (0x101,0x10a,0x2):
   with self.subTest(access=access),self.assertRaisesRegex(ValueError,'native ABI'):project(*fixture(access=access))
 def test_Java_Code_on_native_is_not_a_provider(self):
  with self.assertRaisesRegex(ValueError,'native ABI'):project(*fixture(code=b'\x01\xb0'))
 def test_descriptor_or_name_mismatch_rejected(self):
  for args in (dict(name='getProtectionDomain'),dict(descriptor='(Ljava/lang/Class;)Ljava/security/ProtectionDomain;')):
   with self.subTest(args=args),self.assertRaisesRegex(ValueError,'declaration'):project(*fixture(**args))
 def test_changed_method_inventory_rejected(self):
  row,raw=fixture();row['method_ids'].append(7002)
  with self.assertRaisesRegex(ValueError,'inventory'):project(row,raw)
 def test_numeric_UID_injection_or_boolean_rejected(self):
  for value in ('1\nEND',True,-1,2**32):
   row,raw=fixture();row['method_ids'][0]=value
   with self.subTest(value=value),self.assertRaisesRegex(ValueError,'namespace'):project(row,raw)
 def test_only_facade_uses_shared_pool_service_and_original_Frame(self):
  native=project(*fixture());text=API.assembly(native,FRAME.native_adapter)
  self.assertIn('PUBLIC boom_m7001\nPUBLIC boom_m7001_native',text)
  self.assertIn('EXTERN boom_class_protection_domain_pool:BYTE',text)
  self.assertIn('EXTERN boom_trace_method7001:BYTE',text)
  self.assertNotIn('PUBLIC boom_class_protection_domain_pool',text)
  self.assertNotIn('boom_object_new',text)
 def test_native_projection_tamper_rejected(self):
  for key,value in (('operation',1),('access',0x10a),('owner','java/security/AccessController'),('code_sha256','x')):
   native=project(*fixture());native[key]=value
   with self.subTest(key=key),self.assertRaisesRegex(ValueError,'private instance'):API.assembly(native,FRAME.native_adapter)
 def test_whole_standard_adapter_body_is_unchanged(self):
  native=project(*fixture());text=API.assembly(native,FRAME.native_adapter)
  exact=FRAME.native_adapter(7001,17,API.POOL,API.SERVICE,0)
  self.assertIn(exact+'\nEND\n',text)
if __name__=='__main__':unittest.main()
