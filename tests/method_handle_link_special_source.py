"""Original-Class/CP guards for the separate static Special source seam."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
OLD=load('special_source_original_fixtures',ROOT/'tests/method_handle_sigpoly_call_source.py')
API=load('special_source_current_API',ROOT/'scripts/method-handle-link-special-source.py')

def fixture(descriptor='(Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;Ljava/lang/invoke/MemberName;)V',**kwargs):
 f=OLD.Fixture('linkToSpecial',descriptor,**kwargs);f.caller['id']=20;f.selected['90']['class_id']=20;return f
def project(f,**overrides):
 params=dict(caller=f.caller,raw_class=f.raw_class,method_handle=f.method_handle,raw_handle=f.raw_handle,
  constant=f.constant,opcode=f.opcode,selected_methods=f.selected,bspc=f.bspc,sorts=bytes(f.sorts),
  ir_api=OLD.IR,frame_api=OLD.FRAME,split_descriptor=OLD.split_descriptor,
  resolve_type=lambda loader,descriptor:f.ids[descriptor],canonicalize=f.packet,sigpoly_api=OLD.API)
 params.update(overrides);return API.project_site(**params)

class LinkSpecialSourceTests(unittest.TestCase):
 def test_observed_static_CP_keeps_receiver_I_and_void(self):
  m=project(fixture());self.assertEqual(m['full_parameter_type_IDs'],[1,1,8,1,2])
  self.assertEqual((m['user_argument_count'],m['raw_argument_count'],m['full_return_type_ID']),(4,5,12))
  self.assertFalse(m['implicit_MethodHandle_receiver']);self.assertTrue(m['first_user_is_existing_receiver'])
  self.assertFalse(m['Source_declaration_is_callable_target'])
 def test_original_source_input_is_not_mutated(self):
  f=fixture();before=copy.deepcopy(f.__dict__);project(f);self.assertEqual(f.__dict__,before)
 def test_constructor_shape_is_a_signature_not_a_Ctor_UID(self):
  m=project(fixture('(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)V'))
  self.assertEqual(m['raw_argument_count'],2);self.assertTrue(m['target_RMN_not_known_from_source_call'])
 def test_Object_result_remains_distinct_from_void(self):
  v=project(fixture());obj=project(fixture('(Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;Ljava/lang/invoke/MemberName;)Ljava/lang/Object;'))
  self.assertNotEqual(v['canonical_BSGN_hex'],obj['canonical_BSGN_hex'])
 def test_original_annotation_required(self):
  with self.assertRaisesRegex(ValueError,'annotation'):project(fixture(annotated=False))
 def test_Code0_declaration_is_not_ordinary_Java(self):
  with self.assertRaisesRegex(ValueError,'declaration differs'):project(fixture(native_code=b'\x01\xb0'))
 def test_selected_Code_required(self):
  with self.assertRaisesRegex(ValueError,'not selected'):project(fixture(),selected_methods={})
 def test_changed_Class_digest_rejected(self):
  f=fixture()
  with self.assertRaisesRegex(ValueError,'Class bytes'):project(f,raw_class=f.raw_class+b'\0')
 def test_changed_selected_Code_digest_rejected(self):
  f=fixture();f.selected['90']['code_sha256']='0'*64
  with self.assertRaisesRegex(ValueError,'not selected'):project(f)
 def test_exact_Object_receiver_required(self):
  with self.assertRaisesRegex(ValueError,'Object receiver'):
   project(fixture('(Ljava/lang/String;Ljava/lang/invoke/MemberName;)V'))
 def test_primitive_receiver_and_missing_control_rejected(self):
  for descriptor in ('(ILjava/lang/invoke/MemberName;)V','(Ljava/lang/Object;)V'):
   with self.subTest(descriptor=descriptor),self.assertRaises(ValueError):project(fixture(descriptor))
 def test_other_primitive_arguments_and_results_not_admitted(self):
  for descriptor in ('(Ljava/lang/Object;JLjava/lang/invoke/MemberName;)V','(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)F'):
   with self.subTest(descriptor=descriptor),self.assertRaisesRegex(ValueError,'Object/int'):project(fixture(descriptor))
 def test_observed_exact_I_return_retains_full_ID_and_raw_receiver(self):
  m=project(fixture('(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/invoke/MemberName;)I'))
  self.assertEqual(m['full_parameter_type_IDs'],[1,1,2])
  self.assertEqual((m['user_argument_count'],m['raw_argument_count']),(2,3))
  self.assertEqual((m['full_return_type_ID'],m['canonical_return_type_ID']),(8,8))
  self.assertFalse(m['implicit_MethodHandle_receiver'])
 def test_narrow_integral_returns_are_not_silently_admitted_as_I(self):
  for result in ('Z','B','C','S'):
   with self.subTest(result=result),self.assertRaisesRegex(ValueError,'Object/int'):
    project(fixture('(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)'+result))
 def test_I_return_key_is_distinct_from_Object_and_void(self):
  prefix='(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/invoke/MemberName;)'
  models=[project(fixture(prefix+result))for result in ('I','V','Ljava/lang/Object;')]
  self.assertEqual(len({m['canonical_BSGN_hex']for m in models}),3)
 def test_signature_epoch_and_capacity_tamper_rejected(self):
  for offset,code,value in ((32,'<Q',18),(48,'<I',33)):
   f=fixture()
   def changed(*args):
    raw=bytearray(f.packet(*args));struct.pack_into(code,raw,offset,value);return bytes(raw)
   with self.subTest(offset=offset),self.assertRaisesRegex(ValueError,'namespace'):project(f,canonicalize=changed)
 def test_serialized_key_return_tamper_rejected(self):
  m=project(fixture());raw=bytearray.fromhex(m['canonical_BSGN_hex']);struct.pack_into('<I',raw,28,1);m['canonical_BSGN_hex']=raw.hex()
  with self.assertRaisesRegex(ValueError,'return'):API.key_assembly([m])
 def test_serialized_signature_user_tamper_rejected(self):
  m=project(fixture());m['user_parameter_type_IDs'][2]=1
  with self.assertRaisesRegex(ValueError,'population'):API.key_assembly([m])
 def test_key_data_has_no_pool_roots_or_publisher(self):
  m=project(fixture());text=API.key_assembly([m]);self.assertIn('PUBLIC '+m['signature_symbol'],text)
  self.assertNotIn('.data',text);self.assertNotIn('boom_mhn_invoke_exact_pool',text);self.assertNotIn('intern',text)
 def test_wrapper_is_exact_existing_rawargv_tail_bridge(self):
  m=project(fixture());text,imports=API.wrapper_assembly(m,sigpoly_api=OLD.API)
  old,original_imports=OLD.API.wrapper_assembly(m,pool_symbol='boom_mhn_invoke_exact_pool')
  self.assertEqual((text,imports),(old,original_imports));self.assertIn('lea r8,'+m['signature_symbol'],text)
  self.assertNotIn('lea r9',text);self.assertNotIn('mov rcx',text);self.assertNotIn('mov rdx',text)
 def test_batch_source_inverse_and_duplicate_rejection(self):
  m=project(fixture());text,inverse=API.batch_assembly([m],sigpoly_api=OLD.API)
  self.assertTrue(inverse['source_inverses'][0]['complete_original_source_inverse_equal'])
  self.assertEqual(text.count('EXTERN boom_mhn_intrinsic_signature_invoke:PROC'),1)
  with self.assertRaisesRegex(ValueError,'Unique'):API.batch_assembly([m,m],sigpoly_api=OLD.API)
 def test_source_symbol_injection_rejected(self):
  m=project(fixture());m['label']='boom_x\nEND'
  with self.assertRaisesRegex(ValueError,'symbol'):API.key_assembly([m])
if __name__=='__main__':unittest.main()
