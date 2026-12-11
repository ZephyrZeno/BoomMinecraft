"""Pure Source bounds/inverse checks, not a native bank-capacity claim."""
from pathlib import Path
import importlib.util
import unittest

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('hidden_capacity_test',ROOT/'scripts/hidden-class-template-capacity-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)


class NativeCapacitySource(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.before=M.original_kernel()

 def test_legacy64_is_identical(self):
  after,p=M.project_kernel(self.before,64);self.assertEqual(after,self.before);self.assertEqual(p['changed_procedures'],[])

 def test_128_only_changes_native_count_guard(self):
  after,p=M.project_kernel(self.before,128);self.assertIn(' cmp eax,127\n',M.procedures(after)['hcd6_pool_valid']);self.assertEqual(p['changed_procedures'],['hcd6_pool_valid'])

 def test_256_and_512_whole_inverse(self):
  for n in (256,512):
   after,p=M.project_kernel(self.before,n);self.assertEqual(M.restore(after,p),self.before);self.assertEqual(p['slot_limit'],4096)

 def test_struct64_strides_not_globally_replaced(self):
  after,_=M.project_kernel(self.before)
  for text in (' cmp DWORD PTR [rcx+172],64\n',' cmp DWORD PTR [rcx+220],64\n',' cmp DWORD PTR [r10+8],64\n'):
   self.assertEqual(after.count(text),self.before.count(text));self.assertGreater(after.count(text),0)

 def test_all_other_procedures_exact(self):
  after,_=M.project_kernel(self.before);old,new=M.procedures(self.before),M.procedures(after)
  self.assertEqual({k:v for k,v in old.items()if k!='hcd6_pool_valid'},{k:v for k,v in new.items()if k!='hcd6_pool_valid'})

 def test_does_not_claim_native_or_image_admission(self):
  _,p=M.project_kernel(self.before);self.assertTrue(p['Source_only']);self.assertTrue(p['no_data_bank_or_actual_runtime_admitted'])

 def test_invalid_limits_rejected(self):
  for n in (True,False,0,-1,32,63,65,127,513,1024,4096,2**32,'512',512.0,None):
   with self.subTest(limit=n),self.assertRaises(ValueError):M.project_kernel(self.before,n)

 def test_unqualified_kernel_rejected(self):
  for src in (self.before.replace('hcd6_pool_valid PROC PRIVATE','different PROC PRIVATE'),self.before+'\n',self.before.replace('\n','\r\n')):
   with self.subTest(source=src[:20]),self.assertRaises(ValueError):M.project_kernel(src)

 def test_policy_guard_edit_rejected(self):
  src=self.before.replace(' cmp DWORD PTR [rdx+16],10\n',' cmp DWORD PTR [rdx+16],7\n',1)
  with self.assertRaises(ValueError):M.project_kernel(src)

 def test_slot_guard_edit_rejected(self):
  src=self.before.replace(' cmp eax,4095\n',' cmp eax,8191\n',1)
  with self.assertRaises(ValueError):M.project_kernel(src)

 def test_projected_bytes_tamper_rejected(self):
  after,p=M.project_kernel(self.before)
  with self.assertRaises(ValueError):M.restore(after.replace(' cmp eax,511\n',' cmp eax,1023\n',1),p)

 def test_inconsistent_proof_rejected(self):
  after,p=M.project_kernel(self.before);p=dict(p,after='not the guard')
  with self.assertRaises(ValueError):M.restore(after,p)


if __name__=='__main__':unittest.main()
