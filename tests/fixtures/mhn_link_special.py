"""Controlled LLILM-to-V protocol fixture on the existing normal ASM heap/owners.

No runtime code lives here. Managed object allocation/fields use the existing
formal ASM fixture. Python supplies only VM metadata and native test requests.
"""
import ctypes as C
import importlib.util
from pathlib import Path
import sys
sys.dont_write_bytecode=True

def installed_root():
 for directory in Path(__file__).resolve().parents:
  if (directory/'tests/method_handle_special_dispatch_native.py').is_file() and (directory/'native').is_dir():return directory
 raise RuntimeError('Installed normal Special fixture/project root not found')
ROOT=installed_root()
spec=importlib.util.spec_from_file_location('link_special_formal_existing_fixture',ROOT/'tests/method_handle_special_dispatch_native.py')
OLD=importlib.util.module_from_spec(spec);spec.loader.exec_module(OLD)
P,Q,U,fn,check=OLD.P,OLD.Q,OLD.U,OLD.fn,OLD.check

class Fixture(OLD.Fixture):
 def signature_call(self,args,signature,ctx=None):
  values=(Q*len(args))(*args)
  return fn(self.dll,'boom_mhn_intrinsic_signature_invoke',Q,P,P,P)(C.byref(ctx or self.ctx),values,C.addressof(signature))
 def prepare_shape(self,*,publish=True,unavailable=0):
  self.a=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.other_layout),C.byref(self.ctx))
  self.b=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.other_layout),C.byref(self.ctx))
  check(self.a and self.b and not self.ctx.kind,'two additional normal unrooted user objects')
  self.member_value=self.ordinary_target((2,24,2),28,unavailable=unavailable)
  self.sig=self.signature(3,[2,2,24,2,4939],28)
  if publish:self.publish_special((2,2,24,2,4939),28)
  self.put64(self.typed_state,16,0xbad0bad0bad0bad0)
  return self.member_value
 def exact_call(self,value=0x80000001,*,ctx=None):
  return self.signature_call((self.other,self.a,value,self.b,self.member_value),self.sig,ctx)
