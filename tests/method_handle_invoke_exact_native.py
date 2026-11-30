"""Exact/basic MethodHandle frontend A/B native component regression.

Use explicit production candidate/proof and complete fixture proof. Stage A
reports wrong types as unsupported20; stage B exercises the mismatch factory
protocol using controlled ASM callbacks and normal Class[]/MethodType/WMT
objects. Original Java factories, messages and complete LF/game execution are
outside this fixture's scope. Managed fields are initialized only by ASM.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import threading
import time
import traceback
sys.dont_write_bytecode=True

def installed_root():
 for directory in Path(__file__).resolve().parents:
  if (directory/'tests/method_handle_intrinsic_dispatch_native.py').is_file() and (directory/'native').is_dir():
   return directory
 raise RuntimeError('Installed typed intrinsic fixture/project root not found')
ROOT=installed_root()
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
D=load('formal_exact_typed_fixture',ROOT/'tests/method_handle_intrinsic_dispatch_native.py')
P,Q,U,fn,check=D.P,D.Q,D.U,D.fn,D.check
F=D
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_invoke_exact.asm'
WMT_FACTORY_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_invoke_exact_wmt.asm'

class Fixture(D.Fixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  self.exact_pool=(C.c_ubyte*160).in_dll(dll,'boom_mhn_invoke_exact_pool')
  self.field_reads=(U*5).in_dll(dll,'fixture_exact_field_reads')
  self.exact_layouts={4941:(C.c_ubyte*24).in_dll(dll,'fixture_exact_MH_layout'),
   4925:(C.c_ubyte*24).in_dll(dll,'fixture_exact_LF_layout'),
   4978:(C.c_ubyte*24).in_dll(dll,'fixture_method_type_layout')}
  extra=[]
  for ident,size,refs in ((4941,34,4),(4925,54,5),(4978,48,6)):
   t=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,1,0,C.addressof(self.type_by_id[2]),0,0,0))
   ancestors=self.buffer(struct.pack('<Q',C.addressof(self.type_by_id[2])))
   self.put64(t,24,C.addressof(ancestors));self.put32(t,32,1)
   self.type_by_id[ident]=t;self.sorts[ident]=1
   self.put64_at(C.addressof(self.records)+ident*48,0,C.addressof(t))
   extra.append(struct.pack('<QQIIQII',C.addressof(self.exact_layouts[ident]),C.addressof(t),ident,0,size,refs,0))
  count=U.from_address(C.addressof(self.rmap)+8).value
  at=Q.from_address(C.addressof(self.rmap)+16).value
  self.exact_rows=self.buffer(C.string_at(at,count*40)+b''.join(extra))
  self.exact_index=(Q*128)();self.keep.append(self.exact_index)
  self.put32(self.rmap,8,count+3);self.put64(self.rmap,16,C.addressof(self.exact_rows))
  self.put64(self.rmap,32,C.addressof(self.exact_index));self.put32(self.rmap,40,127);self.put32(self.rmap,44,0)
  check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'real extended MH/MT/LF runtime index')
  for off,value in ((104,C.addressof(self.exact_layouts[4978])),(112,C.addressof(self.type_by_id[4978]))):self.put64(self.pool,off,value)
  self.put32(self.pool,304,4978)
  for off,value in ((0,0x4546484d),(4,1),(8,160),(12,32),(72,4941),(76,4925),(80,4978),
      (84,4939),(88,5206),(92,47337),(96,46271),(100,5)):self.put32(self.exact_pool,off,value)
  self.initmap=self.buffer(bytes(self.cap*16))
  self.put64_at(C.addressof(self.initmap)+2*16,0,C.addressof(self.holder_desc))
  fields=(Q*5).in_dll(dll,'fixture_exact_field_maps')
  for off,value in ((16,C.addressof(self.pool)),(24,C.addressof(self.mhct)),(32,C.addressof(self.bspc)),
      (40,C.addressof(self.initmap)),(48,C.addressof(fields)),(56,self.target_pointer),(64,self.target_pointer),
      (104,self.epoch),(112,self.namespace_token)):self.put64(self.exact_pool,off,value)

 def mirror(self,ident):
  result=fn(self.rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),ident)
  check(result and not self.ctx.kind,'actual canonical Class mirror')
  return result

 def method_type(self,ids,result):
  params=(Q*len(ids))(*(self.mirror(i)for i in ids));self.keep.append(params)
  argv=(Q*5)(self.heap,self.mirror(result),C.addressof(params),len(ids),C.addressof(self.type_by_id[5206]))
  value=fn(self.dll,'fixture_new_method_type',P,P,P)(C.byref(self.ctx),argv)
  check(value and not self.ctx.kind,'normal ASM-created MethodType and Class[]')
  return value

 def object(self,ident,fields):
  offsets=(U*len(fields))(*(p[0]for p in fields));values=(Q*len(fields))(*(p[1]for p in fields))
  argv=(Q*5)(self.heap,C.addressof(self.exact_layouts[ident]),C.addressof(offsets),C.addressof(values),len(fields))
  value=fn(self.dll,'fixture_exact_new_object',P,P,P)(C.byref(self.ctx),argv)
  check(value and not self.ctx.kind,'normal ASM-created MH/LF')
  return value

 def prepare(self,ids=(),result=2,*,bad_form=False):
  # This is an ordinary NMTH144+old-owner Record128, never an intrinsic record.
  member=self.static_target([4941,*ids],result)
  typ=self.method_type(ids,result)
  form=0 if bad_form else self.object(4925,[(24,member)])
  mh=self.object(4941,[(0,typ),(8,form)])
  self.mh,self.mt,self.lf,self.member=mh,typ,form,member
  return mh

 def site(self,ids=(),result=2,mode=1):
  params=(U*len(ids))(*ids);self.keep.append(params)
  return self.buffer(struct.pack('<8I4Q',0x4953484d,1,64,mode,len(ids),result,2,86,
   C.addressof(params),self.epoch,self.namespace_token,0))

 def invoke(self,mh,args=(),*,site=None,ctx=None):
  values=(Q*(len(args)+1))(mh,*args);s=site or self.site();context=ctx or self.ctx
  return fn(self.dll,'boom_mhn_invoke_exact_external',Q,P,P,P,P)(C.byref(context),values,C.addressof(s),C.addressof(self.exact_pool))

 def no_leaks(self):
  check(U.from_address(C.addressof(self.owner)+72).value==1,'only original open MHIO lifetime admission remains')
  check(U.from_address(C.addressof(self.owner)+80).value==0,'all frontend scratch tokens released')
  check(U.from_address(C.addressof(self.intrinsic_owner)+64).value==0,'ordinary frontend never entered intrinsic cache')

class WMTFixture(Fixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  self.wstate=(C.c_ubyte*256).in_dll(dll,'fixture_wmt_state')
  self.wmt_layout=(C.c_ubyte*24).in_dll(dll,'fixture_wmt_layout')
  self.put64(self.wstate,24,self.heap)
  # A minimal faithful Throwable-assignability view. Full RuntimeException ancestry
  # and original Java constructor/Throwable fields are outside this ABI fixture.
  self.wmt_type=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,1,0,C.addressof(self.type_by_id[11]),0,0,0))
  ancestors=self.buffer(struct.pack('<2Q',C.addressof(self.type_by_id[11]),C.addressof(self.type_by_id[2])))
  self.put64(self.wmt_type,24,C.addressof(ancestors));self.put32(self.wmt_type,32,2)
  self.type_by_id[5094]=self.wmt_type;self.exact_layouts[5094]=self.wmt_layout;self.sorts[5094]=1
  self.put64_at(C.addressof(self.records)+5094*48,0,C.addressof(self.wmt_type))
  count=U.from_address(C.addressof(self.rmap)+8).value;at=Q.from_address(C.addressof(self.rmap)+16).value
  row=struct.pack('<QQIIQII',C.addressof(self.wmt_layout),C.addressof(self.wmt_type),5094,0,44,5,0)
  self.wmt_rows=self.buffer(C.string_at(at,count*40)+row);self.wmt_index=(Q*128)();self.keep.append(self.wmt_index)
  self.put32(self.rmap,8,count+1);self.put64(self.rmap,16,C.addressof(self.wmt_rows));self.put64(self.rmap,32,C.addressof(self.wmt_index));self.put32(self.rmap,44,0)
  check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'real WMT5094 runtime row/index')
  self.put64(self.pool,152,C.addressof(self.type_by_id[5206]))
  self.mt_factory=C.cast(fn(dll,'fixture_wmt_method_type_factory',Q,P,P),P).value
  self.wmt_factory=C.cast(fn(dll,'fixture_wmt_exception_factory',Q,P,P),P).value
  self.put64(self.exact_pool,56,self.mt_factory);self.put64(self.exact_pool,64,self.wmt_factory)
  self.factory_descriptors={}
  for ident,label in ((4978,'fixture_wmt_MT_initialize'),(4921,'fixture_wmt_Invokers_initialize')):
   cause=(Q*1)();self.keep.append(cause)
   init=C.cast(fn(dll,label,Q,P),P).value
   descriptor=self.buffer(struct.pack('<4IQ2I4Q',0x434c4153,2,0,0,init,ident,0,0,0,0,C.addressof(cause)))
   self.factory_descriptors[ident]=descriptor
   self.put64_at(C.addressof(self.initmap)+ident*16,0,C.addressof(descriptor))

 def prepare(self,*args,**kwargs):
  mh=super().prepare(*args,**kwargs)
  rows=[C.string_at(self.target_row,32),struct.pack('<4I2Q',46271,4921,8,1,self.wmt_factory,0),
        struct.pack('<4I2Q',47337,4978,9,1,self.mt_factory,0)]
  self.factory_rows=self.buffer(b''.join(rows))
  self.put64(self.mhct,48,C.addressof(self.factory_rows))
  self.put32(self.mhct,12,3);self.put32(self.mhct,72,3)
  self.put32(self.pool,212,65536);self.put32(self.mhct,56,65536)
  return mh

 def inspect_type(self,oop):
  context=type(self.ctx)()
  row=fn(self.rt,'boom_runtime_row',P,P,P,P)(oop,C.addressof(self.rmap),C.byref(context))
  check(row and not context.kind,'real current runtime row of result')
  return U.from_address(row+16).value

 def mirror_id(self,mirror):
  context=type(self.ctx)()
  ident=fn(self.rt,'boom_java_class_typeid',U,P,P,P)(C.byref(context),C.addressof(self.jcls),mirror)
  check(ident!=0xffffffff and not context.kind,'actual canonical Class mirror reverse mapping')
  return ident

 def expected_method_type(self):
  mt=Q.from_address(C.addressof(self.wstate)+48).value
  check(mt and self.inspect_type(mt)==4978,'factory returned actual normal MethodType')
  rtype=Q.from_address(mt).value;array=Q.from_address(mt+8).value
  count=Q.from_address(array-16).value//8
  return dict(oop=mt,result=self.mirror_id(rtype),parameters=[self.mirror_id(Q.from_address(array+i*8).value)for i in range(count)])

def run_exact_cases(rt,make_fixture):
 results=[]
 def case(name,body):
  f=make_fixture(name);extra=body(f)or{}
  f.no_leaks();f.ctx.kind=0;f.ctx.pending=0;f.close()
  results.append(dict(case=name,verified=True,**extra))

 def reuse(f):
  mh=f.prepare();f.put64(f.state,16,f.other)
  member_rmn=Q.from_address(f.member+24).value
  roots=bytes(f.owner_roots);bank=bytes(f.owner_records)
  check(f.old_enter()==0,'ordinary RMN inspection lease')
  try:
   record=fn(f.dll,'boom_mhn_method_owner_find',P,P,P)(C.addressof(f.owner),member_rmn)
   check(record and U.from_address(record+4).value==1,'ordinary operation1 record, not intrinsic')
   original_record=C.string_at(record,128)
  finally:check(f.old_leave()==0,'ordinary inspection release')
  for _ in range(8):
   check(f.invoke(mh)==f.other and not f.ctx.kind,'repeat normal LF raw entry')
   check(bytes(f.owner_roots)==roots and bytes(f.owner_records)==bank,'no new RMN/cache/root publication')
  check(C.string_at(record,128)==original_record,'canonical ordinary record preserved')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==1,'original Class ensure once')
  return dict(requests=8,canonical_ordinary_RMN=member_rmn,cache_record_unchanged=True)
 case('ordinary_LF_RMN_reused_without_intrinsic_cache',reuse)

 def mismatch(f):
  mh=f.prepare((3,),3,bad_form=True)
  # Return full ID differs although both are L. A must reject before form.
  f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=21,22,3,0x1234567890abcdef
  tail=bytes(f.ctx)[4:];site=f.site((2,),2)
  check(f.invoke(mh,(f.other,),site=site)==0 and f.ctx.kind==20,'exact ref mismatch explicitly unsupported A')
  check(bytes(f.ctx)[4:]==tail and list(f.field_reads)==[1,0,0,1,1],
   'full type mismatch before any form/vmentry read; origin and opaque preserved')
  check(Q.from_address(C.addressof(f.state)).value==0,'no target callback on wrong type')
  return dict(requests=1,WMT_materialized=False,mismatch_before_form=True,expected_kind=20)
 case('A_full_reference_type_mismatch_precedes_form',mismatch)

 def parameter_mismatch(f):
  mh=f.prepare((20,),24,bad_form=True) # Z and I have same basic category, different full IDs.
  check(f.invoke(mh,(1,),site=f.site((24,),24))==0 and f.ctx.kind==20,'Z parameter is not exact I')
  check(list(f.field_reads)==[1,0,0,1,1]and Q.from_address(C.addressof(f.state)).value==0,'parameter mismatch precedes form')
  return dict(requests=1,WMT_materialized=False,full_Z_vs_I_rejected=True)
 case('A_full_parameter_type_mismatch_precedes_form',parameter_mismatch)

 def basic(f):
  mh=f.prepare((3,),3);f.put64(f.state,16,f.other)
  check(f.invoke(mh,(f.other,),site=f.site((2,),2,mode=2))==f.other and not f.ctx.kind,'internal basic erases only reference IDs')
  check(list((Q*2).from_address(C.addressof(f.state)+64))==[mh,f.other],'ordinary LF argument declaration order')
  return dict(requests=1,mode='invokeBasic',full_reference_IDs_differ_but_basic_L_matches=True)
 case('basic_reference_erasure_with_normal_target_assignability',basic)

 def pending(f):
  mh=f.prepare((2,),2);site=f.site((2,),2)
  for kind,pending in ((16,f.other),(0,f.other),(12,0)):
   f.ctx.kind,f.ctx.pending=kind,pending
   f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=77,88,2,0x1122334455667788
   expected=bytes(f.ctx);roots=bytes(f.owner_roots)
   check(f.invoke(mh,(f.other,),site=site)==0 and bytes(f.ctx)==expected,'incoming full Context32 guard')
   check(bytes(f.owner_roots)==roots and not any(f.field_reads),'incoming guard takes no field/root/target action')
  f.ctx.kind=0;f.ctx.pending=0
  data=struct.pack('<4I2Q',16,91,92,4,f.other,0xfedcba9876543210)
  C.memmove(C.addressof(f.state)+320,data,32);f.put32(f.state,12,1)
  check(f.invoke(mh,(f.other,),site=site)==0 and bytes(f.ctx)==data,'target pending preserves all32 bytes with finally')
  return dict(requests=4,original_pending_Context32_preserved=True)
 case('incoming_and_target_pending_finally',pending)

 def gc(f):
  mh=f.prepare((2,),2);f.put64(f.state,16,f.other);f.put64(f.state,40,f.other);f.put32(f.state,12,2)
  check(f.invoke(mh,(f.other,),site=f.site((2,),2))==f.other and not f.ctx.kind,'real collection inside ordinary LF callback')
  check(U.from_address(C.addressof(f.state)+48).value==1,'normal ref argument retained by actual MHRO temporary roots')
  contains=fn(rt,'boom_heap_contains',U,P,P)
  for name,oop in [('MH',mh),('MethodType',f.mt),('LambdaForm',f.lf),('MemberName',f.member),('referenceArgument',f.other)]:
   check(contains(f.heap,oop)==1,'actual live object after callback GC '+name)
  check(U.from_address(C.addressof(f.state)+52).value==2,'callback has persistent owner and frontend old-owner leases')
  check(U.from_address(C.addressof(f.state)+56).value==0,'ordinary target does not enter MHIO')
  return dict(requests=1,real_GC_inside_raw_entry=True,managed_chain_and_user_reference_survived=True,
   callback_live_root_cells=U.from_address(C.addressof(f.state)+60).value)
 case('ordinary_LF_callback_real_GC_MH_chain_and_argument_rooting',gc)

 def init_pending(f):
  mh=f.prepare();f.put32(f.state,8,0) # Initializer ABI has only Context; it must not inspect argv.
  f.put64(f.holder_desc,16,f.target_pointer)
  throwable=fn(rt,'boom_object_new',P,P,P,P)(f.heap,C.addressof(f.ie_layout),C.byref(f.ctx))
  check(throwable and not f.ctx.kind,'normal Throwable fixture object')
  pending=struct.pack('<4I2Q',16,201,202,3,throwable,0)
  expected=struct.pack('<4I2Q',20,201,202,3,0,0)
  C.memmove(C.addressof(f.state)+320,pending,32);f.put32(f.state,12,1)
  check(f.invoke(mh)==0 and bytes(f.ctx)==expected,'original unbound Class failure bridge keeps source origin, returns kind20')
  cause_cell=Q.from_address(C.addressof(f.holder_desc)+56).value
  check(Q.from_address(cause_cell).value==throwable,'real Class descriptor retains original Throwable cause')
  check(Q.from_address(C.addressof(f.state)).value==1,'only initializer callback runs, not LF entry')
  return dict(requests=1,ordinary_Class_ensure_failure_before_LF_call=True,initializer_is_explicit_ABI_fixture=True,
   original_unbound_EXVM_16_to_20_bridge=True,original_cause_retained=True)
 case('normal_Class_initializer_pending_with_frontend_finally',init_pending)

 def threads(f):
  mh=f.prepare((2,),2);f.put64(f.state,16,f.other);site=f.site((2,),2)
  barrier=threading.Barrier(4);errors=[];seen=[];lock=threading.Lock()
  roots=bytes(f.owner_roots);oldlive=U.from_address(C.addressof(f.owner)+76).value
  def worker(index):
   try:
    ctx=type(f.ctx)();ctx.pc,ctx.method,ctx.depth,ctx.opaque=31+index,41+index,2,0x10000000+index
    initial=bytes(ctx);barrier.wait(timeout=10)
    for _ in range(16):check(f.invoke(mh,(f.other,),site=site,ctx=ctx)==f.other and bytes(ctx)==initial,'parallel ordinary LF result/Context')
    with lock:seen.append(threading.get_native_id())
   except BaseException as error:
    with lock:errors.append(repr(error))
  workers=[threading.Thread(target=worker,args=(i,))for i in range(4)]
  for thread in workers:thread.start()
  for thread in workers:thread.join(15)
  check(not errors and not any(t.is_alive()for t in workers)and len(set(seen))==4,'four OS workers done '+repr(errors))
  check(bytes(f.owner_roots)==roots and U.from_address(C.addressof(f.owner)+76).value==oldlive,'parallel scratch exact root cleanup/cache identity')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==1,'racing original Class ensure initializes once')
  return dict(requests=64,OS_thread_ids=seen,shared_canonical_ordinary_RMN=True)
 case('four_OS_threads_shared_normal_LF_and_ordinary_cache',threads)
 return results

def run_wmt_cases(rt,make_fixture):
 results=[]
 def case(name,body):
  f=make_fixture(name);extra=body(f)or{}
  f.no_leaks();f.ctx.kind=0;f.ctx.pending=0;f.close()
  results.append(dict(case=name,verified=True,**extra))
 def setup(f,mode):
  mh=f.prepare((24,),2,bad_form=True)
  f.put32(f.wstate,16,mode);f.put64(f.wstate,80,f.other)
  f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=401,402,3,0
  return mh,f.site((2,),2)
 def no_target(f):
  check(list(f.field_reads)==[1,0,0,1,1], 'only MethodType fields read before mismatch')
  check(Q.from_address(C.addressof(f.state)).value==0, 'ordinary LF target never executed')
 def calls(f):return [Q.from_address(C.addressof(f.wstate)+offset).value for offset in (0,8)]

 def gc(f):
  mh,site=setup(f,7)
  check(f.invoke(mh,(f.other,),site=site)==0 and f.ctx.kind==16 and f.inspect_type(f.ctx.pending)==5094,
   'normal WMT after real collections inside both factories')
  check(calls(f)==[1,1], 'two original-signature factory callbacks')
  check([U.from_address(C.addressof(f.wstate)+offset).value for offset in (88,92,96,100)]==[1,1,1,1],
   'source L user argument, expected MT, actual MT and Class[] all retained by actual temporary roots')
  check(U.from_address(C.addressof(f.wstate)+148).value==2,'old persistent+frontend owner leases at GC')
  expected=f.expected_method_type()
  check(expected['result']==2 and expected['parameters']==[2], 'canonical mirrors in actual expected MT')
  check((f.ctx.pc,f.ctx.method,f.ctx.depth)==(401,402,3), 'original invocation origin restored for WMT')
  no_target(f)
  return dict(requests=1,real_factory_GC=True,source_L_argument_versus_actual_I_retained=True,
   expected_MethodType=expected,callback_root_cells=U.from_address(C.addressof(f.wstate)+144).value,
   native_capture_state_not_collector_root=True)
 case('source_L_roots_and_expected_MT_survive_two_real_factory_GCs',gc)

 def factory_pending(f,mode):
  mh,site=setup(f,mode)
  throwable=f.object(5094,[])
  context=struct.pack('<4I2Q',16,701,702,4,throwable,0x123456789abcdef0)
  C.memmove(C.addressof(f.wstate)+112,context,32)
  check(f.invoke(mh,(f.other,),site=site)==0 and bytes(f.ctx)==context,'original factory pending all32 bytes preserved')
  check(calls(f)==([1,0]if mode==1 else[1,1]),'factory pending stops following factories')
  no_target(f)
  return dict(requests=1,stage='MethodType'if mode==1 else'WMT',factory_pending_Context32_exact=True)
 case('MethodType_factory_pending_stops_before_WMT_and_form',lambda f:factory_pending(f,1))
 case('WMT_factory_pending_preserved_without_replacement_throw',lambda f:factory_pending(f,2))

 def null_result(f,mode):
  mh,site=setup(f,mode)
  tail=bytes(f.ctx)[4:]
  check(f.invoke(mh,(f.other,),site=site)==0 and f.ctx.kind==7 and not f.ctx.pending,
   'clean NULL factory result is malformed, never false success')
  check(bytes(f.ctx)[4:]==tail,'null factory failure source context tail')
  check(calls(f)==([1,0]if mode==3 else[1,1]),'null result stops exact error factory stage')
  no_target(f)
  return dict(requests=1,expected_kind=7,false_success_rejected=True)
 case('MethodType_factory_NULL_result_rejected',lambda f:null_result(f,3))
 case('WMT_factory_NULL_result_rejected',lambda f:null_result(f,4))

 def bad_MT(f):
  mh,site=setup(f,9)
  check(f.invoke(mh,(f.other,),site=site)==0 and f.ctx.kind==7 and calls(f)==[1,0],
   'normal non-MT return fails actual object layout check')
  no_target(f)
  return dict(requests=1,normal_non_MethodType_object_rejected=True)
 case('wrong_MethodType_factory_layout_rejected_before_WMT',bad_MT)

 def init_failure(f,mode):
  mh,site=setup(f,mode)
  tail=bytes(f.ctx)[4:]
  check(f.invoke(mh,(f.other,),site=site)==0 and f.ctx.kind==20 and not f.ctx.pending,
   'original Class ensure failure cannot materialize WMT or report success')
  check(bytes(f.ctx)[4:]==tail,'source context tail on original Class failure')
  check(calls(f)==([0,0]if mode==8 else[1,0]),'initializer failure precedes raw factory')
  which=4978 if mode==8 else 4921
  check(U.from_address(C.addressof(f.factory_descriptors[which])+8).value==3,'normal ClassDescriptor failed state')
  no_target(f)
  return dict(requests=1,original_Class_ensure_failed=True,declaring_class=which,expected_kind=20)
 case('MethodType_Class_initializer_error_finally',lambda f:init_failure(f,8))
 case('Invokers_Class_initializer_error_finally',lambda f:init_failure(f,10))

 def authority(f):
  mh,site=setup(f,0)
  # The correct original UID at an unrelated entry cannot be substituted for
  # the exact callback pointer held in MHFE160. Only VM metadata is mutated.
  f.put64_at(C.addressof(f.factory_rows)+2*32,16,f.target_pointer)
  check(f.invoke(mh,(f.other,),site=site)==0 and f.ctx.kind==7 and calls(f)==[0,0],
   'factory UID/actual entry pointer identity must agree')
  no_target(f)
  return dict(requests=1,foreign_MHCT_entry_rejected=True)
 case('factory_UID_and_entry_directory_identity_bound',authority)

 def oom(f):
  mh,site=setup(f,0)
  new=fn(rt,'boom_object_new',P,P,P,P);count=0
  while new(f.heap,C.addressof(f.rmn_layout),C.byref(f.ctx)):
   count+=1;check(count<100000,'bounded real heap exhaustion')
  check(f.ctx.kind==3,'real heap exhaustion')
  f.ctx.kind=0;f.ctx.pending=0
  check(f.invoke(mh,(f.other,),site=site)==0 and f.ctx.kind==3 and calls(f)==[0,0],
   'expected Class[] allocation OOM preserved before factory callbacks')
  no_target(f)
  return dict(requests=1,real_heap_OOM=True,preparatory_normal_allocations=count)
 case('expected_Class_array_real_OOM_finally',oom)

 def positive(f):
  mh=f.prepare();f.put64(f.state,16,f.other)
  f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=51,52,3,0x1122334455667788
  expected=bytes(f.ctx)
  for _ in range(2):check(f.invoke(mh)==f.other and bytes(f.ctx)==expected,'B retains frozen A successful ordinary LF path')
  check(calls(f)==[0,0]and U.from_address(C.addressof(f.wstate)+160).value==0 and U.from_address(C.addressof(f.wstate)+164).value==0,
   'success performs neither error factory nor their class initialization')
  return dict(requests=2,positive_A_path_reused=True,error_factories_not_executed=True)
 case('two_positive_A_calls_unchanged_under_B_object',positive)
 return results

def run_exact_smoke(rt,make_fixture):
 f=make_fixture('exact_Object_noarg_early_smoke')
 mh=f.prepare();f.put64(f.state,16,f.other)
 f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=31,32,3,0x123456789abcdef0
 before=bytes(f.ctx);oldlive=F.U.from_address(C.addressof(f.owner)+76).value
 returned=f.invoke(mh)
 observed=dict(result=returned,expected=f.other,Context=bytes(f.ctx).hex(),field_reads=list(f.field_reads),
  calls=F.Q.from_address(C.addressof(f.state)).value,raw_receiver=F.Q.from_address(C.addressof(f.state)+64).value,
  old_users=F.U.from_address(C.addressof(f.owner)+72).value,scratch=F.U.from_address(C.addressof(f.owner)+80).value)
 F.check(returned==f.other and bytes(f.ctx)==before,'normal Object() exact path returns real normal target oop and exact Context32')
 F.check(observed['calls']==1 and observed['raw_receiver']==mh,'ordinary raw LF argv0 is MH receiver')
 F.check(F.U.from_address(C.addressof(f.owner)+76).value==oldlive,'ordinary cache reused without new RMN')
 f.no_leaks();f.close()
 return [dict(case='exact_Object_noarg_early_smoke',verified=True,requests=1,observation=observed)]

def run_wmt_smoke(rt,make_fixture):
 f=make_fixture('WMT5094_expected_MethodType_early_smoke')
 mh=f.prepare((24,),2,bad_form=True);site=f.site((2,),2)
 f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=301,302,3,0
 result=f.invoke(mh,(f.other,),site=site)
 observation=dict(result=result,Context=bytes(f.ctx).hex(),field_reads=list(f.field_reads),
  factory_calls=[F.Q.from_address(C.addressof(f.wstate)+i).value for i in (0,8)],
  target_calls=F.Q.from_address(C.addressof(f.state)).value,
  pending=f.ctx.pending,pending_type=f.inspect_type(f.ctx.pending)if f.ctx.pending else None,
  expected_MethodType=f.expected_method_type()if F.Q.from_address(C.addressof(f.wstate)+48).value else None)
 F.check(result==0 and f.ctx.kind==16 and f.ctx.pending and observation['pending_type']==5094,'real normal WMT5094 pending through original exception_set32')
 F.check((f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque)==(301,302,3,0),'original invokeExact source Context origin')
 F.check(observation['factory_calls']==[1,1]and observation['target_calls']==0 and list(f.field_reads)==[1,0,0,1,1],'wrongtype before form/vmentry and ordinary target')
 F.check(observation['expected_MethodType']['parameters']==[2]and observation['expected_MethodType']['result']==2,'Site declares expected MT, not actual handle type')
 F.check(F.Q.from_address(C.addressof(f.wstate)+56).value==f.mt,'WMT factory first argument is actual MT')
 F.check(F.Q.from_address(C.addressof(f.wstate)+64).value==observation['expected_MethodType']['oop'],'WMT factory second argument is expected MT')
 f.no_leaks();f.ctx.kind=0;f.ctx.pending=0;f.close()
 return [dict(case='WMT5094_expected_MethodType_early_smoke',verified=True,requests=1,observation=observation)]


def run_cases(rt,make_fixture,variant):
 if variant=='A':return run_exact_smoke(rt,make_fixture)+run_exact_cases(rt,make_fixture)
 if variant=='B':return run_wmt_smoke(rt,make_fixture)+run_wmt_cases(rt,make_fixture)
 raise ValueError('Explicit A or B frontend stage required')

def artifact(path):
 p=Path(path).resolve(strict=True)
 with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))
def save(path,data):
 with Path(path).open('x',encoding='utf8',newline='\n')as f:json.dump(data,f,indent=2);f.write('\n')
 return artifact(path)
def checked(ref):
 check(artifact(ref['path'])==ref,'Direct artifact identity: '+ref['path'])
 return ref

def validate_inputs(args):
 """Fresh direct machine/fixture inputs; sealed historical JSON is not replayed."""
 candidate_ref=artifact(args.production_candidate)
 proof_ref=artifact(args.production_verification)
 candidate=json.loads(args.production_candidate.read_bytes())
 proof=json.loads(args.production_verification.read_bytes())
 fixture=json.loads(args.fixture_verification.read_bytes())
 check(proof['verified']and proof['candidate']==candidate_ref,'Current production candidate/proof identity')
 check(len(candidate['units'])==1,'One ordinary LF frontend production object')
 unit=candidate['units'][0]
 check(unit['role']=='mhn-full-type-and-ordinary-LF-invocation-service','Exact frontend role')
 check(any(row['object']==unit['object']and row.get('complete_COFF_equal')is True for row in proof['units']),
  'Complete production actual/canonical COFF proof')
 check(candidate['actual_replacements']==[]and candidate['additional_objects']==[unit['object']]and candidate['new_oop_root_spans']==[],
  'Frontend alone adds no RMN cache, old-object replacements or root bank')
 check(candidate['WMT_materialization_implemented']==(args.variant=='B'),'Explicit stage A/B capability')
 check(candidate['WMT_mismatch_explicitly_unsupported20']==(args.variant=='A'),'A unsupported boundary cannot be relabelled B')
 check(fixture['verified']and fixture['complete_fixture_COFF_equal']and fixture['complete_PE_byte_equal'],
  'Complete small fixture COFF and PE comparison')
 check(fixture['production_candidate']==candidate_ref and fixture['production_verification']==proof_ref and fixture['unit']==unit,
  'Fixture uses this exact frontend production object')
 direct=[artifact(p)for p in (__file__,D.__file__,D.F.__file__,args.production_candidate,args.production_verification,args.fixture_verification,FIXTURE_ASSEMBLY)]
 direct += [checked(unit[key])for key in ('assembly','object','canonical_assembly','canonical_object')]
 direct += [checked(fixture[key])for key in ('actual_image','canonical_image','runtime')]
 check(fixture['actual_image']['digest']==fixture['canonical_image']['digest'],'Complete fixture image bytes equal')
 if args.variant=='B':
  base_ref=checked(fixture['previous_fixture']);base=json.loads(Path(base_ref['path']).read_bytes())
  direct.append(base_ref)
  old=checked(base['fixture_assembly'])
  check(Path(old['path']).read_bytes()==FIXTURE_ASSEMBLY.read_bytes(),'Original normal heap/field-map fixture source exact')
  factories=checked(fixture['fixture_factory_source'])
  check(Path(factories['path']).read_bytes()==WMT_FACTORY_ASSEMBLY.read_bytes(),'Controlled factory ASM source exact')
  direct += [old,factories,artifact(WMT_FACTORY_ASSEMBLY)]
 else:
  old=checked(fixture['fixture_assembly'])
  check(Path(old['path']).read_bytes()==FIXTURE_ASSEMBLY.read_bytes(),'Normal heap/field-map fixture ASM source exact')
  direct.append(old)
 recorded={str(Path(ref['path']).resolve()).casefold():ref for ref in fixture['inputs']}
 for label in ('actual','canonical'):
  command_path=args.fixture_verification.parent/label/'link-command.json'
  direct.append(artifact(command_path));command=json.loads(command_path.read_bytes())
  key='object'if label=='actual'else'canonical_object'
  check(command.count(unit[key]['path'])==1,'Frontend appears exactly once in actual fixture link inputs')
  for value in command:
   if value.lower().endswith(('.obj','.lib','.exe')):
    identity=str(Path(value).resolve()).casefold()
    check(identity in recorded,'Direct link object/library/tool was recorded')
    direct.append(checked(recorded[identity]))
 prior=[]
 for path in args.prior_native_verification:
  previous=json.loads(path.read_bytes())
  check(previous['verified']and previous['all_owners_heaps_closed']and previous['inputs_before_after_equal'],
   'Prior native evidence has actual cleanup and unchanged inputs')
  check(any(ref==fixture['actual_image']for ref in previous['inputs']),'Prior native evidence used this exact fixture DLL')
  prior.append(artifact(path))
 direct += prior
 direct=list({str(Path(ref['path']).resolve()).casefold():ref for ref in direct}.values())
 return fixture,direct,prior

def main(args):
 out=args.output.resolve();out.mkdir()
 direct=[];last=[];start=time.monotonic()
 try:
  fixture,direct,prior=validate_inputs(args)
  if args.validate_inputs_only:
   check(all(artifact(ref['path'])==ref for ref in direct),'Input validation before/after equal')
   print(json.dumps(save(out/'input-validation.json',dict(verified=True,variant=args.variant,
    scope='Direct source/machine/fixture input validation only',native_tests_executed=False,
    sealed_prior_native_evidence=prior,historical_SourceV_and_parent_image_not_recursively_replayed=True,
    inputs=direct,inputs_before_after_equal=True))),flush=True)
   return
  save(out/'owned-job.json',dict(pid=os.getpid(),recommended_external_owned_timeout_seconds=90))
  with os.add_dll_directory(str(Path(fixture['runtime']['path']).parent)):
   rt=C.WinDLL(fixture['runtime']['path'])
   def make_fixture(name):
    directory=out/name;directory.mkdir();image=directory/'invoke-exact.dll'
    shutil.copyfile(fixture['actual_image']['path'],image)
    cls=Fixture if args.variant=='A'else WMTFixture
    f=cls(rt,C.WinDLL(str(image)));last[:]=[f,name];return f
   cases=run_cases(rt,make_fixture,args.variant)
  check(all(artifact(ref['path'])==ref for ref in direct),'Direct inputs before/after equal')
  print(json.dumps(save(out/'verification.json',dict(verified=True,variant=args.variant,
   case_count=len(cases),requests=sum(c['requests']for c in cases),cases=cases,
   production_object=fixture['unit']['object'],all_owners_heaps_closed=True,
   inputs=direct,inputs_before_after_equal=True,original_Java_factories_and_messages_not_executed=True,
   whole_VM_or_game_startup_acceptance=False,elapsed_seconds=time.monotonic()-start))),flush=True)
 except BaseException as error:
  observation={}
  if last:
   f,name=last;observation=dict(case=name,Context=bytes(f.ctx).hex(),owner=bytes(f.owner).hex())
  save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),observation=observation,inputs=direct))
  raise

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--variant',choices=('A','B'),required=True)
 parser.add_argument('--production-candidate',type=Path,required=True)
 parser.add_argument('--production-verification',type=Path,required=True)
 parser.add_argument('--fixture-verification',type=Path,required=True)
 parser.add_argument('--prior-native-verification',type=Path,action='append',default=[])
 parser.add_argument('--validate-inputs-only',action='store_true')
 parser.add_argument('--output',type=Path,required=True)
 main(parser.parse_args())
