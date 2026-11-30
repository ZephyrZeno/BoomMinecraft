"""Controlled normal-heap invokeBasic metadata, VMInfo and dispatch regressions.

Explicit production candidate/proof and complete fixture-PE inputs are required.
The raw LF/error callbacks are controlled ASM protocol fixtures, not complete
original Java factories, compiler call-site integration or game acceptance.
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
import types
sys.dont_write_bytecode=True

def installed_root():
 for directory in Path(__file__).resolve().parents:
  if (directory/'tests/method_handle_intrinsic_owner_native.py').is_file()and (directory/'native').is_dir():return directory
 raise RuntimeError('Installed intrinsic owner fixture/project root not found')

ROOT=installed_root()
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
O=load('basic_formal_owner_fixture',ROOT/'tests/method_handle_intrinsic_owner_native.py')
D=load('basic_formal_typed_fixture',ROOT/'tests/method_handle_intrinsic_dispatch_native.py')
P,Q,U,fn,check=O.P,O.Q,O.U,O.fn,O.check
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_invoke_basic.asm'
NORMAL_FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_invoke_exact.asm'

class Fixture(O.Fixture):
 def __init__(self,rt,dll):
  # Build all metadata before real MHIO.open. Do not fake an early ABI1 open.
  O.F.Fixture.__init__(self,rt,dll)
  self.object_holder=self.holder
  self.bspc=(C.c_ubyte*128).in_dll(dll,'boom_mhn_basic_signature_pool')
  self.intrinsic_owner=(C.c_ubyte*192).in_dll(dll,'boom_mhn_intrinsic_owner')
  self.intrinsic_pool=(C.c_ubyte*192).in_dll(dll,'boom_mhn_intrinsic_owner_pool')
  self.intrinsic_records=(C.c_ubyte*1179648).in_dll(dll,'boom_mhn_intrinsic_records')
  self.handler_rows=(C.c_ubyte*96).in_dll(dll,'fixture_intrinsic_handler_rows')
  self.basic_pool=(C.c_ubyte*128).in_dll(dll,'boom_mhn_invoke_basic_pool')
  self.frontend_pool=(C.c_ubyte*160).in_dll(dll,'boom_mhn_invoke_exact_pool')
  self.state=(C.c_ubyte*192).in_dll(dll,'fixture_basic_state')
  self.mhct=(C.c_ubyte*128).in_dll(dll,'boom_mhn_call_target_pool')
  self.namespace_token=0x33445566778899aa
  self.canonical_ids=dict(Object=2,MemberName=4939,NativeEntryPoint=8,**dict(zip('ZBCSIJFDV',range(20,29))))
  self.sorts=(C.c_ubyte*self.cap)();self.keep.append(self.sorts)
  for ident in self.type_by_id:
   if ident:self.sorts[ident]=1
  for ordinal,name in enumerate('ZBCSIJFDV'):
   ident=self.canonical_ids[name]
   t=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,0,ordinal,0,0,0,0))
   self.type_by_id[ident]=t;self.sorts[ident]=ordinal+2
   self.put64_at(C.addressof(self.records)+ident*48,0,C.addressof(t))
  self.layouts={4941:(C.c_ubyte*24).in_dll(dll,'fixture_exact_MH_layout'),
   4925:(C.c_ubyte*24).in_dll(dll,'fixture_exact_LF_layout'),
   4978:(C.c_ubyte*24).in_dll(dll,'fixture_method_type_layout')}
  old_count=U.from_address(C.addressof(self.rmap)+8).value
  old_rows=Q.from_address(C.addressof(self.rmap)+16).value
  rows=C.string_at(old_rows,old_count*40)
  for ident,size,refs in ((4941,34,4),(4925,54,5),(4978,48,6)):
   t=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,1,0,C.addressof(self.type_by_id[2]),0,0,0))
   ancestors=self.buffer(struct.pack('<Q',C.addressof(self.type_by_id[2])))
   self.put64(t,24,C.addressof(ancestors));self.put32(t,32,1)
   self.type_by_id[ident]=t;self.sorts[ident]=1
   self.put64_at(C.addressof(self.records)+ident*48,0,C.addressof(t))
   rows+=struct.pack('<QQIIQII',C.addressof(self.layouts[ident]),C.addressof(t),ident,0,size,refs,0)
  self.extended_rows=self.buffer(rows);self.extended_index=(Q*128)();self.keep.append(self.extended_index)
  for off,value in ((8,old_count+3),(40,127),(44,0)):self.put32(self.rmap,off,value)
  self.put64(self.rmap,16,C.addressof(self.extended_rows));self.put64(self.rmap,32,C.addressof(self.extended_index))
  check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'actual normal MH/MT/LF row index')
  self.put32_at(C.addressof(self.records)+5206*48,8,2)
  self.holder=self.mirror(4941)
  self.put64(self.pool,104,C.addressof(self.layouts[4978]));self.put64(self.pool,112,C.addressof(self.type_by_id[4978]))
  self.put64(self.pool,152,C.addressof(self.type_by_id[5206]));self.put32(self.pool,280,4941);self.put32(self.pool,304,4978)
  self.put32(self.pool,252,8)  # Actual MethodType.ptypes field offset; rtype remains0.
  self.put32_at(C.addressof(self.class_records)+4941*64,0,2)
  self.put32_at(C.addressof(self.class_records)+4941*64,4,0x401)
  self.put32_at(C.addressof(self.class_records)+4941*64,16,1)
  self.put32_at(C.addressof(self.class_records)+4941*64,44,1)
  self.namespace_map=(U*(3*self.cap))(*list(range(self.cap))*3);self.keep.append(self.namespace_map)
  self.put64(self.pool,216,C.addressof(self.namespace_map))
  values=[self.canonical_ids[name]for name in ('Object','MemberName','NativeEntryPoint',*'ZBCSIJFDV')]
  header=struct.pack('<4I3Q14I4Q',0x43505342,1,128,self.cap,self.epoch,self.namespace_token,
   C.addressof(self.sorts),self.cap,255,*values,0,0,0,0)
  C.memmove(C.addressof(self.bspc),header,128)
  self.provenance={kind:46746+kind for kind in range(1,6)};self.provenance[6]=46746
  for kind in range(1,7):
   label='boom_mhn_intrinsic_dispatch_static'if kind==2 else 'boom_mhn_intrinsic_dispatch_special'if kind==3 else 'boom_mhn_invoke_basic_dispatch'if kind==6 else None
   entry=C.cast(fn(dll,label,Q,P,P,P),P).value if label else 0
   C.memmove(C.addressof(self.handler_rows)+(kind-1)*16,struct.pack('<2IQ',kind,self.provenance[kind],entry),16)
  for off,value in ((0,0x5049484d),(4,2),(8,192),(12,8),(112,4941),(116,4985),(136,1152),(140,1084),(144,6),(148,32),(152,192)):
   self.put32(self.intrinsic_pool,off,value)
  for off,value in ((16,C.addressof(self.intrinsic_owner)),(24,C.addressof(self.intrinsic_records)),(32,C.addressof(self.bspc)),
    (40,C.addressof(self.owner)),(48,C.addressof(self.opool)),(56,C.addressof(self.pool)),(64,C.addressof(self.cell)),
    (72,C.addressof(self.jcls)),(80,C.addressof(self.rmap)),(88,C.addressof(self.rmn_layout)),(96,C.addressof(self.type_by_id[5206])),
    (104,C.addressof(self.handler_rows)),(120,self.epoch),(128,self.namespace_token)):
   self.put64(self.intrinsic_pool,off,value)
  for off,value in ((0,0x4942484d),(4,1),(8,128),(12,32),(56,4941),(60,46746),(64,0x07011110),(68,0x1110),(72,31),(76,6),(112,11),(116,2)):
   self.put32(self.basic_pool,off,value)
  dispatch=C.cast(fn(dll,'boom_mhn_invoke_basic_dispatch',Q,P,P,P),P).value
  name=(C.c_ubyte*22).in_dll(dll,'fixture_basic_name')
  for off,value in ((16,C.addressof(self.pool)),(24,C.addressof(self.intrinsic_owner)),(32,C.addressof(self.intrinsic_pool)),
    (40,C.addressof(self.bspc)),(48,C.addressof(self.frontend_pool)),(80,self.epoch),(88,self.namespace_token),
    (96,dispatch),(104,C.addressof(name))):self.put64(self.basic_pool,off,value)
  # Real metadata for the actual584 adapter. Initial tests do not execute an LF.
  self.initmap=self.buffer(bytes(self.cap*16));fields=(Q*5).in_dll(dll,'fixture_exact_field_maps')
  for off,value in ((0,0x4546484d),(4,1),(8,160),(12,32),(72,4941),(76,4925),(80,4978),(84,4939),(88,5206),(92,47337),(96,46271),(100,5)):
   self.put32(self.frontend_pool,off,value)
  for off,value in ((16,C.addressof(self.pool)),(24,C.addressof(self.mhct)),(32,C.addressof(self.bspc)),(40,C.addressof(self.initmap)),
    (48,C.addressof(fields)),(56,dispatch),(64,dispatch),(104,self.epoch),(112,self.namespace_token)):
   self.put64(self.frontend_pool,off,value)
  Q.in_dll(dll,'boom_heap_ptr').value=self.heap
  self.put64(self.state,8,self.heap)
  self.typed_state=(C.c_ubyte*512).in_dll(dll,'fixture_typed_state')
  self.nivk=(C.c_ubyte*96).in_dll(dll,'boom_provider_constructor_invoke_pool')
  self.target_pointer=C.cast(fn(dll,'fixture_typed_target',Q,P,P),P).value
  self.put64(self.typed_state,24,self.heap)
  check(self.open()==0,'actual ABI2 intrinsic owner open after complete metadata')

 def mirror(self,ident):
  value=fn(self.rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),ident)
  check(value and not self.ctx.kind,'actual canonical Class mirror')
  return value

 def method_type(self,ids,result):
  params=(Q*len(ids))(*(self.mirror(ident)for ident in ids))
  argv=(Q*5)(self.heap,self.mirror(result),C.addressof(params),len(ids),C.addressof(self.type_by_id[5206]))
  value=fn(self.dll,'fixture_new_method_type',P,P,P)(C.byref(self.ctx),argv)
  check(value and not self.ctx.kind,'actual normal48B MethodType and Class[]')
  return value

 def member(self,ids=(),result=2,*,name='invokeBasic',flags=0x05010000,holder=None):
  typ=self.method_type(ids,result);text=self.string(name)if isinstance(name,str)else name
  argv=(Q*6)(self.heap,self.holder if holder is None else holder,text,typ,self.other,flags)
  value=fn(self.dll,'fixture_new_symbolic_member',P,P,P)(C.byref(self.ctx),argv)
  check(value and not self.ctx.kind,'ASM-created actual normal unresolved MemberName')
  return value

 def resolve(self,member,*,caller=0,modes=0xffffffff,ctx=None):
  argv=(Q*4)(member,caller,modes,0)
  return fn(self.dll,'boom_mhn_invoke_basic_resolve_external',P,P,P)(C.byref(ctx or self.ctx),argv)

 def info(self,member,ctx=None):
  argv=(Q*1)(member)
  return fn(self.dll,'boom_mhn_invoke_basic_vm_info_external',P,P,P)(C.byref(ctx or self.ctx),argv)

 def view(self,member,flags):
  argv=(Q*3)(self.heap,member,flags)
  value=fn(self.dll,'fixture_clone_member_view',P,P,P)(C.byref(self.ctx),argv)
  check(value and not self.ctx.kind,'ASM clone preserves Java fields and shared RMN')
  return value

 def native_signature(self,ids=(),result=2,kind=6):
  if kind!=6:return super().signature(kind,ids,result)
  arguments=(U*len(ids))(*ids);self.keep.append(arguments)
  request=self.buffer(struct.pack('<6I5Q',0x4e495342,2,64,6,len(ids),result,self.epoch,self.namespace_token,
   C.addressof(arguments)if ids else 0,len(ids)*4,0))
  output=self.buffer(bytes(1088))
  status=fn(self.dll,'boom_mhn_basic_signature_invoke_basic',U,P,P,P,Q)(C.addressof(self.bspc),C.addressof(request),C.addressof(output),1088)
  return status,output

 def arm_gc(self,which,member):
  self.put32(self.state,0,1 if which=='RMN'else 2);self.put64(self.state,16,member)
  self.put64(self.state,24,Q.from_address(member+16).value)
  descriptor=self.rmn_desc if which=='RMN'else self.long_desc
  self.put64(descriptor,16,C.cast(fn(self.dll,'fixture_basic_gc_initialize',Q,P),P).value)

 def no_leaks(self):
  check(U.from_address(C.addressof(self.intrinsic_owner)+64).value==0,'no temporary intrinsic owner lease')
  check(U.from_address(C.addressof(self.owner)+72).value==1,'only persistent MHIO old-owner lease')
  check(U.from_address(C.addressof(self.owner)+80).value in(0,1),'only persistent RootArray Scratch remains')

 def legacy_publish(self,kind,args,result):
  sig=super().signature(kind,args,result)
  check(self.enter()==0,'legacy signature owner admission')
  try:
   check(self.ensure()==0,'same original RootArray')
   commit=self.commit(sig)
   self.put32(commit,28,4941)  # Commit64 metadata matches canonical MH holder, not old fixture Object2.
   check(self.intern(commit)==0,'old canonical ABI1 key interned under owner ABI2')
   return Q.from_address(C.addressof(commit)+40).value
  finally:check(self.leave()==0,'legacy publication release')

 def old_enter(self):
  return fn(self.dll,'boom_mhn_method_owner_enter',U,P)(C.addressof(self.owner))

 def old_leave(self):
  return fn(self.dll,'boom_mhn_method_owner_leave',U,P)(C.addressof(self.owner))

 def legacy_target(self,special=False):
  # Existing typed fixture methods construct real normal old-owner records.
  # Their local holder2 stays separate from the intrinsic holder4941.
  holder,state=self.holder,self.state
  self.holder,self.state=self.object_holder,self.typed_state
  try:
   return D.Fixture.special_target(self)if special else D.Fixture.static_target(self,[24],24)
  finally:self.holder,self.state=holder,state

F=types.SimpleNamespace(Fixture=Fixture,D=D,O=O,P=P,Q=Q,U=U,fn=fn,check=check)

def run_primary_cases(rt,make_fixture,*,on_case=None):
 results=[]
 def case(name,body):
  f=make_fixture(name);details=body(f)or{}
  f.no_leaks();f.ctx.kind=0;f.ctx.pending=0;f.close()
  results.append(dict(case=name,verified=True,**details))
  if on_case:on_case(results[-1])
 def record(f,member):
  rmn=f.fields(member)['method'];check(rmn,'normal intrinsic RMN exists')
  check(f.enter()==0,'record inspection lease')
  try:
   at=f.find(rmn);check(at and U.from_address(at+4).value==6,'kind6 record in original MHIO bank')
   data=C.string_at(at,1152)
   check(U.from_buffer_copy(data[48:52]).value==46746 and U.from_buffer_copy(data[52:56]).value==0x1110,
    'Code0 declaration provenance and nonstatic synthetic modifiers')
   return rmn,at,data
  finally:check(f.leave()==0,'record inspection release')
 def resolved(f,member):
  before=f.fields(member)
  check(f.resolve(member)==member and not f.ctx.kind,'actual invokeBasic resolver')
  after=f.fields(member)
  check(after['flags']==0x07011110,'canonical direct nonstatic invokeBasic flags')
  check(all(after[key]==before[key]for key in ('name','type','resolution')),'Java-owned fields preserved')
  return record(f,member)
 def assert_info(f,member):
  result=f.info(member)
  check(result and fn(rt,'boom_heap_contains',U,P,P)(f.heap,result)==1 and not f.ctx.kind,'actual fresh Object[2], not legacy marker')
  check(Q.from_address(result-16).value==16 and U.from_address(result-20).value==2,'actual typed reference array length2')
  boxed=Q.from_address(result).value
  check(boxed and fn(rt,'boom_heap_contains',U,P,P)(f.heap,boxed)==1,'actual normal boxed Long')
  check(C.c_int64.from_address(boxed).value==-2 and Q.from_address(result+8).value==member,'fresh Long(-2), exact input MN element1')
  return result,boxed

 def noarg(f):
  m=f.member();_,_,data=resolved(f,m)
  check(struct.unpack_from('<8I',data,64)==(0x4e475342,2,64,64,6,0,0,2),'zero userargs BSGN ABI2 has64bytes and slots0')
  a,x=assert_info(f,m);b,y=assert_info(f,m)
  check(a!=b and x!=y,'fresh array and fresh Long each VMInfo call')
  return dict(requests=3,no_ordinary_UID_or_Code_body=True)
 case('noarg_REF5_to_canonical7_and_two_fresh_VMInfo_results',noarg)

 def erasure(f):
  a=f.member((3,4939,5206),3);b=f.member((2,2,2),2)
  ra,_,data=resolved(f,a);rb,_,_=resolved(f,b)
  check(ra==rb and struct.unpack_from('<3I',data,128)==(2,2,2),'all L/array/final MemberName arguments erase normally')
  check(struct.unpack_from('<I',data,88)[0]==3,'declared slots exclude implicit receiver')
  return dict(requests=2,shared_basic_RMN=True,no_hidden_trailing_MemberName=True)
 case('reference_array_and_final_MN_erasure_share_basic_RMN',erasure)

 def scalar(f):
  m=f.member((20,21,22,23,24,25,26,27),20);_,_,data=resolved(f,m)
  check(struct.unpack_from('<8I',data,128)==(24,24,24,24,24,25,26,27),'ZBCS/I,J,F,D basic projection')
  check(struct.unpack_from('<I',data,88)[0]==10 and struct.unpack_from('<I',data,92)[0]==24,'user slots10, returnZ becomesI')
  return dict(requests=1)
 case('subword_J_F_D_and_return_projection',scalar)

 def views(f):
  m=f.member();rmn,_,_=resolved(f,m);view=f.view(m,0x05011110)
  check(f.fields(view)['method']==rmn and f.fields(view)['flags']==0x05011110,'fresh Java REF5 view shares RMN')
  a,x=assert_info(f,m);b,y=assert_info(f,view)
  check(a!=b and x!=y and f.fields(view)['flags']==0x05011110,'VMInfo keeps Java view while using canonical index-2')
  return dict(requests=3,shared_canonical_RMN=True)
 case('canonical_REF7_and_Java_REF5_view_same_RMN_minus2',views)

 def rmngc(f):
  m=f.member();f.arm_gc('RMN',m);resolved(f,m)
  check(U.from_address(C.addressof(f.state)+40).value==1 and U.from_address(C.addressof(f.state)+44).value==1,
   'input MemberName and actual MethodType survived real RMN initializer GC')
  return dict(requests=1,real_RMN_initializer_GC=True)
 case('RMN_initializer_GC_keeps_input_MN_graph',rmngc)

 def longgc(f):
  m=f.member();resolved(f,m);f.arm_gc('Long',m);assert_info(f,m)
  check(U.from_address(C.addressof(f.state)+40).value==1 and U.from_address(C.addressof(f.state)+44).value==1,
   'unpublished VMInfo array also retains input MN graph through Long initializer GC')
  return dict(requests=2,real_Long_initializer_GC=True)
 case('Long_initializer_GC_keeps_VMInfo_array_and_input_MN',longgc)

 def pending(f):
  m=f.member();f.ctx.kind=16;f.ctx.pending=f.other;f.ctx.pc=91;f.ctx.method=92;f.ctx.depth=3;f.ctx.opaque=0x123456789abcdef0
  before=bytes(f.ctx);fields=f.fields(m)
  f.resolve(m);check(bytes(f.ctx)==before and f.fields(m)==fields,'incoming Context32 remains original through route')
  f.info(m);check(bytes(f.ctx)==before and f.fields(m)==fields,'incoming pending VMInfo route stays original')
  return dict(requests=2)
 case('incoming_pending_opaque_context_no_new_publication',pending)

 def legacy_static(f):
  member=f.legacy_target();key=f.legacy_publish(2,[24,4939],24)
  f.put64(f.typed_state,16,0x12345678);args=(Q*2)(0x76543210,member)
  result=fn(f.dll,'boom_mhn_intrinsic_dispatch_static',Q,P,P,P)(C.byref(f.ctx),args,key)
  check(result==0x12345678 and not f.ctx.kind,'old Static actual typed execution under owner ABI2')
  check(Q.from_address(C.addressof(f.typed_state)+64).value==0x76543210,'old raw argument order unchanged')
  return dict(requests=1,old_BSGN_ABI1=True,controlled_raw_target=True)
 case('old_Static_BSGN1_executes_under_new_owner2',legacy_static)

 def legacy_special(f):
  member=f.legacy_target(True);key=f.legacy_publish(3,[2,4939],28);args=(Q*2)(f.other,member)
  result=fn(f.dll,'boom_mhn_intrinsic_dispatch_special',Q,P,P,P)(C.byref(f.ctx),args,key)
  check(result==0 and not f.ctx.kind and Q.from_address(C.addressof(f.typed_state)+64).value==f.other,
   'old Special existing receiver/void actual typed execution under owner ABI2')
  return dict(requests=1,old_BSGN_ABI1=True,constructor_receiver_not_allocated=True)
 case('old_Special_BSGN1_executes_under_new_owner2',legacy_special)

 def threaded(f):
  members=[f.member()for _ in range(8)];barrier=threading.Barrier(4);errors=[];seen=[];lock=threading.Lock()
  def worker(index):
   try:
    ctx=type(f.ctx)();barrier.wait(timeout=10)
    for m in members[index*2:index*2+2]:check(f.resolve(m,ctx=ctx)==m and not ctx.kind,'concurrent normal resolution')
    with lock:seen.append(threading.get_native_id())
   except BaseException as error:
    with lock:errors.append(repr(error))
  threads=[threading.Thread(target=worker,args=(i,))for i in range(4)]
  for t in threads:t.start()
  for t in threads:t.join(15)
  check(not errors and not any(t.is_alive()for t in threads)and len(set(seen))==4,'four OS threads complete '+repr(errors))
  values={f.fields(m)['method']for m in members};check(len(values)==1 and 0 not in values,'one shared normal canonical RMN')
  return dict(requests=8,OS_thread_ids=seen,canonical_RMN_count=1)
 case('four_OS_threads_share_one_basic_RMN',threaded)
 return results

def run_extra_cases(rt,make_fixture,*,on_case=None):
 results=[]
 def case(name,body):
  f=make_fixture(name);details=body(f)or{}
  f.no_leaks();f.ctx.kind=0;f.ctx.pending=0;f.close()
  value=dict(case=name,verified=True,**details);results.append(value)
  if on_case:on_case(value)
 def live(f):return U.from_address(C.addressof(f.intrinsic_owner)+68).value
 def fields(f,m):return f.fields(m)
 def resolve(f,m):
  check(f.resolve(m)==m and not f.ctx.kind,'actual Basic resolution')
  check(f.enter()==0,'record reader lease')
  try:
   record=f.find(fields(f,m)['method']);check(record,'actual existing kind6 record');return record
  finally:check(f.leave()==0,'record reader release')

 def delegate(f):
  vectors=[dict(name='otherName'),dict(holder=f.object_holder),dict(flags=0x06010000),dict(flags=0x07010000)]
  for vector in vectors:
   m=f.member(**vector);before=fields(f,m)
   check(f.resolve(m)==0x5760 and not f.ctx.kind and fields(f,m)==before,'non-Basic domain delegates untouched')
  check(U.in_dll(f.dll,'fixture_legacy_resolve_count').value==4 and live(f)==0,'exact legacy route count; no new cache')
  return dict(requests=4,legacy_backend_is_explicit_marker=True)
 case('different_name_holder_static_and_unresolved_special_delegate',delegate)

 def tampered_view(f):
  m=f.member();resolve(f,m);view=f.view(m,0x07011118);before=fields(f,view)
  check(f.info(view)==0x5761 and not f.ctx.kind and fields(f,view)==before,'only exact normal view flags claimed by Basic')
  check(live(f)==1,'no extra canonical key')
  return dict(requests=2,other_flag_bits_not_erased=True)
 case('existing_view_other_modifier_bits_delegate',tampered_view)

 def count_limit(f):
  m=f.member([24]*31);record=resolve(f,m)
  check(U.from_address(record+84).value==31 and U.from_address(record+88).value==31,'31 userargs exclude hidden receiver')
  m2=f.member([24]*32);before=fields(f,m2);count=live(f)
  check(not f.resolve(m2)and f.ctx.kind==20 and not f.ctx.pending,'32 userargs outside current machine capability')
  check(fields(f,m2)==before and live(f)==count,'rejected argument shape not published')
  return dict(requests=2,max_raw_argv=32,rejected_user_argc=32)
 case('31_user_arguments_accept_32_reject_before_publication',count_limit)

 def void_arg(f):
  m=f.member([28]);before=fields(f,m)
  check(not f.resolve(m)and f.ctx.kind==20 and fields(f,m)==before and live(f)==0,'void argument has no ordinary supported signature')
  return dict(requests=1)
 case('void_parameter_rejected_without_RMN',void_arg)

 def namespace(f):
  m=f.member();before=fields(f,m);old=Q.from_address(C.addressof(f.bspc)+24).value
  f.put64(f.bspc,24,old^1)
  try:check(not f.resolve(m)and f.ctx.kind==7 and fields(f,m)==before and live(f)==0,'MHBI and BSPC namespace equality required')
  finally:f.put64(f.bspc,24,old)
  return dict(requests=1)
 case('namespace_mismatch_rejected_before_any_scratch',namespace)

 def pending_oop(f):
  m=f.member();f.ctx.pending=f.other;f.ctx.pc=37;f.ctx.method=38;f.ctx.depth=3;f.ctx.opaque=0x1122334455667788
  before=bytes(f.ctx);original=fields(f,m)
  check(f.resolve(m)==0x5760 and bytes(f.ctx)==before and fields(f,m)==original,'kind0 with pending oop delegates unchanged')
  check(f.info(m)==0x5761 and bytes(f.ctx)==before and live(f)==0,'no publication on opaque pending')
  return dict(requests=2)
 case('kind0_with_pending_and_opaque_context_is_not_consumed',pending_oop)

 def rmne(f):
  m=f.member();before=fields(f,m);f.arm_gc('RMN',m);f.put32(f.state,0,3)
  check(not f.resolve(m)and f.ctx.kind==20 and not f.ctx.pending,'genuine initializer failure preserved')
  check(fields(f,m)==before and live(f)==0 and U.from_address(C.addressof(f.state)+4).value==1,'no member reification on failed Class ensure')
  return dict(requests=1,controlled_Java_initializer=True)
 case('RMN_initializer_failure_releases_both_leases_and_token',rmne)

 def longe(f):
  m=f.member();resolve(f,m);before=fields(f,m);f.arm_gc('Long',m);f.put32(f.state,0,3)
  check(not f.info(m)and f.ctx.kind==20 and not f.ctx.pending and fields(f,m)==before,'Long init failure does not return array or mutate member')
  check(live(f)==1 and U.from_address(C.addressof(f.state)+4).value==1,'canonical key retained across VMInfo failure')
  return dict(requests=2,controlled_Java_initializer=True)
 case('Long_initializer_failure_releases_array_scratch_and_leases',longe)

 def pure_shapes(f):
  status,zero=f.native_signature();check(status==0 and U.from_address(C.addressof(zero)+12).value==64,'actual zeroarg helper')
  status,last=f.native_signature([24]*254,28);check(status==0 and U.from_address(C.addressof(last)+24).value==254,'source JVM slots reserve implicit MH')
  status,bad=f.native_signature([24]*255,28);check(status==7 and not any(bytes(bad)),'source total slots must not exceed255')
  status,bad=f.native_signature([28],2);check(status==11 and not any(bytes(bad)),'void argument leaves output unchanged')
  return dict(requests=0,pure_signature_calls=4,source_domain_distinct_from_31_machine_userargs=True)
 case('pure_signature_zero_254_255_and_void_boundaries',pure_shapes)

 def ordinary(f):
  saved_holder,saved_state=f.holder,f.state;f.holder,f.state=f.object_holder,f.typed_state
  try:member=F.D.Fixture.static_target(f,[4941],2)
  finally:f.holder,f.state=saved_holder,saved_state
  f.put64_at(C.addressof(f.initmap)+2*16,0,C.addressof(f.holder_desc))
  def new(ident,pairs):
   offsets=(U*len(pairs))(*(x[0]for x in pairs));values=(Q*len(pairs))(*(x[1]for x in pairs))
   argv=(Q*5)(f.heap,C.addressof(f.layouts[ident]),C.addressof(offsets),C.addressof(values),len(pairs))
   oop=fn(f.dll,'fixture_exact_new_object',P,P,P)(C.byref(f.ctx),argv)
   check(oop and not f.ctx.kind,'actual ASM-created normal MH/LF');return oop
  mt=f.method_type([],2);lf=new(4925,[(24,member)]);mh=new(4941,[(0,mt),(8,lf)])
  intrinsic=f.member();record=resolve(f,intrinsic);f.put64(f.typed_state,16,f.other)
  argv=(Q*1)(mh);f.ctx.pc=51;f.ctx.method=52
  result=fn(f.dll,'boom_mhn_invoke_basic_dispatch',Q,P,P,P)(C.byref(f.ctx),argv,record)
  check(result==f.other and not f.ctx.kind and f.ctx.pc==51 and f.ctx.method==52,'actual Basic adapter through unchanged584 ordinary LF frontend')
  check(Q.from_address(C.addressof(f.typed_state)+64).value==mh,'implicit MH rawargv0 delivered unchanged')
  check(fn(rt,'boom_heap_contains',U,P,P)(f.heap,result)==1,'returned value is actual normal heap object')
  return dict(requests=2,actual_584_frontend=True,controlled_ordinary_raw_Java_entry_ABI=True,original_full_LF_execution_not_claimed=True)
 case('Basic_adapter_calls_ordinary_LF_entry_with_implicit_MH',ordinary)
 return results

def run_error_cases(rt,make_fixture,*,on_case=None):
 results=[]
 def setup(f,*,ctor=None):
  original=C.string_at(C.addressof(f.exceptions),24);row=struct.pack('<3Q',C.addressof(f.ie_desc),C.addressof(f.ie_layout),ctor)if ctor else original
  rows=f.buffer(row*5);f.put64(f.pool,192,C.addressof(rows))
  messages=[]
  for i in range(8):
   text=('fixture error '+str(i)).encode('utf-16-le');data=f.buffer(text);messages.append(struct.pack('<Q2I',C.addressof(data),len(text)//2,0))
  table=f.buffer(b''.join(messages));f.put64(f.pool,200,C.addressof(table))
  f.put32_at(C.addressof(f.class_records)+3*64,12,2)
  return f.mirror(3)
 def invoke(f,m,caller,spec=0):
  argv=(Q*4)(m,caller,0,spec);return fn(f.dll,'boom_mhn_invoke_basic_resolve_external',P,P,P)(C.byref(f.ctx),argv)
 def case(name,body):
  f=make_fixture(name);result=body(f);f.no_leaks();f.ctx.kind=f.ctx.pending=0;f.close()
  value=dict(case=name,verified=True,**result);results.append(value)
  if on_case:on_case(value)
 def access(f):
  caller=setup(f);m=f.member();before=f.fields(m)
  check(not invoke(f,m,caller,1)and not f.ctx.kind and not f.ctx.pending and f.fields(m)==before,'speculative package-access failure does not throw or publish')
  f.ctx.pc=51;f.ctx.method=52;f.ctx.depth=3
  check(not invoke(f,m,caller)and f.ctx.kind==16 and f.ctx.pending,'real original package-access predicate reaches controlled error constructor')
  check(f.ctx.pc==51 and f.ctx.method==52 and f.ctx.depth==3 and f.fields(m)==before,'throw helper restores original callsite and preserves unresolved Java fields')
  check(fn(rt,'boom_heap_contains',U,P,P)(f.heap,f.ctx.pending)==1,'genuine normal heap Throwable returned by original set32')
  return dict(requests=2,actual_access_predicate=True,controlled_error_Class_and_constructor=True,original_IllegalAccessError_class_not_claimed=True)
 case('package_access_denial_speculative_and_throw_protocol',access)
 def gc(f):
  caller=setup(f,ctor=f.target_pointer);m=f.member();before=f.fields(m)
  f.put32(f.typed_state,8,2);f.put32(f.typed_state,12,2);f.put64(f.typed_state,40,m)
  check(not invoke(f,m,caller)and f.ctx.kind==16 and f.ctx.pending,'controlled constructor with actual quiescent GC returns real Throwable')
  exception=Q.from_address(C.addressof(f.typed_state)+64).value;message=Q.from_address(C.addressof(f.typed_state)+72).value
  check(exception==f.ctx.pending and all(fn(rt,'boom_heap_contains',U,P,P)(f.heap,x)==1 for x in (m,caller,exception,message)),
   'main and error Scratch tokens retain MN/caller/Throwable/message through callback GC')
  check(U.from_address(C.addressof(f.typed_state)+60).value>=4 and U.from_address(C.addressof(f.typed_state)+48).value==1,'four roots actually registered; MN survives real GC')
  check(f.fields(m)==before,'error path never reifies unresolved MemberName')
  return dict(requests=1,actual_error_constructor_GC=True,normal_heap_roots_checked=4,controlled_callback=True)
 case('error_constructor_GC_keeps_all_four_normal_roots',gc)
 return results

def artifact(path):
 path=Path(path).resolve(strict=True)
 with path.open('rb')as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
 return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=digest))

def checked(ref):
 check(isinstance(ref,dict)and set(ref)=={'path','digest'}and set(ref['digest'])=={'size','sha256'},'Exact artifact reference required')
 check(artifact(ref['path'])==ref,'Direct artifact identity: '+ref['path'])
 return ref

def read(path):return json.loads(Path(path).read_bytes())

def save(path,value):
 with Path(path).open('x',encoding='utf8',newline='\n')as stream:json.dump(value,stream,indent=2);stream.write('\n')
 return artifact(path)

def validate_inputs(args):
 """Validate consumed source/objects/images, without replaying historical epochs."""
 cft=load('basic_formal_complete_coff',ROOT/'scripts/jimage-owner-candidate.py')
 refs=[artifact(x)for x in (__file__,O.__file__,D.__file__,cft.__file__,args.fixture_assembly,args.normal_fixture_assembly)]
 production=[];units=[]
 providers=[('owner',args.owner_candidate,args.owner_verification,'mhn-intrinsic-native-owner'),
  ('resolver',args.resolver_candidate,args.resolver_verification,'mhn-invoke-basic-resolver')]
 for label,cp,vp,role in providers:
  cref=artifact(cp);vref=artifact(vp);candidate=read(cp);proof=read(vp)
  check(proof.get('verified')is True and proof.get('candidate')==cref and proof.get('complete_COFF_equal')is True,'Complete '+label+' production proof')
  check(len(candidate.get('units',[]))==1 and candidate['units'][0]['role']==role,'Exact '+label+' unit role')
  unit=candidate['units'][0]
  check(any(row.get('object')==unit['object']for row in proof.get('units',[])),'Proof binds exact '+label+' object')
  for name in ('assembly','canonical_assembly','object','canonical_object'):refs.append(checked(unit[name]))
  check(cft.normalized_coff(unit['object']['path'])==cft.normalized_coff(unit['canonical_object']['path']),'Complete '+label+' COFF comparison')
  refs += [cref,vref,checked(candidate['source_model'])]
  production.append(dict(candidate=cref,verification=vref));units.append(unit)
 check('boom_mhn_basic_signature_invoke_basic'in units[0]['exports']and 'boom_mhn_intrinsic_owner_find_signature'in units[0]['exports'],'Owner retains original query and explicit kind6 canonicalizer')
 check(set(units[1]['exports'])=={'boom_mhn_invoke_basic_resolve_external','boom_mhn_invoke_basic_vm_info_external','boom_mhn_invoke_basic_dispatch'},'Exact Basic exports')
 fixtures=[];fixture_refs={};source=args.fixture_assembly.read_bytes();normal_source=args.normal_fixture_assembly.read_bytes()
 for path in args.fixture_verification:
  ref=artifact(path);fixture=read(path)
  check(fixture.get('verified')is True and fixture.get('complete_PE_byte_equal')is True and fixture.get('complete_fixture_COFF_equal')is True,'Complete fixture source/COFF/PE proof')
  check(fixture['production']==production and fixture['units']==units,'Fixture binds exact owner/resolver production units')
  check(Path(checked(fixture['fixture_source'])['path']).read_bytes()==source,'Full fixture ASM replays compiled source')
  image=checked(fixture['actual_image']);canonical=checked(fixture['canonical_image']);runtime=checked(fixture['runtime'])
  check(image['digest']==canonical['digest'],'Complete actual/canonical fixture PE byte identity')
  refs += [ref,image,canonical,runtime,fixture['fixture_source']]
  own_objects=fixture['fixture_objects'];check(len(own_objects)==2,'Both compiled fixture objects required')
  for item in own_objects:
   refs.append(checked(item));assembly=Path(item['path']).with_suffix('.asm')
   check(assembly.read_bytes()==source,'Full normal-heap fixture ASM equals each compiled source')
   refs.append(artifact(assembly))
  check(cft.normalized_coff(own_objects[0]['path'])==cft.normalized_coff(own_objects[1]['path']),'Complete fixture COFF replay')
  recorded={str(Path(item['path']).resolve()).casefold():item for item in fixture['inputs']}
  for label in ('actual','canonical'):
   command_path=Path(path).parent/label/'link-command.json';command=read(command_path);refs.append(artifact(command_path));key='object'if label=='actual'else'canonical_object'
   check(all(command.count(unit[key]['path'])==1 for unit in units),'Both production objects appear exactly once')
   check(command.count(fixture['exact_backend'][key]['path'])==1,'Actual ordinary-LF frontend appears once')
   normal_matches=[]
   for value in command:
    if value.lower().endswith(('.obj','.lib','.exe')):
     identity=str(Path(value).resolve()).casefold();check(identity in recorded,'Direct link input was recorded')
     refs.append(checked(recorded[identity]))
     if value.lower().endswith('.obj'):
      assembly=Path(value).with_suffix('.asm')
      if assembly.is_file()and assembly.stat().st_size==len(normal_source)and assembly.read_bytes()==normal_source:normal_matches.append(artifact(assembly))
   check(len(normal_matches)==1,'Exact existing normal MH/MT/LF fixture source used once')
   refs += normal_matches
  fixtures.append(fixture);fixture_refs[str(Path(path).resolve()).casefold()]=ref
 execution_path=(args.execution_fixture_verification or args.fixture_verification[-1]).resolve();execution_ref=fixture_refs.get(str(execution_path).casefold())
 check(execution_ref is not None,'Execution fixture must be one of the explicitly validated full-PE fixtures')
 execution=fixtures[[str(Path(p).resolve()).casefold()for p in args.fixture_verification].index(str(execution_path).casefold())]
 if args.runtime_dll:check(artifact(args.runtime_dll)==execution['runtime'],'Explicit runtime DLL identity')
 if args.fixture_dll:check(artifact(args.fixture_dll)==execution['actual_image'],'Explicit execution fixture DLL identity')
 if args.suite in ('all','extra'):
  command=read(execution_path.parent/'actual/link-command.json')
  check('/EXPORT:fixture_exact_new_object'in command,'Ordinary LF adapter suite requires normal ASM constructor export')
 prior=[];prior_cases=[]
 for path in args.prior_native_verification:
  old=read(path);ref=artifact(path)
  check(old.get('verified')is True and old.get('all_owners_heaps_closed')is True and old.get('inputs_before_after_equal')is True,'Prior native cleanup/input proof')
  check(old['production']==production and old['production_objects']==[unit['object']for unit in units],'Prior native used these exact production objects')
  matched=[item for item,path in zip(fixtures,args.fixture_verification)if old.get('fixture_verification')==fixture_refs[str(Path(path).resolve()).casefold()]and item['actual_image']in old['inputs']and item['runtime']in old['inputs']]
  check(len(matched)==1,'Prior native used one explicitly validated actual fixture image/runtime')
  check(old['case_count']==len(old['cases'])and old['requests']==sum(c['requests']for c in old['cases']),'Prior native case/request accounting')
  check(all(c.get('verified')is True for c in old['cases']),'All prior native cases really passed')
  prior.append(ref);refs.append(ref);prior_cases += old['cases']
 check(len({row['case']for row in prior_cases})==len(prior_cases),'Prior native cases may not be counted twice')
 if args.validate_inputs_only:check(prior,'Direct validation requires explicit sealed native evidence')
 refs=list({str(Path(ref['path']).resolve()).casefold():ref for ref in refs}.values())
 return dict(production=production,units=units,execution=execution,execution_ref=execution_ref,inputs=refs,prior=prior,
  prior_case_count=len(prior_cases),prior_requests=sum(c['requests']for c in prior_cases),prior_pure_signature_calls=sum(c.get('pure_signature_calls',0)for c in prior_cases))

def run_cases(rt,make_fixture,suite):
 runners={'primary':run_primary_cases,'extra':run_extra_cases,'errors':run_error_cases}
 selected=runners.values()if suite=='all'else[runners[suite]]
 return [case for runner in selected for case in runner(rt,make_fixture)]

def main(args):
 out=args.output.resolve();out.mkdir();direct=[];last=[];start=time.monotonic()
 try:
  bound=validate_inputs(args);direct=bound['inputs']
  if args.validate_inputs_only:
   check(all(artifact(ref['path'])==ref for ref in direct),'Direct inputs unchanged after validation')
   result=dict(verified=True,scope='Source/machine/complete-fixture and sealed prior-native direct validation only',native_tests_executed=False,
    production=bound['production'],sealed_prior_native_evidence=bound['prior'],prior_case_count=bound['prior_case_count'],
    prior_service_requests=bound['prior_requests'],prior_pure_signature_calls=bound['prior_pure_signature_calls'],
    inputs=direct,inputs_before_after_equal=True,historical_SourceV_and_parent_images_not_recursively_replayed=True)
   print(json.dumps(save(out/'input-validation.json',result)),flush=True);return
  fixture=bound['execution'];save(out/'owned-job.json',dict(pid=os.getpid(),recommended_external_owned_timeout_seconds=90))
  with os.add_dll_directory(str(Path(fixture['runtime']['path']).parent)):
   rt=C.WinDLL(fixture['runtime']['path'])
   def make(name):
    directory=out/name;directory.mkdir();image=directory/'invoke-basic.dll';shutil.copyfile(fixture['actual_image']['path'],image)
    f=Fixture(rt,C.WinDLL(str(image)));last[:]=[f,name];return f
   cases=run_cases(rt,make,args.suite)
  check(all(artifact(ref['path'])==ref for ref in direct),'Direct inputs unchanged after native cases')
  result=dict(verified=True,production=bound['production'],production_objects=[unit['object']for unit in bound['units']],fixture_verification=bound['execution_ref'],
   case_count=len(cases),requests=sum(c['requests']for c in cases),pure_signature_calls=sum(c.get('pure_signature_calls',0)for c in cases),cases=cases,
   all_owners_heaps_closed=True,inputs=direct,inputs_before_after_equal=True,original_decl46746_is_provenance_only=True,
   controlled_callbacks_not_original_Java=True,whole_VM_or_game_startup_acceptance=False,elapsed_seconds=time.monotonic()-start)
  print(json.dumps(save(out/'verification.json',result)),flush=True)
 except BaseException as error:
  observation={}
  if last:
   f,name=last;observation=dict(case=name,Context=bytes(f.ctx).hex(),owner=bytes(f.intrinsic_owner).hex(),old_owner=bytes(f.owner).hex(),state=bytes(f.state).hex())
  save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),observation=observation,inputs=direct));raise

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--owner-candidate',type=Path,required=True)
 parser.add_argument('--owner-verification',type=Path,required=True)
 parser.add_argument('--resolver-candidate',type=Path,required=True)
 parser.add_argument('--resolver-verification',type=Path,required=True)
 parser.add_argument('--fixture-verification',type=Path,action='append',required=True)
 parser.add_argument('--execution-fixture-verification',type=Path)
 parser.add_argument('--fixture-assembly',type=Path,default=FIXTURE_ASSEMBLY)
 parser.add_argument('--normal-fixture-assembly',type=Path,default=NORMAL_FIXTURE_ASSEMBLY)
 parser.add_argument('--runtime-dll',type=Path)
 parser.add_argument('--fixture-dll',type=Path)
 parser.add_argument('--prior-native-verification',type=Path,action='append',default=[])
 parser.add_argument('--suite',choices=('all','primary','extra','errors'),default='all')
 parser.add_argument('--validate-inputs-only',action='store_true')
 parser.add_argument('--output',type=Path,required=True)
 main(parser.parse_args())
