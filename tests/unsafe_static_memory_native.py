"""Static Unsafe native memory fixtures on the actual normal runtime heap.

Uses explicit verified small DLL inputs and the production ASM object. Python
writes metadata and reads results; managed/static field operations are ASM.
The tiny inventory is declared fixture data, not the production UFST catalog.
No original Java Unsafe initialization or whole-game acceptance is inferred.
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
  if (directory/'tests/method_handle_constructor_native.py').is_file()and (directory/'native').is_dir():return directory
 raise RuntimeError('Formal normal-heap fixture/project root required')

ROOT=installed_root()
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('unsafe_static_normal_fixture',ROOT/'tests/method_handle_constructor_native.py')
P,Q,U,fn,check=F.P,F.Q,F.U,F.fn,F.check
MASK=(1<<64)-1
FIXTURE=Path(__file__).with_name('fixtures')/'unsafe_static_memory.asm'

def artifact(path):
 p=Path(path).resolve(strict=True)
 with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))
def checked(ref):
 if not isinstance(ref,dict)or set(ref)!= {'path','digest'}or set(ref['digest'])!= {'size','sha256'}or artifact(ref['path'])!=ref:
  raise ValueError('Direct artifact identity mismatch')
 return ref
def save(path,value):
 with Path(path).open('x',encoding='utf8',newline='\n')as f:json.dump(value,f,indent=2);f.write('\n')
 return artifact(path)

class Fixture(F.Fixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  self.ufmp=(C.c_ubyte*128).in_dll(dll,'boom_java_unsafe_field_pool')
  self.ufst=(C.c_ubyte*128).in_dll(dll,'boom_unsafe_static_pool')
  self.bindings=(C.c_ubyte*(9*48)).in_dll(dll,'boom_unsafe_static_rows')
  self.pages=(C.c_ubyte*65536).in_dll(dll,'boom_java_unsafe_field_page0')
  self.roots=(Q*4).in_dll(dll,'boom_probe_static_roots')
  self.root_count=Q.in_dll(dll,'boom_probe_static_root_count')
  self.unsafe_layout=(C.c_ubyte*24).in_dll(dll,'fixture_unsafe_layout')
  Q.in_dll(dll,'boom_heap_ptr').value=self.heap
  Q.in_dll(dll,'fixture_instance_layout_pointer').value=C.addressof(self.other_layout)
  # Extend the actual RTYP2 registry with the real normal Unsafe fixture layout.
  count=U.from_address(C.addressof(self.rmap)+8).value;old=Q.from_address(C.addressof(self.rmap)+16).value
  rows=self.buffer(C.string_at(old,count*40)+struct.pack('<QQIIQII',C.addressof(self.unsafe_layout),C.addressof(self.type_by_id[8]),8,0,0,0,0))
  index=(Q*128)();self.keep.append(index)
  header=bytes(self.rmap);self.rmap=(C.c_ubyte*48).in_dll(dll,'boom_runtime_type_map');C.memmove(C.addressof(self.rmap),header,48)
  for off,value in ((8,count+1),(40,127),(44,0)):self.put32(self.rmap,off,value)
  for off,value in ((16,C.addressof(rows)),(32,C.addressof(index))):self.put64(self.rmap,off,value)
  self.put64(self.jcls,40,C.addressof(self.rmap));self.put64(self.opool,88,C.addressof(self.rmap));self.put64(self.pool,24,C.addressof(self.rmap))
  check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'real extended RTYP2')
  self.unsafe=fn(rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.unsafe_layout),C.byref(self.ctx))
  check(self.unsafe and not self.ctx.kind,'actual normal Unsafe receiver')
  self.bootstrap=(C.c_ubyte*80).in_dll(dll,'fixture_unsafe_bootstrap')
  for off,value in ((0,0x4a554e53),(4,1),(8,2),(12,3),(64,self.cap),(68,8)):self.put32(self.bootstrap,off,value)
  heapcell=C.addressof(Q.in_dll(dll,'boom_heap_ptr'))
  for off,value in ((16,C.addressof(self.jcls)),(24,C.addressof(self.rmap)),(32,heapcell),(40,C.addressof(self.unsafe_layout)),(48,C.addressof(self.dummy)),(56,C.addressof(self.dummy)),(72,C.addressof(self.dummy))):self.put64(self.bootstrap,off,value)
  names=''.join('s'+str(i)for i in range(10))+'i0';namebuf=self.buffer(names.encode('utf-16-le'))
  ranges=(U*(self.cap*2))();ranges[4:8]=(0,10,10,1);self.keep.append(ranges)
  fieldpages=(Q*1)(C.addressof(self.pages));self.keep.append(fieldpages)
  for off,value in ((0,0x55464d50),(4,2),(8,self.cap),(12,11),(88,len(names)),(92,1),(96,0),(100,12),(104,8),(108,64)):self.put32(self.ufmp,off,value)
  for off,value in ((16,heapcell),(24,C.addressof(self.jcls)),(32,C.addressof(self.rmap)),(40,C.addressof(self.unsafe_layout)),(48,C.addressof(self.bootstrap)),(56,C.addressof(self.string_layout)),(64,C.addressof(namebuf)),(72,C.addressof(ranges)),(80,C.addressof(fieldpages)),(112,0x55464c3200000000)):self.put64(self.ufmp,off,value)
  widths=(1,1,2,2,4,8,4,8,8)
  for ident in range(11):
   kind=ident+1 if ident<9 else 5;holder=2 if ident<10 else 3;slot=ident if ident<10 else 0
   access=8 if ident<10 else 1;flags=(3 if kind==9 else 2)if ident<10 else 0
   address=0 if ident<10 else C.cast(fn(dll,'fixture_instance_address',P,P,P),P).value
   row=struct.pack('<8I2Q2IQ',holder,slot,access,kind,ident*2,2,widths[kind-1],flags,address,0,ident,0,0)
   C.memmove(C.addressof(self.pages)+ident*64,row,64)
  fn(dll,'fixture_register_runtime_roots',None,P,P)(self.unsafe,self.holder)
  self.snapshot=(bytes(self.pages),bytes(self.ufst),bytes(self.bindings))

 def cookie(self,ident,offset=0):return 0x55464c3200000000|((ident+1)<<8)|(0x80+offset)
 def call(self,action,kind,field,*,value=0,expected=0,base=None,receiver=None,offset=0,old=False,ctx=None):
  argv=(Q*5)(self.unsafe if receiver is None else receiver,self.holder if base is None else base,self.cookie(field,offset),expected if action>=4 else value,value)
  api=fn(self.rt if old else self.dll,'boom_java_unsafe_memory'if old else'boom_unsafe_static_memory_external',Q,P,P,P,U)
  return api(C.byref(ctx or self.ctx),argv,C.addressof(self.ufmp),(action<<4)|kind)
 def find(self,ident):
  status=U(0xfefefefe);row=fn(self.dll,'fixture_find_static',P,U,P)(ident,C.byref(status));return row,status.value
 def storage(self,ident):return Q.in_dll(self.dll,'boom_s2_'+str(ident)).value
 def address(self,ident,*,base=None,field=None,row=None):
  if row is None:row,status=self.find(ident);check(status==0 and row,'actual static binding found')
  return fn(self.dll,'boom_unsafe_static_address',P,P,P,P,P)(C.byref(self.ctx),self.holder if base is None else base,C.addressof(self.pages)+ident*64 if field is None else field,row)
 def mirror(self,ident):
  value=fn(self.rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),ident);check(value and not self.ctx.kind,'actual canonical Class mirror');return value
 def clear(self):self.ctx.kind=0;self.ctx.pending=0
 def close(self):
  fn(self.dll,'fixture_register_runtime_roots',None,P,P)(0,0)
  super().close()
def run_basic_cases(rt,make_fixture):
 results=[]
 def case(name,body):
  f=make_fixture(name)
  details=body(f)
  check(U.from_address(C.addressof(f.owner)+72).value==0 and U.from_address(C.addressof(f.owner)+80).value==0,'native lease/scratch leak')
  f.clear();f.close();results.append(dict(case=name,verified=True,**details));print(name,'PASS',flush=True)

 def typed(f):
  values=[1,0xfe,0xfedc,0xfedc,0xfedcba98,0xfedcba9876543210,0x7fc01234,0x7ff8000012345678,f.other]
  expected=[1,MASK-1,0xfedc,(0xfedc-0x10000)&MASK,(0xfedcba98-0x100000000)&MASK,values[5],values[6],values[7],f.other]
  before=bytes(f.ctx)
  for i,value in enumerate(values):
   check(f.call(1,i+1,i,value=value)==0 and not f.ctx.kind,'actual static typed put')
   got=f.call(0,i+1,i);check(got==expected[i] and not f.ctx.kind,'actual static typed get '+str((i,got,expected[i])))
   check(f.call(3,i+1,i,value=value)==0 and f.call(2,i+1,i)==expected[i] and not f.ctx.kind,'volatile typed operations')
  check(bytes(f.ctx)==before,'success Context unchanged')
  check((bytes(f.pages),bytes(f.ufst),bytes(f.bindings))==f.snapshot,'original Field64 flags2/3 and immutable directory unchanged')
  return dict(calls=36,typed_kinds='ZBCSIJFDL',ordinary_static_storage_read_by_Python_only=True,Field64_flags_unchanged=True)
 case('all_static_typed_plain_and_volatile',typed)

 def compare(f):
  calls=0
  for kind,ident,one,two in [(5,4,0x7fffffff,0x80000000),(6,5,0xfedcba9876543210,0x8000000000000001),(9,8,f.other,0)]:
   f.call(1,kind,ident,value=one);calls+=1
   check(f.call(4,kind,ident,expected=0,value=two)==0,'CAS mismatch');calls+=1
   check(f.call(4,kind,ident,expected=one,value=two)==1,'CAS success');calls+=1
   observed=f.call(5,kind,ident,expected=one,value=one);calls+=1
   normalized=two if kind!=5 else(two-0x100000000)&MASK
   check(observed==normalized,'CAE actual old mismatch bits')
   observed=f.call(5,kind,ident,expected=two,value=one);calls+=1;check(observed==normalized,'CAE actual old success bits')
  check(not f.ctx.kind,'CAS/CAE Context')
  return dict(calls=calls,CAS_and_CAE_kinds=['I','J','L'])
 case('static_compare_and_set_exchange',compare)

 def delegate(f):
  # Field9 stays an original unbound static; Field10 is a real ordinary
  # instance field with the original address callback ABI.
  a=f.call(0,5,9);first=bytes(f.ctx);f.clear();b=f.call(0,5,9,old=True);second=bytes(f.ctx)
  check(a==b==0 and first==second and f.ctx.kind==20,'unbound static original DLL rejection unchanged');f.clear()
  f.call(1,5,10,base=f.other,value=0x12345678,old=True)
  a=f.call(0,5,10,base=f.other);b=f.call(0,5,10,base=f.other,old=True)
  check(a==b==0x12345678 and not f.ctx.kind,'real ordinary instance delegates to original DLL')
  a=f.call(0,5,10,base=0);first=bytes(f.ctx);f.clear();b=f.call(0,5,10,base=0,old=True)
  check(a==b==0 and bytes(f.ctx)==first and f.ctx.kind==20,'null base preserves original unsupported absolute-memory domain')
  return dict(calls=7,unbound_static_flags2_not_cleared=True,real_instance_uses_original_DLL=True)
 case('unbound_static_instance_and_null_original_DLL_delegate',delegate)

 def identity(f):
  base=f.mirror(3);before=f.storage(4)
  check(not f.call(1,5,4,base=base,value=1)and f.ctx.kind==7 and f.storage(4)==before,'wrong canonical declaring Class refused');f.clear()
  check(not f.call(1,5,4,base=f.other,value=1)and f.ctx.kind==7,'nonClass base refused');f.clear()
  check(not f.call(1,5,4,receiver=f.other,value=1)and f.ctx.kind==7,'wrong Unsafe receiver refused');f.clear()
  check(not f.call(1,5,4,receiver=0,value=1)and f.ctx.kind==4,'null Unsafe receiver refused')
  return dict(calls=4,Class_base_identity_checked_by_actual_JCLS_reverse=True)
 case('canonical_Class_and_Unsafe_receiver_identity',identity)

 def gc(f):
  check(f.call(1,9,8,value=f.other)==0 and not f.ctx.kind,'register reference through production static store')
  count=Q.in_dll(f.dll,'fixture_registered_root_span_count').value
  span=(Q*2).in_dll(f.dll,'fixture_registered_root_spans');check(count==1 and span[0]==C.addressof(f.roots)and span[1]==4,'explicit registered native span')
  collect=fn(rt,'boom_heap_collect',Q,P,P,U);contains=fn(rt,'boom_heap_contains',U,P,P)
  freed=[]
  for _ in range(2):
   n=collect(f.heap,span[0],span[1]);check(n!=MASK,'actual GC success');freed.append(n)
   check(contains(f.heap,f.other)==1 and f.call(0,9,8)==f.other and not f.ctx.kind,'sole static oop root retained referent')
  check(f.call(1,9,8,value=0)==0,'withdraw actual static root through production store')
  n=collect(f.heap,span[0],span[1]);check(n!=MASK and contains(f.heap,f.other)==0,'withdrawn static-only referent reclaimed')
  return dict(calls=4,two_collections_freed=freed,withdrawal_collection_freed=n,static_reference_cell_is_registered_root=True,no_host_oop_field_write=True)
 case('real_GC_static_root_retention_and_withdrawal',gc)
 return results
def run_boundary_cases(rt,make):
 results=[]
 def case(name,body):
  f=make(name);details=body(f)
  check(U.from_address(C.addressof(f.owner)+72).value==0 and U.from_address(C.addressof(f.owner)+80).value==0,'native users/tokens leaked')
  f.clear();f.close();results.append(dict(case=name,verified=True,**details));print(name,'PASS',flush=True)

 def pending(f):
  f.ctx.kind=16;f.ctx.pc=123;f.ctx.method=456;f.ctx.depth=7;f.ctx.pending=f.other;f.ctx.opaque=0x1122334455667788
  before=bytes(f.ctx);storage=bytes(f.roots)
  check(f.call(1,9,8,value=0x12345000)==0 and bytes(f.ctx)==before and bytes(f.roots)==storage,'preexisting pending preserved32 with no store')
  f.clear();f.ctx.pc=83;f.ctx.method=84;f.ctx.depth=0;f.ctx.opaque=0x9988776655443322;before=bytes(f.ctx)
  check(f.call(1,5,4,value=101)==0 and f.call(0,5,4)==101 and bytes(f.ctx)==before,'success PC/method/depth/opaque unchanged')
  argv=(Q*5)(f.unsafe,f.holder,f.cookie(4),0,0)
  check(fn(f.dll,'boom_unsafe_static_memory_external',Q,P,P,P,U)(0,argv,C.addressof(f.ufmp),5)==0,'null Context original delegate no-op')
  return dict(calls=4,incoming_Context32_exact=True,nonpending_Context32_exact=True)
 case('pending_opaque_and_null_Context',pending)

 def width(f):
  f.call(1,6,5,value=0x1122334455667788)
  check(f.call(0,5,5,offset=1)==0x44556677 and not f.ctx.kind,'plain unaligned scalar view inside declared field')
  check(not f.call(2,5,5,offset=1)and f.ctx.kind==20,'unaligned volatile explicitly unprovided');f.clear()
  check(not f.call(0,6,4)and f.ctx.kind==7,'QWORD does not escape original int field');f.clear()
  check(not f.call(0,5,8)and f.ctx.kind==7,'primitive view never reads reference static');f.clear()
  check(not f.call(0,9,4)and f.ctx.kind==7,'reference view never reads scalar static');f.clear()
  check(not f.call(1,9,8,value=0x12345000)and f.ctx.kind==7 and f.storage(8)==0,'non-heap reference not stored')
  return dict(calls=7,field_width_reference_and_alignment_boundaries=True)
 case('declared_width_and_reference_scalar_views',width)

 def narrow(f):
  f.call(1,2,1,value=0xfd)
  check(f.call(0,5,1)==0xfd,'source byte as virtual zero-padded Java int carrier')
  check(not f.call(1,5,1,value=0x100)and f.ctx.kind==20 and f.storage(1)==0xfd,'nonzero carrier padding cannot overwrite adjacent bytes');f.clear()
  check(f.call(5,5,1,expected=0x100,value=0xff)==0xfd and f.storage(1)==0xfd,'unmatchable expected padding reads actual narrow field')
  check(f.call(4,5,1,expected=0xfd,value=0xfe)==1 and f.storage(1)==0xfe,'int-carrier CAS touches exact byte')
  check(f.call(0,2,1)==MASK-1 and not f.ctx.kind,'typed byte sign extension after narrow CAS')
  return dict(calls=6,original_zero_padding_narrow_algorithm_retained=True)
 case('original_narrow_Java_int_carrier',narrow)

 def roots(f):
  original=f.root_count.value;f.root_count.value=3
  try:
   row,status=f.find(8);check(not row and status==7,'actual registered-root-count/header mismatch rejected')
   check(not f.call(1,9,8,value=f.other)and f.ctx.kind==7 and f.storage(8)==0,'mismatched root domain cannot publish an oop')
  finally:f.root_count.value=original
  f.clear();row,status=f.find(8);check(row and status==0,'restored explicit root-domain identity')
  other=f.buffer(C.string_at(row,48))
  check(not f.address(8,row=C.addressof(other))and f.ctx.kind==7,'copied foreign Row48 not admitted');f.clear()
  check(not f.address(8,field=C.addressof(f.pages)+7*64)and f.ctx.kind==7,'wrong exact Field64 pointer rejected')
  return dict(calls=5,root_count_and_exact_row_Field64_identity_checked=True)
 case('registered_root_domain_and_foreign_binding',roots)

 def metadata(f):
  row,status=f.find(4);check(row and status==0,'bound field present')
  before=f.storage(4);f.put32(f.pages,4*64+24,8)
  check(not f.call(1,5,4,value=55)and f.ctx.kind==7 and f.storage(4)==before,'Field64 width cannot diverge from source binding');f.put32(f.pages,4*64+24,4);f.clear()
  f.put32(f.pages,4*64+28,0)
  check(not f.call(1,5,4,value=55)and f.ctx.kind==7,'static bit is never cleared to fake instance binding');f.put32(f.pages,4*64+28,2);f.clear()
  info=(C.c_ubyte*48)();query=C.WinDLL('kernel32').VirtualQuery;query.argtypes=[P,P,C.c_size_t];query.restype=C.c_size_t
  check(query(C.addressof(f.ufst),info,48)==48,'actual UFST image memory protection query')
  protection=U.from_address(C.addressof(info)+36).value
  check((protection&0xff)in (2,0x20),'UFST source directory is actual readonly image data')
  check((bytes(f.pages),bytes(f.ufst),bytes(f.bindings))==f.snapshot,'all original flags and directory metadata restored/unchanged')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==0,'represented static holder not initialized by native memory operations')
  return dict(calls=2,UFST_readonly_OS_protection=protection,original_Field64_flags2_3_remain=True,no_fake_instance_FMAP=True,no_target_Class_initialization=True)
 case('readonly_directory_and_original_Field64_flags',metadata)

 def threaded(f):
  check(f.call(1,5,4,value=0)==0,'counter initial write')
  barrier=threading.Barrier(4);errors=[];reports=[];lock=threading.Lock()
  def work(ident):
   try:
    ctx=type(f.ctx)();ctx.pc=ident+10;ctx.method=ident+20;ctx.opaque=0x1020304000000000+ident;before=bytes(ctx)
    attempts=0;calls=0;barrier.wait(timeout=10)
    for _ in range(100):
     while True:
      old=f.call(2,5,4,ctx=ctx);calls+=1
      success=f.call(4,5,4,expected=old,value=old+1,ctx=ctx);calls+=1;attempts+=1
      check(bytes(ctx)==before,'actual thread local Context32 preserved')
      if success:break
      check(attempts<10000,'bounded contention retries')
    with lock:reports.append(dict(OSID=threading.get_native_id(),calls=calls,attempts=attempts))
   except BaseException as error:
    with lock:errors.append(repr(error))
  workers=[threading.Thread(target=work,args=(i,))for i in range(4)]
  for t in workers:t.start()
  for t in workers:t.join(15)
  check(not any(t.is_alive()for t in workers)and not errors and len(reports)==4,'native CAS workers finished '+repr(errors))
  observed=f.call(2,5,4);check(observed==400 and not f.ctx.kind,'no lost increments over actual static cell')
  check(len({r['OSID']for r in reports})==4,'four distinct actual OS threads')
  return dict(calls=2+sum(r['calls']for r in reports),increments=400,final_static_value=observed,workers=reports,no_concurrent_GC=True)
 case('four_OS_threads_static_atomic_counter',threaded)
 return results

def run_root_mismatch(rt,make_fixture):
 f=make_fixture('readonly_wrong_root_index',negative=True)
 before=bytes(f.roots)
 row,status=f.find(8);check(row and status==0,'negative source row exists')
 check(not f.call(1,9,8,value=f.other)and f.ctx.kind==7,'wrong root index rejects real reference store')
 check(bytes(f.roots)==before,'negative reference store wrote no root')
 f.clear();check(not f.address(8)and f.ctx.kind==7 and bytes(f.roots)==before,'negative direct address root validation')
 f.clear();f.close()
 return dict(case='readonly_wrong_root_index',verified=True,calls=2,incorrect_root_index=1,actual_cell_alias_index=0)

def validate_inputs(args):
 positive=json.loads(args.fixture_verification.read_bytes());negative=json.loads(args.negative_verification.read_bytes())
 if not positive.get('verified')or not positive.get('complete_fixture_COFF_equal')or not positive.get('complete_fixture_PE_byte_equal'):
  raise ValueError('Actual/canonical small fixture proof required')
 if not negative.get('verified')or not negative.get('complete_directory_COFF_equal')or not negative.get('complete_fixture_PE_byte_equal')or not negative.get('not_a_production_directory_candidate'):
  raise ValueError('Explicit malformed readonly-root fixture proof required')
 unit=positive['service_unit'];production_ref=checked(positive['production_candidate']);verification_ref=checked(positive['production_verification'])
 production=json.loads(Path(production_ref['path']).read_bytes());verification=json.loads(Path(verification_ref['path']).read_bytes())
 if not verification.get('verified')or verification.get('candidate')!=production_ref or len(production.get('units',[]))!=1 or production['units'][0]!=unit:
  raise ValueError('Unique actual production service identity required')
 if not any(u.get('object')==unit['object']and u.get('complete_COFF_equal')is True for u in verification.get('units',[])):
  raise ValueError('Production service complete COFF proof required')
 if negative.get('production_service_object')!=unit['object']:
  raise ValueError('Negative fixture must use identical production service')
 image=checked(positive['actual_image']);canonical=checked(positive['canonical_image'])
 bad=checked(negative['actual_image']);bad_canonical=checked(negative['canonical_image'])
 if image['digest']!=canonical['digest']or bad['digest']!=bad_canonical['digest']:
  raise ValueError('Complete actual/canonical PE identity required')
 if image!=artifact(args.fixture_dll)or bad!=artifact(args.negative_dll)or checked(positive['runtime'])!=artifact(args.runtime_dll):
  raise ValueError('Execution DLL/runtime differs from verified input')
 api=load('static_current_formal_source',args.source_api)
 current=api.service_assembly(args.kernel_source.read_text()).encode()
 if current!=Path(checked(unit['assembly'])['path']).read_bytes():
  raise ValueError('Formal service source must replay actual production source')
 modelref=checked(positive['source_model']);model=json.loads(Path(modelref['path']).read_bytes())
 directory=Path(positive['objects'][0][0]['path']).with_suffix('.asm')
 if api.directory_assembly(model).encode()!=directory.read_bytes():
  raise ValueError('Fixture ROM source/model mismatch')
 fixture_object=checked(positive['objects'][0][1]);fixture_source=Path(fixture_object['path']).with_suffix('.asm')
 if fixture_source.read_bytes()!=args.fixture_assembly.read_bytes():
  raise ValueError('Long-term fixture source differs from linked fixture')
 refs=[artifact(__file__),artifact(F.__file__),artifact(args.fixture_verification),artifact(args.negative_verification),
  production_ref,verification_ref,image,canonical,bad,bad_canonical,artifact(args.runtime_dll),
  artifact(args.source_api),artifact(args.kernel_source),artifact(args.fixture_assembly),modelref,artifact(directory),artifact(fixture_source)]
 refs +=[checked(unit[k])for k in ('assembly','object','canonical_assembly','canonical_object')]
 refs +=[checked(ref)for pair in positive['objects']for ref in pair]
 return dict(verified=True,inputs=refs,unit=unit,scope='current direct artifacts/source replay only; no native execution',
             historical_SourceV_or_old_graph_inputs_not_recursively_revalidated=True)

def main(args):
 out=args.output;out.mkdir(parents=True,exist_ok=False);refs=[];last=[];start=time.monotonic()
 try:
  receipt=validate_inputs(args);refs=receipt['inputs']
  if args.validate_inputs_only:
   print(json.dumps(save(out/'verification.json',receipt)),flush=True);return
  save(out/'owned-job.json',dict(pid=os.getpid(),requires_external_owned_timeout_seconds=90,no_compilation=True))
  with os.add_dll_directory(str(args.runtime_dll.resolve().parent)):
   rt=C.WinDLL(str(args.runtime_dll.resolve()))
   def make(name,negative=False):
    d=out/name;d.mkdir();image=d/'unsafe-static.dll';shutil.copyfile(args.negative_dll if negative else args.fixture_dll,image)
    f=Fixture(rt,C.WinDLL(str(image)));last[:]=[f,name];return f
   basic=run_basic_cases(rt,make)
   boundary=run_boundary_cases(rt,make)
   bad=run_root_mismatch(rt,make)
  check(refs==[artifact(r['path'])for r in refs],'current direct inputs changed')
  results=basic+boundary+[bad];check(len(results)==12,'exact 12 native groups required')
  report=dict(verified=True,case_count=12,cases=results,counted_native_API_requests=sum(r['calls']for r in results),
    actual_production_object=receipt['unit']['object'],all_owners_heaps_closed=True,Field64_static_flags2_3_not_cleared=True,
    real_static_root_GC_and_withdrawal=True,actual_four_OS_threads=True,no_host_managed_field_writes=True,
    fixture_inventory_not_production_directory=True,no_original_Java_Unsafe_initialization_or_whole_VM=True,
    inputs=refs,inputs_before_after_equal=True,elapsed_seconds=time.monotonic()-start)
  print(json.dumps(save(out/'verification.json',report)),flush=True)
 except BaseException as error:
  obs={}
  if last:
   f,name=last;obs=dict(case=name,Context=bytes(f.ctx).hex(),rootbank=list(f.roots))
  save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),observation=obs,inputs=refs));raise

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ('fixture-verification','negative-verification','fixture-dll','negative-dll','runtime-dll','output'):
  parser.add_argument('--'+name,type=Path,required=True)
 parser.add_argument('--source-api',type=Path,default=ROOT/'scripts/unsafe-static-memory-source.py')
 parser.add_argument('--kernel-source',type=Path,default=ROOT/'native/providers/unsafe_static_memory.asm.inc')
 parser.add_argument('--fixture-assembly',type=Path,default=FIXTURE)
 parser.add_argument('--validate-inputs-only',action='store_true')
 main(parser.parse_args())
