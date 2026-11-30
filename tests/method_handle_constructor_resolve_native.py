"""Real-heap symbolic constructor resolve protocol regression tests.

The supplied frozen production resolver is executed with controlled VM metadata
and ASM builders. Typed error/initializer callbacks are fixtures; no original
Java constructor/SAM or whole-game execution is inferred. VMInfo executable
equivalence uses fixture-provided metadata and explicitly replaces original ROM.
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
import traceback
sys.dont_write_bytecode=True

def installed_root():
    for root in Path(__file__).resolve().parents:
        if (root/'Cargo.toml').is_file() and (root/'tests/method_handle_method_init_native.py').is_file():
            return root
    raise ValueError('Installed formal native fixture/project root required')

ROOT=installed_root()
spec=importlib.util.spec_from_file_location('constructor_resolve_original_method_fixture',ROOT/'tests/method_handle_method_init_native.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
P,Q,U,fn,check,T=F.P,F.Q,F.U,F.fn,F.check,F.T
Ptr=P
FIXTURE_ASSEMBLY_PATH=ROOT/'tests/fixtures/mhn_constructor_resolve.asm'

class Fixture(F.Fixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  oldcap=self.cap;self.cap=111967;self.signature_cap=109945;self.method_cap=536751
  self.epoch=Q.in_dll(dll,'boom_mhn_constructor_resolve_pool').value  # overwritten from exact ROM below
  rom=(C.c_ubyte*64).in_dll(dll,'boom_mhn_constructor_resolve_pool')
  self.epoch=Q.from_address(C.addressof(rom)+40).value
  # Native VM metadata only; all managed objects are allocated/filled by ASM.
  self.cell=Q.in_dll(dll,'boom_heap_ptr');self.cell.value=self.heap;self.keep.append(self.cell)
  for obj,off in ((self.jcls,48),(self.pool,16),(self.ctor_pool,24),(self.opool,16),(self.nmth,24),(self.property_pool,16)):
   self.put64(obj,off,C.addressof(self.cell))
  self.put64(self.owner,56,C.addressof(self.cell));self.put64(self.owner,64,self.epoch);self.put64(self.opool,48,self.epoch)
  new_ids=(8,4484,4496,4591,52041,58257,109944,111959,111960,15)
  for ident in new_ids:
   if ident not in self.type_by_id:
    self.type_by_id[ident]=self.buffer(bytes(40))
   parent=C.addressof(self.type_by_id[2])
   if ident in (4591,109944):parent=0
   self.put_bytes(C.addressof(self.type_by_id[ident]),struct.pack('<4I2Q2I',0x54595045,1,0 if ident==109944 else 1,0,parent,0,0,0))
  self.put_bytes(C.addressof(self.type_by_id[58257]),struct.pack('<4I2Q2I',0x54595045,1,3,0,C.addressof(self.type_by_id[2]),0,0,0))
  self.put64(self.type_by_id[5206],16,C.addressof(self.type_by_id[1]))
  self.mt_layout=(C.c_ubyte*24).in_dll(dll,'fixture_method_type_layout')
  self.loader_layout=(C.c_ubyte*24).in_dll(dll,'fixture640_loader_layout')
  roots=(Q*self.cap)();C.memmove(C.addressof(roots),C.addressof(self.class_roots),C.sizeof(self.class_roots))
  self.class_roots=roots;self.keep.append(roots)
  reverse=(Q*(262144*2))();self.keep.append(reverse)
  for ident,value in enumerate(roots):
   if value:
    at=((value>>4)^((value>>4)>>19))&262143
    while reverse[at*2]:at=(at+1)&262143
    reverse[at*2]=value;reverse[at*2+1]=ident
  self.reverse=reverse;self.put64(self.jcls,72,C.addressof(reverse));self.put32(self.jcls,80,262143)
  records=bytearray(self.cap*48);records[:oldcap*48]=C.string_at(C.addressof(self.records),oldcap*48)
  for ident in range(oldcap,self.cap):
   struct.pack_into('<Q8IQ',records,ident*48,C.addressof(self.type_by_id[0]),0xffffffff,0xffffffff,0,0,1,1,65,0,0)
  for ident in new_ids:
   loader,module=(2,44)if ident in(52041,111959,111960)else(0,0)
   struct.pack_into('<Q8IQ',records,ident*48,C.addressof(self.type_by_id[ident]),0xffffffff,0xffffffff,
    loader,module,0 if ident==109944 else 1,0x30 if ident==111959 else 1,65,0,0)
  self.records=self.buffer(bytes(records))
  self.loaders=(Q*3)();self.modules=(Q*45)();self.module_loaders=(U*45)();self.keep += [self.loaders,self.modules,self.module_loaders]
  self.module_loaders[44]=2
  self.put64(self.jcls,16,C.addressof(roots));self.put64(self.jcls,24,C.addressof(self.records))
  for off,val in ((56,C.addressof(self.loaders)),(64,C.addressof(self.modules)),(128,C.addressof(self.module_loaders))):self.put64(self.jcls,off,val)
  for off,val in ((12,self.cap),(84,3),(88,45)):self.put32(self.jcls,off,val)
  count=U.from_address(C.addressof(self.rmap)+8).value
  raw=C.string_at(Q.from_address(C.addressof(self.rmap)+16).value,count*40)
  raw+=struct.pack('<QQIIQII',C.addressof(self.mt_layout),C.addressof(self.type_by_id[15]),15,0,16,2,0)
  raw+=struct.pack('<QQIIQII',C.addressof(self.loader_layout),C.addressof(self.type_by_id[8]),8,0,8,0,0)
  raw+=struct.pack('<QQIIQII',C.addressof(self.type_by_id[58257]),C.addressof(self.type_by_id[58257]),58257,2,0,0,3)
  self.rrows=self.buffer(raw);index=(Q*128)();self.keep.append(index)
  for off,val in((8,len(raw)//40),(12,self.cap),(40,127),(44,0)):self.put32(self.rmap,off,val)
  self.put64(self.rmap,16,C.addressof(self.rrows));self.put64(self.rmap,32,C.addressof(index))
  check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'current-capacity RTYP2')
  new=fn(rt,'boom_object_new',P,P,P,P)
  self.loaders[2]=new(self.heap,C.addressof(self.loader_layout),C.byref(self.ctx))
  self.modules[0]=new(self.heap,C.addressof(self.module_layout),C.byref(self.ctx))
  self.modules[44]=new(self.heap,C.addressof(self.module_layout),C.byref(self.ctx))
  check(self.loaders[2] and self.modules[0] and self.modules[44] and not self.ctx.kind,'normal loader and both modules')
  classes=bytearray(self.cap*64);classes[:oldcap*64]=C.string_at(C.addressof(self.class_records),oldcap*64)
  for ident in new_ids:
   loader=2 if ident in(52041,111959,111960)else 0
   struct.pack_into('<7I',classes,ident*64,0xffffffff,0x30 if ident==111959 else 1,loader,44 if loader else 0,
                    52041 if loader else ident,1,0)
   struct.pack_into('<I',classes,ident*64+44,1)
  self.class_records=self.buffer(bytes(classes))
  ranges=(U*(self.cap*2))();C.memmove(C.addressof(ranges),C.addressof(self.method_ranges),C.sizeof(self.method_ranges))
  ranges[111959*2:111959*2+2]=(536735,2);ranges[111960*2:111960*2+2]=(536737,2)
  self.method_ranges=ranges;self.keep.append(ranges)
  self.method_facts=(C.c_ubyte*self.method_cap)();self.keep.append(self.method_facts)
  self.ctor_ranges=(U*(self.cap*4))();self.keep.append(self.ctor_ranges)
  self.ctor_ranges[2*4:2*4+4]=(0,2,1,0)
  self.ctor_ranges[111959*4:111959*4+4]=(2,1,1,0)
  self.ctor_ranges[111960*4:111960*4+4]=(3,1,1,0)
  self.ctor_params=self.buffer(struct.pack('<2I',4484,4496))
  rows=bytearray(C.string_at(C.addressof(self.ctor_rows),160)+bytes(160))
  for i,cid in((2,111959),(3,111960)):
   struct.pack_into('<4IQ',rows,i*80,cid,0,2,2,C.addressof(self.ctor_params))
  self.ctor_rows=self.buffer(bytes(rows))
  for off,val in((8,self.cap),(12,4)):self.put32(self.ctor_pool,off,val)
  for off,val in((32,C.addressof(self.ctor_ranges)),(40,C.addressof(self.ctor_rows))):self.put64(self.ctor_pool,off,val)
  for off,val in((8,self.cap),(16,C.addressof(self.jcls)),(24,C.addressof(self.cell))):
   (self.put32 if off==8 else self.put64)(self.nmth,off,val)
  # The Method[] factory field is an unconsumed source-domain pointer here;
  # only RTCN constructors are searched, never reflected Method enumeration.
  self.put64(self.nmth,56,C.addressof(self.type_by_id[5206]))
  self.put32(self.opool,104,self.method_cap);self.put32(self.opool,112,self.cap)
  self.put64(self.opool,96,C.addressof(ranges));self.put64(self.opool,120,C.addressof(self.nmth))
  for off,val in((12,self.signature_cap),(208,self.cap),(212,self.method_cap),(248,0),(252,8)):self.put32(self.pool,off,val)
  for off,val in((72,C.addressof(self.class_records)),(88,C.addressof(ranges)),(96,C.addressof(self.method_facts)),
                (104,C.addressof(self.mt_layout)),(112,C.addressof(self.type_by_id[15])),
                (152,C.addressof(self.type_by_id[5206])),(296,C.addressof(self.type_by_id[58257]))):self.put64(self.pool,off,val)
  self.put32(self.dummy,12,self.signature_cap)
  names=self.buffer(bytes(self.signature_cap*16))
  for ident,name in((2,'Ljava/lang/Object;'),(3,'Lfixture/Other;'),(4484,'Ljava/lang/Class;'),(4496,'Ljava/lang/ClassLoader;'),(109944,'V')):
   words=self.buffer(name.encode('utf-16-le'));self.put_bytes(C.addressof(names)+ident*16,struct.pack('<QII',C.addressof(words),len(name),1))
  self.type_names=names;self.put64(self.dummy,56,C.addressof(names))
  self.namespace_map=(U*(self.signature_cap*3))(*list(range(self.signature_cap))*3);self.keep.append(self.namespace_map)
  self.put64(self.pool,216,C.addressof(self.namespace_map))
  errors=self.buffer(C.string_at(C.addressof(self.exceptions),24)*5);messages=self.buffer(bytes(6*16))
  self.error_words=('FIXTURE_NULL','UNUSED','FIXTURE_NOTHING','FIXTURE_MISSING','FIXTURE_ACCESS','FIXTURE_CONFLICT')
  for i,name in enumerate(self.error_words):
   words=self.buffer(name.encode('utf-16-le'));self.put_bytes(C.addressof(messages)+i*16,struct.pack('<QII',C.addressof(words),len(name),0))
  self.exceptions=errors;self.put64(self.pool,192,C.addressof(errors));self.put64(self.pool,200,C.addressof(messages))
  self.put64(self.rmn_desc,16,C.cast(fn(dll,'fixture640_initialize',U,P),P).value)
  self.target=self.mirror(111959);self.caller=self.mirror(52041)
  self.requests=0

 @staticmethod
 def put_bytes(at,value):C.memmove(at,value,len(value))
 def mirror(self,i):
  p=fn(self.rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),i)
  check(p and not self.ctx.kind,'canonical Class '+str(i));return p
 def method_type(self,params=(4484,4496),result=109944):
  values=(Q*len(params))(*(self.mirror(i)for i in params))
  a=(Q*5)(self.heap,self.mirror(result),C.addressof(values),len(params),C.addressof(self.type_by_id[5206]))
  p=fn(self.dll,'fixture_new_method_type',P,P,P)(C.byref(self.ctx),a);check(p and not self.ctx.kind,'normal MT and Class[]');return p
 def member(self,*,name='<init>',params=(4484,4496),result=109944,holder=None,flags=0x08020000,resolution=None):
  if resolution is None:resolution=self.new_member()
  typ=self.method_type(params,result);text=self.string(name)
  a=(Q*6)(self.heap,self.target if holder is None else holder,text,typ,resolution,flags)
  p=fn(self.dll,'fixture_new_symbolic_member',P,P,P)(C.byref(self.ctx),a);check(p and not self.ctx.kind,'ASM symbolic constructor MemberName');return p
 def resolve(self,m,*,caller=None,modes=95,speculative=0,ctx=None,registration=0x12345678):
  self.requests+=1;a=(Q*4)(m,self.caller if caller is None else caller,modes,speculative)
  return fn(self.dll,'boom_mhn_constructor_resolve_external',P,P,P,P)(C.byref(ctx or self.ctx),a,registration)
 def view(self,m,flags):fn(self.dll,'fixture640_flags',None,P,U)(m,flags)
 def info(self,m,ctx=None):
  self.requests+=1;a=(Q*1)(m);return fn(self.dll,'boom_mhn_mixed_vm_info_external',P,P,P,P)(C.byref(ctx or self.ctx),a,0)
 def clear(self):self.ctx.kind=0;self.ctx.pending=0
 def message(self):
  p=self.ctx.pending;check(p,'normal pending fixture error');s=Q.from_address(p+8).value;b=Q.from_address(s).value;n=Q.from_address(b-16).value
  return C.string_at(b,n).decode('latin1'if not C.c_ubyte.from_address(s+12).value else'utf-16-le')
 def collect(self):return fn(self.dll,'fixture640_collect',Q)()

def run_smoke_cases(rt,make,smoke_only=False):
 results=[]
 def case(name,body):
  f=make(name)
  try:
   x=body(f)or{}
   check(f.users()==0 and U.from_address(C.addressof(f.owner)+80).value==0,'finally owner/scratch '+name)
   f.clear();f.close()
   results.append(dict(case=name,passed=True,requests=f.requests,all_owners_heaps_closed=True,**x))
   print(json.dumps(results[-1]),flush=True)
  except BaseException:
   print('CONTEXT',bytes(f.ctx).hex(),flush=True)
   raise
 def positive(f):
  m=f.member();old=f.fields(m);check(old['resolution'] and old['resolution']!=m,'clone-style old MN sentinel')
  check(Q.from_address(old['resolution']-8).value==C.addressof(f.member_layout),'sentinel is another normal MemberName')
  f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=44,47271,31,0x1122334455667788
  ctx=bytes(f.ctx);v=f.resolve(m)
  print(json.dumps(dict(returned=v,member=m,kind=f.ctx.kind,fields=f.fields(m))),flush=True)
  check(v==m and not f.ctx.kind,'actual private constructor resolution')
  now=f.fields(m);record=f.read_record(now['method'])
  check(now['flags']==0x07020002 and now['clazz']==f.target and now['method'],'canonical source ctor flags/class/RMN')
  check(all(now[k]==old[k]for k in('name','type','resolution')),'Java-owned fields changed')
  check(bytes(f.ctx)==ctx,'all32 Context bytes preserved')
  check(U.from_address(record+16).value==536735 and U.from_address(record+20).value==111959 and
        U.from_address(record+24).value==0 and Q.from_address(record+40).value==C.addressof(f.ctor_rows)+160,'actual RTCN Row80 identity')
  check(U.in_dll(f.dll,'fixture_rmn_initializations').value==1 and U.in_dll(f.dll,'fixture_holder_initializations').value==0,'RMN ensure only; target cold')
  check(fn(rt,'boom_heap_contains',U,Ptr,Ptr)(f.heap,now['method'])==1,'normal heap RMN')
  return dict(actual_request=dict(holder111959=True,caller52041=True,params=[4484,4496],return_type=109944,
    lookupModes=95,speculative=0),canonical_flags=hex(now['flags']),record_UID=536735,resolution_original_MN_preserved=True,
    Context32_preserved=True,target_holder_initialized=False,original_Java_constructor_or_SAM_executed=False)
 case('actual_request_private_nest_canonical7_and_clone_sentinel',positive)
 if smoke_only:return results
 return results

def run_cases(rt,make):
 results=[]
 def case(name,body):
  f=make(name)
  try:
   extra=body(f)or{}
   check(f.users()==0 and U.from_address(C.addressof(f.owner)+80).value==0,'owner/scratch finally '+name)
   f.clear();f.close()
   result=dict(case=name,passed=True,requests=f.requests,all_owners_heaps_closed=True,**extra)
   results.append(result);print(json.dumps(result),flush=True)
  except BaseException:
   print('CONTEXT',bytes(f.ctx).hex(),flush=True)
   raise
 def shared(f):
  a,b=f.member(),f.member();check(f.resolve(a)==a and f.resolve(b)==b,'two symbolic resolutions')
  rmn=f.fields(a)['method'];check(rmn==f.fields(b)['method'],'unique shared RMN')
  check(U.from_address(C.addressof(f.owner)+76).value==1,'one canonical record')
  f.view(a,0x08020002);before=f.fields(a);check(f.resolve(a)==a and f.fields(a)==before,'existing REF8 Java view preserved')
  f.view(b,0x07020002);check(f.resolve(b)==b,'existing REF7 Java view')
  boxes=[];arrays=[]
  for m in(a,b):
   value=f.info(m);check(value and not f.ctx.kind,'existing executable VMInfo constructor branch')
   box=Q.from_address(value).value
   check(Q.from_address(value+8).value==m and C.c_int64.from_address(box).value==-2,'same MN / nonvirtual -2')
   arrays.append(value);boxes.append(box)
  check(arrays[0]!=arrays[1] and boxes[0]!=boxes[1],'fresh array and fresh Long for each view')
  return dict(canonical_RMN_count=1,Java_views=[8,7],VMInfo_fresh_arrays=2,VMInfo_fresh_Longs=2,
   VMInfo_index=-2,VMInfo_executable_equivalence_reused=True,VMInfo_original_ROM_not_executed=True)
 case('canonical_reuse_views7_8_and_real_existing_VMInfo',shared)
 def gc(f):
  m=f.member();v=f.fields(m);mt=v['type'];array=Q.from_address(mt+8).value
  watch=(Q*6).in_dll(f.dll,'fixture640_watch');watch[:]=(m,v['resolution'],mt,v['name'],array,f.caller)
  U.in_dll(f.dll,'fixture640_gc_enabled').value=1
  check(f.resolve(m)==m and not f.ctx.kind,'resolve across actual collector')
  check(U.in_dll(f.dll,'fixture640_gc_calls').value==1 and U.in_dll(f.dll,'fixture640_gc_alive').value==63,'MN/sentinel/MT/name/Class[]/caller real liveness')
  check(U.in_dll(f.dll,'fixture640_gc_roots').value==2,'two input roots in existing registered bank')
  rmn=f.fields(m)['method'];f.collect()
  check(U.in_dll(f.dll,'fixture640_gc_alive').value==32,'temporary input graph collectible after finally')
  check(fn(rt,'boom_heap_contains',U,Ptr,Ptr)(f.heap,rmn)==1,'canonical RMN retains persistent roots')
  return dict(real_collections=2,callback_alive_mask=63,after_finally_alive_mask=32,explicit_input_root_cells=2)
 case('real_GC_during_RMN_ensure_and_temporary_root_release',gc)
 def reflect(f):
  m=f.member();check(f.resolve(m)==m,'symbolic first')
  rmn=f.fields(m)['method'];second=f.new_member();ctor=f.new_ctor(holder=f.target,slot=0,mods=2)
  f.init(second,ctor);check(not f.ctx.kind and f.fields(second)['method']==rmn,'old reflection Constructor path shares same domain')
  return dict(old_constructor_initializer_executed=True,same_RMN=True)
 case('old_Constructor_init_and_symbolic_resolve_share_RMN',reflect)
 def legacy(f):
  for flags in(0x06010000,0x05010000,0x03040000,0x07020000):
   m=f.member(flags=flags);before=f.fields(m);ctx=bytes(f.ctx)
   got=f.resolve(m,registration=0x123456789abcdef0)
   check(got==0x64006400 and f.fields(m)==before and bytes(f.ctx)==ctx,'unchanged delegate shape')
  check(U.in_dll(f.dll,'fixture640_legacy_calls').value==4 and Q.in_dll(f.dll,'fixture640_legacy_registration').value==0x123456789abcdef0,'exact preceding callback/R8')
  return dict(delegate_calls=4,controlled_delegate=True,original_Basic_runtime_not_executed=True)
 case('other_kinds_and_unresolved7_delegate_with_original_R8',legacy)
 def pending(f,kind):
  m=f.member();before=f.fields(m);pending=fn(rt,'boom_object_new',Ptr,Ptr,Ptr,Ptr)(f.heap,C.addressof(f.ie_layout),C.byref(f.ctx))
  f.ctx.kind,f.ctx.pc,f.ctx.method,f.ctx.depth=kind,23,42,5;f.ctx.pending=pending;f.ctx.opaque=0x8877665544332211
  ctx=bytes(f.ctx);roots=bytes(f.owner_roots);f.resolve(m)
  check(bytes(f.ctx)==ctx and f.fields(m)==before and bytes(f.owner_roots)==roots,'incoming pending all32/publish/root preservation')
  return dict(all32_Context_bytes_preserved=True,legacy_forwarded_without_new_publication=True)
 for kind in(32,16,0):case('incoming_pending_kind'+str(kind)+'_opaque',lambda f,k=kind:pending(f,k))
 def missing(f,which,spec):
  kwargs={'name':'<clinit>'}if which=='name'else{'params':(4484,)}if which=='argc'else{'result':4484}
  m=f.member(**kwargs);before=f.fields(m);ctx=bytes(f.ctx);got=f.resolve(m,speculative=spec)
  check(not got and f.fields(m)==before,'missing lookup did not publish')
  if spec:check(bytes(f.ctx)==ctx,'speculative miss preserved Context')
  else:check(f.ctx.kind==16 and f.ctx.pending and f.message()=='FIXTURE_MISSING','typed controlled missing branch')
  return dict(speculative=bool(spec),controlled_error_constructor=not spec,original_JDK_exception_Class_not_claimed=True)
 for which in('name','argc','return'):
  case('typed_missing_'+which,lambda f,w=which:missing(f,w,0))
 case('speculative_missing_suppresses_typed_error',lambda f:missing(f,'name',1))
 def access(f,spec=0,loader_bad=False):
  f.put32_at(C.addressof(f.class_records)+52041*64,16,111960)
  if loader_bad:f.namespace_map[2*f.signature_cap+4484]=4496
  m=f.member();before=f.fields(m);ctx=bytes(f.ctx);got=f.resolve(m,speculative=spec)
  check(not got and f.fields(m)==before,'private denial did not publish')
  if spec:check(bytes(f.ctx)==ctx,'speculative denial')
  else:check(f.ctx.kind==16 and f.message()=='FIXTURE_ACCESS','access error precedes loader constraints')
  return dict(private_access_denied=True,loader_mismatch_also_present=loader_bad,speculative=bool(spec))
 case('private_nest_access_precedes_loader_mismatch',lambda f:access(f,loader_bad=True))
 case('speculative_private_access_failure',lambda f:access(f,spec=1))
 def loader(f):
  f.namespace_map[2*f.signature_cap+4484]=4496
  m=f.member();before=f.fields(m);check(not f.resolve(m) and f.ctx.kind==20 and f.fields(m)==before,'caller loader constraint identity')
 case('caller_loader_constraint_identity_mismatch',loader)
 def own_only(f):
  f.ctor_ranges[111960*4+1]=0;f.put32_at(C.addressof(f.class_records)+111960*64,0,111959)
  m=f.member(holder=f.mirror(111960));before=f.fields(m)
  check(not f.resolve(m) and f.ctx.kind==16 and f.message()=='FIXTURE_MISSING' and f.fields(m)==before,'constructors never inherited')
 case('constructor_lookup_never_inherits_super_ctor',own_only)
 def domain(f,which):
  m=f.member();before=f.fields(m);roots=bytes(f.owner_roots)
  if which=='heap_cell':obj,off=f.pool,16;value=C.addressof(f.buffer(struct.pack('<Q',f.heap)))
  elif which=='owner_JCLS':obj,off=f.opool,80;value=C.addressof(f.buffer(C.string_at(C.addressof(f.jcls),144)))
  elif which=='owner_RTYP':obj,off=f.opool,88;value=C.addressof(f.buffer(C.string_at(C.addressof(f.rmap),48)))
  elif which=='NMTH_pointer':obj,off=f.pool,64;value=C.addressof(f.buffer(C.string_at(C.addressof(f.nmth),192)))
  elif which=='owner_epoch':obj,off=f.opool,48;value=f.epoch+1
  else:raise AssertionError(which)
  old=Q.from_address(C.addressof(obj)+off).value;f.put64(obj,off,value)
  try:
   got=f.resolve(m);kind=f.ctx.kind
   check(not got and kind in(7,20) and f.fields(m)==before and bytes(f.owner_roots)==roots,'strict metadata domain '+which)
  finally:f.put64(obj,off,old)
  return dict(domain_rejected=which,Context_kind=kind,all8192_roots_unchanged=True)
 for which in('heap_cell','owner_JCLS','owner_RTYP','NMTH_pointer','owner_epoch'):
  case('reject_cross_domain_'+which,lambda f,w=which:domain(f,w))
 def source(f,which):
  m=f.member();before=f.fields(m)
  if which=='signature_gap':f.put32_at(C.addressof(f.ctor_rows)+160,36,1)
  elif which=='static':f.put32_at(C.addressof(f.ctor_rows)+160,8,0xa)
  elif which=='slot':f.put32_at(C.addressof(f.ctor_rows)+160,4,2)
  elif which=='range':f.ctor_ranges[111959*4]=4;f.ctor_ranges[111959*4+1]=1
  elif which=='CS':f.method_facts[536735]=2
  elif which=='holder':f.put32_at(C.addressof(f.ctor_rows)+160,0,111960)
  check(not f.resolve(m) and f.ctx.kind==20 and f.fields(m)==before,'source constructor identity rejected '+which)
 for which in('signature_gap','static','slot','range','CS','holder'):
  case('reject_source_'+which,lambda f,w=which:source(f,w))
 def view_flags(f):
  m=f.member();check(f.resolve(m)==m,'prepare native record');f.view(m,0x08020003);before=f.fields(m)
  check(not f.resolve(m) and f.ctx.kind==20 and f.fields(m)==before,'view flags may not forge original modifiers')
 case('existing_REF8_view_other_flag_bits_strict',view_flags)
 def callback(f):
  m=f.member();before=f.fields(m);U.in_dll(f.dll,'fixture_callback_failure').value=32
  check(not f.resolve(m) and f.ctx.kind==32 and f.fields(m)==before,'real Class.ensure pending propagates')
  check(not any(f.owner_roots),'no root after callback failure')
 case('RMN_initializer_pending32_finally_no_publication',callback)
 def oom(f):
  m=f.member();before=f.fields(m);fn(f.dll,'fixture640_exhaust',None,Ptr)(C.byref(f.ctx))
  check(f.ctx.kind!=0,'real allocator exhaustion');f.clear()
  check(not f.resolve(m) and f.ctx.kind!=0 and f.fields(m)==before,'real RMN allocation OOM')
  check(not any(f.owner_roots),'OOM root bank released')
  return dict(real_heap_exhaustion=True,Context_kind=f.ctx.kind)
 case('real_heap_OOM_after_RMN_ensure_releases_inputs',oom)
 def close(f):
  m=f.member();U.in_dll(f.dll,'fixture640_close_inside').value=1
  check(f.resolve(m)==m and not f.ctx.kind,'existing admitted request completes while closing')
  check(U.in_dll(f.dll,'fixture640_close_status').value==2,'real owner.close busy while lease held')
  return dict(owner_close_busy_during_callback=True)
 case('owner_close_busy_during_RMN_callback_then_final_close',close)
 def os_threads(f):
  members=[[f.member()for _ in range(8)]for __ in range(4)];barrier=threading.Barrier(4);observed=[];errors=[]
  def worker(index):
   try:
    ctx=F.F.T.B.Context();barrier.wait(5)
    out=[f.resolve(m,ctx=ctx)for m in members[index]]
    observed.append((index,ctx.kind,out))
   except BaseException as e:errors.append(repr(e))
  workers=[threading.Thread(target=worker,args=(i,))for i in range(4)]
  for t in workers:t.start()
  for t in workers:t.join(10)
  check(not errors and all(not t.is_alive()for t in workers) and len(observed)==4,'four actual OS threads '+str(errors))
  check(all(kind==0 and values==members[i]for i,kind,values in observed),'all threads same successful identity')
  rmns={f.fields(m)['method']for group in members for m in group}
  check(len(rmns)==1 and U.from_address(C.addressof(f.owner)+76).value==1,'single canonical record across OS threads')
  return dict(OS_threads=4,concurrent_requests=32,canonical_RMN_count=1)
 case('four_OS_threads_share_canonical_constructor_RMN',os_threads)
 return results


def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb') as stream: sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))

def checked(ref):
    check(isinstance(ref,dict) and set(ref)=={'path','digest'} and
          set(ref['digest'])=={'size','sha256'} and artifact(ref['path'])==ref,
          'Changed direct artifact: '+str(ref))
    return Path(ref['path'])

def save(path,value):
    with Path(path).open('x',encoding='utf8',newline='\n') as stream:
        json.dump(value,stream,indent=2);stream.write('\n')
    return artifact(path)

def validate_inputs(args):
    candidate=json.loads(args.production_candidate.read_text(encoding='utf8'))
    proof=json.loads(args.production_verification.read_text(encoding='utf8'))
    candidate_ref,proof_ref=artifact(args.production_candidate),artifact(args.production_verification)
    check(proof['verified'] and proof['candidate']==candidate_ref,'Production candidate/verification join')
    units=[u for u in candidate['units'] if u['role']=='mhn-constructor-resolve-service']
    check(len(units)==1,'Exactly one symbolic constructor resolve unit required')
    unit=units[0]
    check(set(unit['exports'])=={'boom_mhn_constructor_resolve_external','boom_mhn_constructor_resolve_pool'},
          'Production resolve/readonly pool exports differ')
    refs=[candidate_ref,proof_ref,artifact(args.fixture_verification),artifact(__file__),artifact(F.__file__),
          artifact(ROOT/'tests/method_handle_constructor_native.py'),artifact(FIXTURE_ASSEMBLY_PATH)]
    for key in ('assembly','object','canonical_assembly','canonical_object'):
        checked(unit[key]);refs.append(unit[key])
    fixture=json.loads(args.fixture_verification.read_text(encoding='utf8'))
    check(fixture['verified'] and fixture['production_candidate']==candidate_ref and
          fixture['production_verification']==proof_ref and fixture['production_object']==unit['object'],
          'Fixture must use this exact frozen production object')
    check(fixture['complete_fixture_COFF_equal'] and fixture['complete_PE_byte_equal'],
          'Complete fixture COFF/PE verification required')
    for key in ('actual_image','canonical_image','actual_runtime'):
        checked(fixture[key]);refs.append(fixture[key])
    for obj in fixture['fixture_objects']:
        path=checked(obj);refs.append(obj)
        assembly=path.with_suffix('.asm')
        check(assembly.read_bytes()==FIXTURE_ASSEMBLY_PATH.read_bytes(),
              'Formal fixture ASM must exactly replay the native-tested fixture object source')
        refs.append(artifact(assembly))
    eq_path=checked(fixture['VMInfo_code_equivalence']);refs.append(fixture['VMInfo_code_equivalence'])
    eq=json.loads(eq_path.read_text(encoding='utf8'))
    check(eq['verified'] and eq['complete_executable_bytes_and_unwind_equal'] and
          eq['all_executable_relocations_equal_after_exact_pool_binding'] and
          eq['production_readonly_metadata_replaced_by_explicit_fixture_metadata'],
          'Existing VMInfo fixture/production executable equivalence and ROM scope required')
    for key in ('production','production_object','fixture_object'):
        checked(eq[key]);refs.append(eq[key])
    # The assembly used by the caller is immutable; validate actual linked
    # .obj/.lib inputs directly, not changing historical source-model trees.
    command_path=Path(fixture['actual_image']['path']).with_name('link-command.json')
    refs.append(artifact(command_path))
    command=json.loads(command_path.read_text(encoding='utf8'))
    for value in command:
        if not value.startswith('/') and Path(value).suffix.lower() in ('.obj','.lib','.exe'):
            refs.append(artifact(value))
    receipts=[]
    for path in args.native_receipt:
        receipt=json.loads(path.read_text(encoding='utf8'));refs.append(artifact(path))
        check(receipt['verified'] and receipt['production_candidate']==candidate_ref and
              receipt['production_verification']==proof_ref and receipt['production_object']==unit['object'] and
              receipt['fixture_verification']==artifact(args.fixture_verification),
              'Native receipt/production/fixture join differs')
        check(receipt['all_owners_heaps_closed'] and receipt['inputs_before_after_equal'] and
              all(c['passed'] and c['all_owners_heaps_closed'] for c in receipt['cases']) and
              receipt['groups']==len(receipt['cases']) and
              receipt['requests']==sum(c['requests'] for c in receipt['cases']),
              'Closed native cases/counts/input identity required')
        for ref in receipt['inputs']:
            checked(ref);refs.append(ref)
        receipts.append(receipt)
    # Historical receipt references bind JSON only. In particular this does
    # not rerun old SourceV, require current sources to equal older versions,
    # or represent fixture metadata as the old production readonly directory.
    unique={str(ref['path']):ref for ref in refs}
    return fixture,unit,list(unique.values()),receipts

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('production-candidate','production-verification','fixture-verification','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--native-receipt',type=Path,action='append',default=[])
    parser.add_argument('--validate-inputs-only',action='store_true')
    args=parser.parse_args();output=args.output.resolve()
    check(not output.exists() and any(output.is_relative_to(ROOT/n) for n in ('.boom','target','dist')),
          'Fresh ignored project output required')
    fixture,unit,inputs,receipts=validate_inputs(args)
    output.mkdir(parents=True)
    observed=[]
    if not args.validate_inputs_only:
        runtime=output/'boom-runtime.dll';shutil.copyfile(fixture['actual_runtime']['path'],runtime)
        with os.add_dll_directory(str(output)):
            rt=C.WinDLL(str(runtime));counter=0
            def make(name=None):
                nonlocal counter
                path=output/('case-'+str(counter)+'.dll');counter+=1
                shutil.copyfile(fixture['actual_image']['path'],path)
                return Fixture(rt,C.WinDLL(str(path)))
            observed=run_smoke_cases(rt,make)+run_cases(rt,make)
    check(inputs==[artifact(r['path']) for r in inputs],'Direct input changed during validation')
    result=dict(verified=True,scope='Direct component inputs and exact long-term fixture source; controlled native VM protocol',
        production_candidate=artifact(args.production_candidate),production_verification=artifact(args.production_verification),
        production_object=unit['object'],fixture_verification=artifact(args.fixture_verification),
        native_execution_this_run=not args.validate_inputs_only,inputs=inputs,inputs_before_after_equal=True,
        validated_prior_native_groups=sum(r['groups'] for r in receipts),
        validated_prior_native_requests=sum(r['requests'] for r in receipts),
        groups=len(observed),requests=sum(c['requests'] for c in observed),cases=observed,
        all_owners_heaps_closed=all(c['all_owners_heaps_closed'] for c in observed),
        VMInfo_original_ROM_executed=False,original_Java_constructor_or_SAM_executed=False,whole_game_verified=False)
    proof=save(output/'verification.json',result)
    print(json.dumps(dict(verification=proof)),flush=True)

if __name__=='__main__':main()
