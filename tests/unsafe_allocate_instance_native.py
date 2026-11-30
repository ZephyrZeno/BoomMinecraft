"""Unsafe.allocateInstance normal-layout native component regression.

This uses the installed normal Class/MHRO fixture. No Python-managed Java field
writes, no constructor for the allocated target, no whole VM acceptance.
Class initialization, Class.getName and exception constructor callbacks are
controlled ASM; original Java bodies and exception message fidelity are not
claimed. The explicit production and fixture proofs must name the actual DLL.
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
  if (directory/'tests/method_handle_constructor_native.py').is_file()and (directory/'native').is_dir():
   return directory
 raise RuntimeError('Installed normal Class/MHRO fixture/project root not found')
ROOT=installed_root()
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
B=load('formal_allocate_normal_Class_fixture',ROOT/'tests/method_handle_constructor_native.py')
P,Q,U,fn,check=B.P,B.Q,B.U,B.fn,B.check
F=B
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'unsafe_allocate_instance.asm'

class Fixture(B.Fixture):
 @staticmethod
 def put64_at(address,offset,value):
  Q.from_address(address+offset).value=value

 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  self.state=(C.c_ubyte*256).in_dll(dll,'fixture_allocate_state')
  self.allocation_pool=(C.c_ubyte*192).in_dll(dll,'boom_unsafe_allocate_instance_pool')
  self.target_layout=(C.c_ubyte*24).in_dll(dll,'fixture_allocate_target_layout')
  self.iex_layout=(C.c_ubyte*24).in_dll(dll,'fixture_allocate_IEX_layout')
  self.iae_layout=(C.c_ubyte*24).in_dll(dll,'fixture_allocate_IAE_layout')
  self.put64(self.state,32,self.heap);self.put64(self.state,40,C.addressof(self.property_pool))
  self.types={4:(1,2),5:(1,2),6:(2,2),7:(3,2),20:(0,0),4555:(1,11),4545:(1,11)}
  for ident,(kind,parent)in self.types.items():
   t=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,kind,0,C.addressof(self.type_by_id[parent])if parent else 0,0,0,0))
   ancestry=[11,2]if parent==11 else[2]if parent else[]
   if ancestry:
    values=self.buffer(b''.join(struct.pack('<Q',C.addressof(self.type_by_id[i]))for i in ancestry))
    self.put64(t,24,C.addressof(values));self.put32(t,32,len(ancestry))
   self.type_by_id[ident]=t;self.put64_at(C.addressof(self.records)+ident*48,0,C.addressof(t))
  count=U.from_address(C.addressof(self.rmap)+8).value;at=Q.from_address(C.addressof(self.rmap)+16).value
  raw=C.string_at(at,count*40)
  for ident,layout,size,refs in ((4,self.target_layout,28,2),(4555,self.iex_layout,44,5),(4545,self.iae_layout,44,5)):
   raw+=struct.pack('<QQIIQII',C.addressof(layout),C.addressof(self.type_by_id[ident]),ident,0,size,refs,0)
  self.all_rows=self.buffer(raw);self.index_slots_all=(Q*128)();self.keep.append(self.index_slots_all)
  self.put32(self.rmap,8,count+3);self.put64(self.rmap,16,C.addressof(self.all_rows));self.put64(self.rmap,32,C.addressof(self.index_slots_all));self.put32(self.rmap,40,127);self.put32(self.rmap,44,0)
  check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'actual RTYP2 index for source LOUT fixture')
  # A reference-array canonical Class requires its actual component ID in Row48.D8.
  self.put32_at(C.addressof(self.records)+7*48,8,2)
  self.dense=(Q*self.cap)();self.keep.append(self.dense)
  for ordinal in range(count+3):
   row=C.addressof(self.all_rows)+ordinal*40
   if U.from_address(row+20).value==0:self.dense[U.from_address(row+16).value]=row
  self.flags=(U*(self.cap*4))();self.keep.append(self.flags)
  for ident in self.type_by_id:
   self.flags[ident*4]=0x400 if ident==5 else 0x200 if ident==6 else 1
   self.flags[ident*4+2]=1
  self.jcfg=self.buffer(struct.pack('<4I2Q',0x4a434647,1,self.cap,16,C.addressof(self.jcls),C.addressof(self.flags)))
  self.initmap=(Q*(self.cap*2))();self.keep.append(self.initmap)
  callback=C.cast(fn(dll,'fixture_allocate_initialize',Q,P),P).value
  self.descriptors={}
  for ident,entry in ((4,callback),(5,callback),(6,callback),(4555,0),(4545,0)):
   cause=(Q*1)();self.keep.append(cause)
   desc=self.buffer(struct.pack('<4IQ2I4Q',0x434c4153,2,0,0,entry,ident,0,0,0,0,C.addressof(cause)))
   self.descriptors[ident]=desc;self.initmap[ident*2]=C.addressof(desc)
  self.unsafe=self.other
  for offset,value in ((0,0x50494155),(4,1),(8,192),(12,self.cap),(168,3),(172,1),(176,4555),(180,4545),(184,1)):
   self.put32(self.allocation_pool,offset,value)
  pointers={16:C.addressof(self.cell),24:C.addressof(self.rmap),32:C.addressof(self.jcls),40:C.addressof(self.jcfg),
   48:C.addressof(self.initmap),56:C.addressof(self.dense),64:C.addressof(self.other_layout),72:C.addressof(self.owner),
   80:C.addressof(self.descriptors[4555]),88:C.addressof(self.iex_layout),
   96:C.cast(fn(dll,'fixture_allocate_IEX_noarg',Q,P,P),P).value,
   104:C.cast(fn(dll,'fixture_allocate_IEX_string',Q,P,P),P).value,
   112:C.addressof(self.descriptors[4545]),120:C.addressof(self.iae_layout),
   128:C.cast(fn(dll,'fixture_allocate_IAE_string',Q,P,P),P).value,
   136:C.cast(fn(dll,'fixture_allocate_get_name',Q,P,P),P).value,144:C.addressof(self.type_by_id[11]),
   152:self.epoch,160:0x33445566778899aa}
  for offset,value in pointers.items():self.put64(self.allocation_pool,offset,value)

 def mirror(self,ident):
  value=fn(self.rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),ident)
  check(value and not self.ctx.kind,'actual normal canonical Class mirror')
  return value

 def invoke(self,clazz,*,unsafe=None,ctx=None,op=0,pool=None):
  values=(Q*2)(self.unsafe if unsafe is None else unsafe,clazz)
  return fn(self.dll,'boom_unsafe_allocate_instance_service',P,P,P,P,U)(
   C.byref(ctx or self.ctx),values,pool or C.addressof(self.allocation_pool),op)

 def type_id(self,oop):
  ctx=type(self.ctx)()
  row=fn(self.rt,'boom_runtime_row',P,P,P,P)(oop,C.addressof(self.rmap),C.byref(ctx))
  check(row and not ctx.kind,'normal object belongs to actual runtime row')
  return U.from_address(row+16).value

 def no_leaks(self):
  check(U.from_address(C.addressof(self.owner)+72).value==0,'allocation owner lease released')
  check(U.from_address(C.addressof(self.owner)+80).value==0,'allocation both temporary Scratch32 released')
  check(not any(self.owner_roots),'all8192 original root cells unchanged empty')

def run_boundary_cases(rt,make_fixture):
 results=[]
 def case(name,body):
  f=make_fixture(name);extra=body(f)or{}
  f.no_leaks();f.ctx.kind=0;f.ctx.pending=0;f.close()
  results.append(dict(case=name,verified=True,**extra))
 def state(f,offset):return U.from_address(C.addressof(f.state)+offset).value
 def setup(f,ident=4,mode=0):
  clazz=f.mirror(ident);f.put32(f.state,24,mode);f.put64(f.state,120,f.unsafe);f.put64(f.state,128,clazz)
  f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=121,122,3,0
  return clazz
 def typed_error(f,ident,expected,mode=0):
  clazz=setup(f,ident,mode);origin=(f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque)
  check(not f.invoke(clazz) and f.ctx.kind==16 and f.ctx.pending and f.type_id(f.ctx.pending)==expected,'typed normal allocation error')
  check((f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque)==origin,'exception source invocation origin preserved')
  check(state(f,0)==0 and state(f,4)==0,'bad classes rejected before initialization or target constructor')
  if ident==20:
   check(state(f,8)==0 and state(f,12)==1 and state(f,16)==0 and state(f,20)==0,'primitive uses noarg IEX, no name call')
  else:
   check(state(f,8)==1 and state(f,12)==0 and state(f,16 if expected==4555 else 20)==1,'named original ctor signature route')
   message=Q.from_address(f.ctx.pending+8).value
   check(message and message==Q.from_address(C.addressof(f.state)+56).value,'ASM initialized exception message from actual normal String')
  return dict(requests=1,normal_exception_type=expected,source_origin_preserved=True,
   Java_ctor_and_name_are_controlled_callbacks=True,array_message_fidelity_claimed=False)
 for name,ident,expected in [('primitive',20,4555),('abstract',5,4555),('interface',6,4555),('array',7,4555),('java_lang_Class',1,4545)]:
  case(name+'_typed_error_before_initialization',lambda f,i=ident,e=expected:typed_error(f,i,e))

 def initializer_gc(f):
  clazz=setup(f,4,1)
  value=f.invoke(clazz)
  check(value and not f.ctx.kind and f.type_id(value)==4 and C.string_at(value,28)==bytes(28),'normal source layout after initializer collection')
  check(state(f,100)==1 and state(f,104)==1 and state(f,116)==1,'Unsafe and actual Class rooted during Java initializer')
  check(state(f,0)==1 and state(f,4)==0,'only normal class initializer called')
  return dict(requests=1,real_initializer_GC=True,Unsafe_and_Class_retained=True)
 case('initializer_real_GC_keeps_Unsafe_and_Class',initializer_gc)

 def error_gc(f,mode):
  result=typed_error(f,5,4555,mode)
  check(state(f,100)==1 and state(f,104)==1 and state(f,116)==1,'primary root pair spans name/constructor callbacks')
  if mode==5:check(state(f,108)==1 and state(f,112)==1,'secondary root pair retains error and actual message through constructor GC')
  result.update(real_callback_GC=True,stage='Class.getName'if mode==4 else'Exception(String)',native_capture_data_not_a_root=True)
  return result
 case('Class_getName_callback_GC_primary_root_pair',lambda f:error_gc(f,4))
 case('Exception_ctor_callback_GC_both_root_pairs',lambda f:error_gc(f,5))

 def incoming(f):
  clazz=setup(f)
  for kind,pending in ((16,f.other),(0,f.other),(12,0)):
   f.ctx.kind,f.ctx.pending=kind,pending;f.ctx.opaque=0x123456789abcdef0;expected=bytes(f.ctx)
   check(not f.invoke(clazz)and bytes(f.ctx)==expected,'incoming complete Context32 guard')
   check(state(f,0)==0 and state(f,8)==0,'incoming error causes no Java callback')
  return dict(requests=3,all_Context32_bytes_preserved=True)
 case('incoming_pending_and_opaque_Context32',incoming)

 def pending_initializer(f):
  clazz=setup(f)
  throwable=fn(rt,'boom_object_new',P,P,P,P)(f.heap,C.addressof(f.iex_layout),C.byref(f.ctx))
  pending=struct.pack('<4I2Q',16,301,302,4,throwable,0x1122334455667788)
  C.memmove(C.addressof(f.state)+160,pending,32);f.put32(f.state,24,2)
  f.initmap[4*2]=0;f.initmap[4*2+1]=C.cast(fn(f.dll,'fixture_allocate_initialize',Q,P),P).value
  check(not f.invoke(clazz)and bytes(f.ctx)==pending,'existing pending initializer callback preserves complete Context32')
  check(state(f,0)==1 and state(f,4)==0,'only pending initializer callback runs')
  return dict(requests=1,genuine_InitMap_pending_callback_protocol=True,no_target_allocation_or_ctor=True)
 case('existing_InitMap_pending_initializer_preserves_context',pending_initializer)

 def initializer_error(f):
  clazz=setup(f,4,3);tail=bytes(f.ctx)[4:]
  check(not f.invoke(clazz)and f.ctx.kind==20 and bytes(f.ctx)[4:]==tail,'normal Class initializer builtin error preserved')
  check(U.from_address(C.addressof(f.descriptors[4])+8).value==3 and state(f,4)==0,'Class failed state, no constructor')
  return dict(requests=1,normal_Class_ensure_failure=True)
 case('normal_Class_initializer_error_finally',initializer_error)

 def ctor_pending(f):
  clazz=setup(f,5,6)
  throwable=fn(rt,'boom_object_new',P,P,P,P)(f.heap,C.addressof(f.iex_layout),C.byref(f.ctx))
  pending=struct.pack('<4I2Q',16,401,402,5,throwable,0x8877665544332211)
  C.memmove(C.addressof(f.state)+160,pending,32)
  check(not f.invoke(clazz)and bytes(f.ctx)==pending,'exception constructor pending preserved instead of replacement throw')
  check(state(f,16)==1 and state(f,0)==0,'exception constructor callback only')
  return dict(requests=1,constructor_pending_Context32_exact=True)
 case('exception_constructor_pending_finally',ctor_pending)

 def domain(f,which):
  clazz=setup(f)
  if which=='epoch':f.put64(f.allocation_pool,152,f.epoch^1)
  else:
   jcls=f.buffer(bytes(f.jcls));cfg=f.buffer(bytes(f.jcfg));f.put64(cfg,16,C.addressof(jcls))
   f.put64(f.allocation_pool,32,C.addressof(jcls));f.put64(f.allocation_pool,40,C.addressof(cfg))
   if which=='heapcell':
    cell=(Q*1)(f.heap);f.keep.append(cell);f.put64(jcls,48,C.addressof(cell));f.put64(f.allocation_pool,16,C.addressof(cell))
   elif which=='RTYP':
    rowmap=f.buffer(bytes(f.rmap));f.put64(jcls,40,C.addressof(rowmap));f.put64(f.allocation_pool,24,C.addressof(rowmap))
  check(not f.invoke(clazz)and f.ctx.kind==7,'foreign owner/heap/epoch/Class metadata domain rejected '+which)
  check(state(f,0)==0 and not any(f.owner_roots),'foreign domain did not initialize or publish scratch oop')
  return dict(requests=1,foreign_domain=which,expected_kind=7)
 for kind in ('heapcell','epoch','JCLS','RTYP'):
  case('owner_domain_'+kind+'_mismatch_rejected',lambda f,k=kind:domain(f,k))

 def row_error(f,which):
  clazz=setup(f);row=f.dense[4]
  if which=='copy':copy=f.buffer(C.string_at(row,40));f.dense[4]=C.addressof(copy)
  elif which=='alignment':f.dense[4]=row+1
  elif which=='wrongid':f.dense[4]=f.dense[1]
  elif which=='TYPE':Q.from_address(row+8).value=C.addressof(f.type_by_id[2])
  elif which=='shift':U.from_address(row+36).value=1
  elif which=='payload':Q.from_address(row+24).value=29
  check(not f.invoke(clazz)and f.ctx.kind==7,'actual span/type/LOUT guard '+which)
  check(state(f,0)==0,'invalid physical row rejected before initialization')
  return dict(requests=1,physical_guard=which,expected_kind=7)
 for kind in ('copy','alignment','wrongid','TYPE','shift','payload'):
  case('actual_Row40_'+kind+'_rejected',lambda f,k=kind:row_error(f,k))

 def unsupported(f,which):
  clazz=setup(f)
  if which=='JCFG':f.flags[4*4+2]=0
  elif which=='LOUT':f.dense[4]=0
  else:f.initmap[4*2]=0
  check(not f.invoke(clazz)and f.ctx.kind==20 and state(f,0)==0,'unprovided layout/Class/init never fabricated')
  return dict(requests=1,unprovided=which,expected_kind=20)
 for kind in ('JCFG','LOUT','initializer'):
  case('unprovided_'+kind+'_explicitly_unsupported',lambda f,k=kind:unsupported(f,k))

 def invalid_inputs(f):
  clazz=setup(f)
  for unsafe,klass,kind in ((0,clazz,4),(f.unsafe,0,4),(f.unsafe,f.other,7)):
   check(not f.invoke(klass,unsafe=unsafe)and f.ctx.kind==kind,'VM entry receiver/Class guard')
   f.ctx.kind=0;f.ctx.pending=0
  bogus=fn(rt,'boom_object_new',P,P,P,P)(f.heap,C.addressof(f.class_layout),C.byref(f.ctx))
  check(not f.invoke(bogus)and f.ctx.kind==7,'normal but noncanonical Class object rejected')
  check(state(f,0)==0,'bad identity never initializes')
  return dict(requests=4,null_Class_is_only_defensive_VM_boundary=True)
 case('null_wrong_and_noncanonical_Class_inputs',invalid_inputs)

 def oom(f):
  clazz=setup(f);new=fn(rt,'boom_object_new',P,P,P,P);count=0
  while new(f.heap,C.addressof(f.rmn_layout),C.byref(f.ctx)):
   count+=1;check(count<100000,'bounded real heap exhaustion')
  check(f.ctx.kind==3,'actual heap OOM state');f.ctx.kind=0;f.ctx.pending=0
  check(not f.invoke(clazz)and f.ctx.kind==3 and state(f,0)==1 and state(f,4)==0,'ensure then real allocation OOM, no constructor')
  return dict(requests=1,real_heap_OOM=True,preparatory_allocations=count)
 case('normal_allocation_real_OOM_finally',oom)

 def parallel(f):
  clazz=setup(f);barrier=threading.Barrier(4);errors=[];seen=[];objects=[];lock=threading.Lock()
  def worker(index):
   try:
    ctx=type(f.ctx)();ctx.pc,ctx.method,ctx.depth,ctx.opaque=501+index,601+index,2,0x11220000+index
    expected=bytes(ctx);made=[];barrier.wait(timeout=10)
    for _ in range(16):
     value=f.invoke(clazz,ctx=ctx)
     check(value and bytes(ctx)==expected and C.string_at(value,28)==bytes(28),'parallel allocation fresh/zero/fullContext')
     made.append(value)
    with lock:objects.extend(made);seen.append(threading.get_native_id())
   except BaseException as error:
    with lock:errors.append(repr(error))
  threads=[threading.Thread(target=worker,args=(i,))for i in range(4)]
  for t in threads:t.start()
  for t in threads:t.join(15)
  check(not errors and not any(t.is_alive()for t in threads)and len(set(seen))==4,'four actual OS workers done '+repr(errors))
  check(len(objects)==64 and len(set(objects))==64 and state(f,0)==1 and state(f,4)==0,'64 fresh objects and one Class initialization, no ctor')
  return dict(requests=64,OS_thread_ids=seen,fresh_zero_objects=64,normal_Class_initializations=1)
 case('four_OS_threads_fresh_zero_objects_and_one_initializer',parallel)
 return results

def run_smoke(rt,make_fixture):
 f=make_fixture('normal_source_layout_allocation_early_smoke')
 clazz=f.mirror(4);before_count=F.Q.from_address(f.heap+56).value
 f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=81,82,3,0x123456789abcdef0
 context=bytes(f.ctx);a=f.invoke(clazz);b=f.invoke(clazz)
 observation=dict(first=a,second=b,Context=bytes(f.ctx).hex(),init_calls=F.U.from_address(C.addressof(f.state)).value,
  ctor_trap_calls=F.U.from_address(C.addressof(f.state)+4).value,
  init_heap_count=F.Q.from_address(C.addressof(f.state)+136).value,before_heap_count=before_count,
  after_heap_count=F.Q.from_address(f.heap+56).value,payloads=[C.string_at(x,28).hex()if x else None for x in(a,b)])
 F.check(a and b and a!=b and bytes(f.ctx)==context,'fresh ordinary source-layout allocation and exact full Context32')
 F.check(f.type_id(a)==4 and f.type_id(b)==4,'actual normal target4 runtime identity')
 F.check(all(C.string_at(x,28)==bytes(28)for x in(a,b)),'two references and scalar fields all zero')
 F.check(observation['init_calls']==1 and observation['ctor_trap_calls']==0,'real normal Class ensure once, target constructor never called')
 F.check(observation['init_heap_count']==before_count and observation['after_heap_count']==before_count+2,'initialization precedes both target allocations')
 f.no_leaks();f.close()
 return [dict(case='normal_source_layout_allocation_early_smoke',verified=True,requests=2,observation=observation)]


def run_cases(rt,make_fixture):
 return run_smoke(rt,make_fixture)+run_boundary_cases(rt,make_fixture)

def artifact(path):
 p=Path(path).resolve(strict=True)
 with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))
def save(path,data):
 with Path(path).open('x',encoding='utf8',newline='\n')as f:json.dump(data,f,indent=2);f.write('\n')
 return artifact(path)
def checked(ref):
 check(artifact(ref['path'])==ref,'Direct input identity: '+ref['path'])
 return ref

def validate_inputs(args):
 """Current directly consumed code and data only, not historical SourceV replay."""
 candidate_ref=artifact(args.production_candidate);proof_ref=artifact(args.production_verification)
 candidate=json.loads(args.production_candidate.read_bytes());proof=json.loads(args.production_verification.read_bytes())
 fixture=json.loads(args.fixture_verification.read_bytes())
 check(proof['verified']and proof['candidate']==candidate_ref,'Exact allocation component proof/candidate')
 check(len(candidate['units'])==1,'One allocation service production unit')
 unit=candidate['units'][0]
 check(unit['role']=='unsafe-allocate-instance-service','Allocation service role')
 check(candidate['actual_replacements']==[]and candidate['additional_objects']==[unit['object']],
  'This code component must not disguise other replacements')
 check(proof['units']==candidate['units']and proof['complete_COFF_equal']is True and proof['actual_canonical_source_byte_equal']is True,
  'Production complete unit/COFF/source comparison')
 check(fixture['verified']and fixture['complete_fixture_COFF_equal']and fixture['complete_PE_byte_equal'],
  'Actual/canonical complete fixture object/PE comparison')
 check(fixture['production_candidate']==candidate_ref and fixture['production_verification']==proof_ref and fixture['unit']==unit,
  'Fixture actual production code binding')
 direct=[artifact(path)for path in (__file__,B.__file__,B.T.__file__,args.production_candidate,args.production_verification,
  args.fixture_verification,FIXTURE_ASSEMBLY)]
 direct += [checked(unit[key])for key in ('assembly','object','canonical_assembly','canonical_object')]
 direct += [checked(fixture[key])for key in ('actual_image','canonical_image','runtime','fixture_source')]
 direct += [checked(ref)for ref in fixture['fixture_objects']]
 check(fixture['actual_image']['digest']==fixture['canonical_image']['digest'],'Current DLL bytes exact')
 check(Path(fixture['fixture_source']['path']).read_bytes()==FIXTURE_ASSEMBLY.read_bytes(),'Current fixture ASM exact compiled source')
 recorded={str(Path(ref['path']).resolve()).casefold():ref for ref in fixture['inputs']}
 for label in ('actual','canonical'):
  path=args.fixture_verification.parent/label/'link-command.json';direct.append(artifact(path));command=json.loads(path.read_bytes())
  key='object'if label=='actual'else'canonical_object'
  check(command.count(unit[key]['path'])==1,'Exactly one allocation code object in fixture link')
  for value in command:
   if value.lower().endswith(('.obj','.lib','.exe')):
    identity=str(Path(value).resolve()).casefold()
    check(identity in recorded,'Direct object/library/tool receipt required')
    direct.append(checked(recorded[identity]))
 prior=[]
 for path in args.prior_native_verification:
  native=json.loads(path.read_bytes())
  check(native['verified']and native['all_owners_heaps_closed']and native['inputs_before_after_equal'],
   'Prior actual native cleanup/input-after evidence')
  check(any(ref==fixture['actual_image']for ref in native['inputs']),'Prior native evidence uses this exact DLL')
  if 'production_object'in native:check(native['production_object']==unit['object'],'Prior native production object identity')
  prior.append(artifact(path))
 direct+=prior
 direct=list({str(Path(ref['path']).resolve()).casefold():ref for ref in direct}.values())
 return fixture,direct,prior

def main(args):
 out=args.output.resolve();out.mkdir();direct=[];last=[];start=time.monotonic()
 try:
  fixture,direct,prior=validate_inputs(args)
  if args.validate_inputs_only:
   check(all(artifact(ref['path'])==ref for ref in direct),'Current direct inputs after validation')
   print(json.dumps(save(out/'input-validation.json',dict(verified=True,native_tests_executed=False,
    scope='Direct source/ASM/COFF/DLL inputs only',sealed_prior_native_evidence=prior,
    historical_SourceV_and_whole_VM_not_replayed=True,inputs=direct,inputs_before_after_equal=True))),flush=True)
   return
  save(out/'owned-job.json',dict(pid=os.getpid(),recommended_external_owned_timeout_seconds=90))
  with os.add_dll_directory(str(Path(fixture['runtime']['path']).parent)):
   rt=C.WinDLL(fixture['runtime']['path'])
   def make_fixture(name):
    directory=out/name;directory.mkdir();image=directory/'allocate-instance.dll'
    shutil.copyfile(fixture['actual_image']['path'],image)
    f=Fixture(rt,C.WinDLL(str(image)));last[:]=[f,name];return f
   cases=run_cases(rt,make_fixture)
  check(all(artifact(ref['path'])==ref for ref in direct),'Input bytes before/after native')
  print(json.dumps(save(out/'verification.json',dict(verified=True,case_count=len(cases),requests=sum(case['requests']for case in cases),
   cases=cases,production_object=fixture['unit']['object'],all_owners_heaps_closed=True,inputs=direct,inputs_before_after_equal=True,
   original_Java_initializers_getName_and_exception_ctors_not_executed=True,
   array_name_and_exception_message_fidelity_not_claimed=True,whole_VM_or_game_startup_acceptance=False,
   elapsed_seconds=time.monotonic()-start))),flush=True)
 except BaseException as error:
  observation={}
  if last:
   f,name=last;observation=dict(case=name,Context=bytes(f.ctx).hex(),owner=bytes(f.owner).hex())
  save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),observation=observation,inputs=direct))
  raise
if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--production-candidate',type=Path,required=True)
 parser.add_argument('--production-verification',type=Path,required=True)
 parser.add_argument('--fixture-verification',type=Path,required=True)
 parser.add_argument('--prior-native-verification',type=Path,action='append',default=[])
 parser.add_argument('--validate-inputs-only',action='store_true')
 parser.add_argument('--output',type=Path,required=True)
 main(parser.parse_args())
