"""True invoke reference frontend, real normal heap, controlled ASM callbacks.

The original asType/MethodType Java bodies and the complete LF graph are not
executed here. Explicit production and complete fixture receipts are required.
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
  if (directory/'tests/method_handle_invoke_exact_native.py').is_file()and(directory/'native').is_dir():return directory
 raise RuntimeError('Installed normal MethodHandle fixture root not found')
ROOT=installed_root()
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('adapt_normal_exact_fixture',ROOT/'tests/method_handle_invoke_exact_native.py')
P,Q,U,fn,check=F.P,F.Q,F.U,F.fn,F.check
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'method_handle_invoke_adapt.asm'

class Fixture(F.WMTFixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  self.apool=(C.c_ubyte*128).in_dll(dll,'boom_mhn_invoke_adapt_pool')
  self.astate=(C.c_ubyte*256).in_dll(dll,'fixture_adapt_state')
  self.as_type=C.cast(fn(dll,'fixture_adapt_as_type',Q,P,P),P).value
  for off,value in ((0,0x4149484d),(4,1),(8,128),(12,8),(40,46754),(44,4941),(48,12),(52,0x11),(88,1)):
   self.put32(self.apool,off,value)
  for off,value in ((16,C.addressof(self.exact_pool)),(24,C.addressof(self.pool)),(32,self.as_type),
      (56,self.epoch),(64,self.namespace_token),(72,C.addressof(self.bspc)),(80,C.addressof(self.mhct))):self.put64(self.apool,off,value)
  self.put64(self.astate,16,self.heap)
  self.put64(self.astate,120,C.addressof(self.rmap))
  self.put64(self.astate,128,C.addressof(self.type_by_id[11]))
  self.method_ranges[4941*2]=46742;self.method_ranges[4941*2+1]=25

 def prepare(self,*args,**kwargs):
  mh=super().prepare(*args,**kwargs)
  rows=[C.string_at(self.target_row,32),struct.pack('<4I2Q',46271,4921,8,1,self.wmt_factory,0),
        struct.pack('<4I2Q',46754,4941,0x11,1,self.as_type,0),struct.pack('<4I2Q',47337,4978,9,1,self.mt_factory,0)]
  self.call_rows=self.buffer(b''.join(rows));self.put64(self.mhct,48,C.addressof(self.call_rows))
  self.put32(self.mhct,12,4);self.put32(self.mhct,72,4)
  return mh

 def request(self,ids=(),result=2):
  args=(U*len(ids))(*ids);self.keep.append(args);address=C.addressof(args)if ids else 0
  request=self.buffer(struct.pack('<6I5Q',0x4e495342,2,64,6,len(ids),result,self.epoch,self.namespace_token,address,len(ids)*4,0))
  signature=self.buffer(bytes(64+len(ids)*4))
  check(fn(self.dll,'boom_mhn_basic_signature_invoke_basic',U,P,P,P,Q)(C.addressof(self.bspc),C.addressof(request),C.addressof(signature),len(signature))==0,'production pure kind6 signature normalization')
  shadow=struct.pack('<8I4Q',0x4953484d,1,64,1,len(ids),result,2,113,address,self.epoch,self.namespace_token,0)
  return self.buffer(struct.pack('<8I4Q',0x5649484d,1,128,3,len(ids),result,2,113,address,self.epoch,self.namespace_token,C.addressof(signature))+shadow)

 def invoke_adapt(self,mh,args=(),*,request=None,ctx=None):
  argv=(Q*(len(args)+1))(mh,*args);before=bytes(argv);s=request if request is not None else self.request()
  result=fn(self.dll,'boom_mhn_invoke_adapt_external',Q,P,P,P,P)(C.byref(ctx or self.ctx),argv,C.addressof(s),C.addressof(self.apool))
  check(bytes(argv)==before,'caller raw argv never rewritten')
  return result

 def counters(self):
  return dict(MT=Q.from_address(C.addressof(self.wstate)).value,
   asType=Q.from_address(C.addressof(self.astate)).value,target=Q.from_address(C.addressof(self.state)).value)

def run_cases(rt,make_fixture,smoke):
 results=[]
 def case(name,body):
  f=make_fixture(name);extra=body(f)or{}
  f.no_leaks();f.ctx.kind=0;f.ctx.pending=0;f.close()
  results.append(dict(case=name,verified=True,**extra));print(json.dumps(dict(case=name,verified=True)),flush=True)
 def fast(f):
  mh=f.prepare();f.put64(f.state,16,f.other)
  f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=75,510938,31,0x1122334455667788
  before=bytes(f.ctx)
  check(f.invoke_adapt(mh)==f.other and bytes(f.ctx)==before,'full exact prototype fast path preserves all Context32')
  check(f.counters()==dict(MT=0,asType=0,target=1),'equal prototype performs no factory or asType')
  check(Q.from_address(C.addressof(f.state)+64).value==mh,'strict LF receives original MH')
  return dict(requests=1,counters=f.counters(),full_prototype_equal=True)
 case('full_exact_zero_args_fast_path',fast)
 def slow(f):
  mh=f.prepare((),3);f.put64(f.state,16,f.other)
  f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=75,510938,4,0x7766554433221100
  before=bytes(f.ctx);req=f.request((),2)
  check(f.invoke_adapt(mh,request=req)==f.other and bytes(f.ctx)==before,'different full reference return invokes asType then strict')
  check(f.counters()==dict(MT=1,asType=1,target=1),'one real MT/controlled asType/ordinary LF call')
  adapted=Q.from_address(C.addressof(f.astate)+40).value
  check(adapted and adapted!=mh and Q.from_address(C.addressof(f.state)+64).value==adapted,'strict receives adapted MH, not original')
  check(f.expected_method_type()['parameters']==[]and f.expected_method_type()['result']==2,'real factory expected MT keeps full caller types')
  return dict(requests=1,counters=f.counters(),reference_return_erasure_did_not_skip_adaptation=True)
 case('full_reference_return_mismatch_adapts_then_strict',slow)
 if smoke:return results
 def arguments(f):
  mh=f.prepare((3,3),2);f.put64(f.state,16,f.other);req=f.request((2,2),2)
  check(f.invoke_adapt(mh,(f.other,f.other),request=req)==f.other and not f.ctx.kind,'all full parameter IDs compared before adaptation')
  check(f.counters()==dict(MT=1,asType=1,target=1),'parameter mismatch is not basic-erased equality')
  check(f.expected_method_type()['parameters']==[2,2],'original parameter ordering')
  return dict(requests=1,counters=f.counters())
 case('full_parameter_reference_mismatch',arguments)
 def arity(f):
  # Controlled asType forms an adapter LF with the same canonical basic arity.
  mh=f.prepare((2,),2);actual=f.method_type((),2)
  replacement=f.object(4941,[(0,actual),(8,f.lf)])
  f.put64(f.state,16,f.other)
  check(f.invoke_adapt(replacement,(f.other,),request=f.request((2,),2))==f.other and not f.ctx.kind,'actual length mismatch selects adaptation before LF')
  check(f.counters()==dict(MT=1,asType=1,target=1),'arity mismatch does not become exact success')
  return dict(requests=1,controlled_asType_protocol_only=True)
 case('parameter_length_mismatch_reaches_asType',arity)
 def gc(f):
  mh=f.prepare((3,),2);f.put64(f.state,16,f.other)
  f.put64(f.wstate,80,f.other);f.put32(f.wstate,16,5)
  f.put64(f.astate,56,f.other);f.put32(f.astate,8,4)
  check(f.invoke_adapt(mh,(f.other,),request=f.request((2,),2))==f.other and not f.ctx.kind,'real GC in both controlled callbacks')
  check(U.from_address(C.addressof(f.wstate)+88).value==1,'caller argument roots before MT callback GC')
  check([U.from_address(C.addressof(f.astate)+off).value for off in (64,68,72)]==[1,1,1],'original MH/expected MT/caller ref survive asType GC')
  check(U.from_address(C.addressof(f.astate)+88).value>=2 and U.from_address(C.addressof(f.astate)+92).value>=4,'real old-owner lease/scratch roots held during callback')
  contains=fn(rt,'boom_heap_contains',U,P,P)
  check(contains(f.heap,mh)==1 and contains(f.heap,f.other)==1,'managed values remain through successful call')
  released=fn(rt,'boom_heap_collect',Q,P,P,U)(f.heap,C.addressof(f.owner_roots),8192)
  check(released!=0xffffffffffffffff and contains(f.heap,mh)==0 and contains(f.heap,f.other)==0,'withdrawn temporary roots permit actual reclaim')
  return dict(requests=1,real_callback_collections=2,withdrawn_roots_reclaim=True)
 case('two_callback_real_GC_and_root_withdrawal',gc)
 def null_and_wrong(f):
  mh=f.prepare((),3);req=f.request((),2)
  for mode,kind in ((1,7),(3,7)):
   f.put32(f.astate,8,mode);f.put64(f.astate,56,f.other)
   check(f.invoke_adapt(mh,request=req)==0 and f.ctx.kind==kind,'invalid asType result refused')
   check(f.counters()['target']==0,'invalid adapted handle never reaches LF')
   f.ctx.kind=0
  return dict(requests=2)
 case('NULL_and_wrong_layout_asType_result',null_and_wrong)
 def pending(f):
  mh=f.prepare((),3);req=f.request((),2)
  desired=struct.pack('<4I2Q',16,501,502,6,f.other,0xfedcba9876543210)
  C.memmove(C.addressof(f.astate)+160,desired,32);f.put32(f.astate,8,2)
  check(f.invoke_adapt(mh,request=req)==0 and bytes(f.ctx)==desired,'asType pending preserves complete Context32 through finally')
  check(f.counters()['target']==0,'pending callback is not retried as exact')
  return dict(requests=1)
 case('asType_pending_exact_Context32',pending)
 def wmt(f):
  mh=f.prepare((),3);f.put32(f.astate,8,5)
  check(f.invoke_adapt(mh,request=f.request((),2))==0 and f.ctx.kind==16 and f.inspect_type(f.ctx.pending)==5094,'asType WMT propagates via real exception_set32')
  check(f.counters()==dict(MT=1,asType=1,target=0),'WMT is not caught or retried')
  return dict(requests=1,normal_WMT_type=5094)
 case('real_WMT_pending_no_retry',wmt)
 def wrong_adapted_type(f):
  mh=f.prepare((),3);f.put32(f.astate,8,7)
  check(f.invoke_adapt(mh,request=f.request((),2))==0 and f.ctx.kind==16 and f.inspect_type(f.ctx.pending)==5094,'strict1 rechecks returned handle full prototype')
  check(f.counters()['asType']==1 and f.counters()['target']==0,'malformed controlled adapter never invokes LF')
  return dict(requests=1,strict_result_revalidated=True)
 case('strict_full_type_recheck_after_asType',wrong_adapted_type)
 def owner_busy(f):
  mh=f.prepare((),3);f.put64(f.state,16,f.other);f.put32(f.astate,8,6)
  check(f.invoke_adapt(mh,request=f.request((),2))==0 and f.ctx.kind==20,'closing owner rejects subsequent strict admission without freeing live roots')
  check(Q.from_address(C.addressof(f.astate)+96).value==2,'actual owner close returns busy and enters closing state')
  check(f.counters()['target']==0,'no raw entry after closing admission')
  return dict(requests=1,owner_close_busy=2,subsequent_strict_admission_kind=20)
 case('callback_owner_close_busy_then_strict_admission_rejected',owner_busy)
 def maximum(f):
  ids=(2,)*8;mh=f.prepare(ids,2);f.put64(f.state,16,f.other)
  check(f.invoke_adapt(mh,(f.other,)*8,request=f.request(ids,2))==f.other and not f.ctx.kind,'eight full reference caller parameters')
  check(f.counters()==dict(MT=0,asType=0,target=1),'maximum reference fast shape')
  return dict(requests=1)
 case('eight_reference_user_parameters',maximum)
 def unsupported(f):
  mh=f.prepare();calls=0
  for ids,result in (((2,)*9,2),((24,),2),((),24),((),28)):
   req=f.request(ids,result)
   check(f.invoke_adapt(mh,(f.other,)*len(ids),request=req)==0 and f.ctx.kind==20,'unsupported scalar/void/arity domain fails explicitly')
   check(f.counters()==dict(MT=0,asType=0,target=0),'unsupported domain has no callback effects')
   f.ctx.kind=0;calls+=1
  return dict(requests=calls)
 case('unsupported_caller_domain',unsupported)
 def incoming(f):
  mh=f.prepare()
  for kind,pending in ((16,f.other),(0,f.other),(7,0)):
   f.ctx.kind,f.ctx.pending=kind,pending;f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=11,12,13,0x8899
   before=bytes(f.ctx)
   check(f.invoke_adapt(mh)==0 and bytes(f.ctx)==before,'incoming kind/pending all32 preserved')
  check(f.counters()==dict(MT=0,asType=0,target=0),'incoming error has no callbacks')
  return dict(requests=3)
 case('incoming_Context32_preserved',incoming)
 def factory_failures(f):
  mh=f.prepare((),3);req=f.request((),2);count=0
  for mode,kind in ((3,7),(9,7),(1,16)):
   f.put32(f.wstate,16,mode);f.put64(f.wstate,80,f.other)
   desired=struct.pack('<4I2Q',16,811,812,5,f.other,0x8877665544332211)
   C.memmove(C.addressof(f.wstate)+112,desired,32)
   check(f.invoke_adapt(mh,request=req)==0 and f.ctx.kind==kind,'MT callback failure preserved with finally')
   if mode==1:check(bytes(f.ctx)==desired,'MT callback all32 pending unchanged')
   check(f.counters()['asType']==0 and f.counters()['target']==0,'failed MT never reaches asType or raw target')
   f.ctx.kind=0;f.ctx.pending=0;count+=1
  return dict(requests=count)
 case('MT_factory_NULL_wrong_type_and_pending',factory_failures)
 def mt_init_failure(f):
  mh=f.prepare((),3);f.put32(f.wstate,16,8)
  check(f.invoke_adapt(mh,request=f.request((),2))==0 and f.ctx.kind==20,'real SALC2 failure before MT callback')
  check(f.counters()==dict(MT=0,asType=0,target=0),'initializer failure does not fabricate MT or adaptation')
  return dict(requests=1)
 case('normal_MT_class_initialization_failure',mt_init_failure)
 def metadata(f):
  mh=f.prepare();req=f.request();original=bytes(req);count=0
  for offset,value in ((0,0),(12,1),(28,0),(44,0),(76,2),(84,3)):
   C.memmove(C.addressof(req),original,len(original));f.put32(req,offset,value)
   check(f.invoke_adapt(mh,request=req)==0 and f.ctx.kind==7,'malformed request/strict shadow rejected before callbacks')
   check(f.counters()==dict(MT=0,asType=0,target=0),'bad request has no Java effects')
   f.ctx.kind=0;count+=1
  C.memmove(C.addressof(req),original,len(original))
  signature=Q.from_address(C.addressof(req)+56).value
  cap=U.from_address(signature+48).value;U.from_address(signature+48).value=cap+1
  check(f.invoke_adapt(mh,request=req)==0 and f.ctx.kind==7,'entire normalized BSGN capacity bound, no guard relaxation')
  U.from_address(signature+48).value=cap;f.ctx.kind=0;count+=1
  for offset,value in ((4,2),(52,9),(56,f.epoch+1),(64,f.namespace_token+1)):
   saved=bytes(f.apool)
   if offset in (56,64):f.put64(f.apool,offset,value)
   else:f.put32(f.apool,offset,value)
   check(f.invoke_adapt(mh,request=req)==0 and f.ctx.kind==7,'pool ABI/epoch/namespace/instance flags remain authoritative')
   C.memmove(C.addressof(f.apool),saved,len(saved));f.ctx.kind=0;count+=1
  return dict(requests=count)
 case('request_pool_and_complete_signature_authority',metadata)
 def as_type_authority(f):
  mh=f.prepare((),3);f.put64(f.apool,32,f.target_pointer)
  check(f.invoke_adapt(mh,request=f.request((),2))==0 and f.ctx.kind==7,'asType entry must match source MHCT ready record')
  check(f.counters()==dict(MT=1,asType=0,target=0),'wrong entry pointer never called')
  return dict(requests=1)
 case('asType_actual_MHCT_entry_authority',as_type_authority)
 def null_receiver(f):
  f.prepare()
  check(f.invoke_adapt(0)==0 and f.ctx.kind==4,'NULL MH rejected before adaptation')
  check(f.counters()==dict(MT=0,asType=0,target=0),'NULL MH has no callbacks')
  return dict(requests=1)
 case('NULL_MethodHandle_receiver',null_receiver)
 def oom(f):
  mh=f.prepare((3,),2);req=f.request((2,),2);new=fn(rt,'boom_object_new',P,P,P,P);count=0
  while new(f.heap,C.addressof(f.rmn_layout),C.byref(f.ctx)):
   count+=1;check(count<100000,'bounded actual heap exhaustion')
  check(f.ctx.kind==3,'actual heap OOM reached');f.ctx.kind=0
  check(f.invoke_adapt(mh,(f.other,),request=req)==0 and f.ctx.kind==3,'Class[] allocation OOM remains kind3')
  check(f.counters()==dict(MT=0,asType=0,target=0),'OOM precedes Java callbacks')
  return dict(requests=1,real_heap_OOM=True,normal_allocations=count)
 case('real_Class_array_OOM_finally',oom)
 def threads(f):
  mh=f.prepare((3,),2);f.put64(f.state,16,f.other);req=f.request((2,),2)
  barrier=threading.Barrier(4);errors=[];seen=[];lock=threading.Lock();roots=bytes(f.owner_roots)
  before_live=U.from_address(C.addressof(f.owner)+76).value
  def worker(index):
   try:
    context=type(f.ctx)();context.pc,context.method,context.depth,context.opaque=75,510938,2,0x12340000+index
    original=bytes(context);barrier.wait(timeout=10)
    for _ in range(8):check(f.invoke_adapt(mh,(f.other,),request=req,ctx=context)==f.other and bytes(context)==original,'parallel slow adaptation result/Context')
    with lock:seen.append(threading.get_native_id())
   except BaseException as e:
    with lock:errors.append(repr(e))
  workers=[threading.Thread(target=worker,args=(i,))for i in range(4)]
  for t in workers:t.start()
  for t in workers:t.join(15)
  check(not errors and not any(t.is_alive()for t in workers)and len(set(seen))==4,'four actual OS threads finish '+repr(errors))
  check(Q.from_address(C.addressof(f.astate)).value==32,'each independent slow call executes controlled asType exactly once')
  check(bytes(f.owner_roots)==roots and U.from_address(C.addressof(f.owner)+76).value==before_live,'parallel Scratch roots withdrawn and canonical cache unmodified')
  return dict(requests=32,OS_thread_ids=seen,shared_immutable_request_pool=True)
 case('four_OS_threads_slow_adaptation_independent_outputs',threads)
 def returns(f):
  mh=f.prepare((),2);f.put64(f.state,16,0)
  check(f.invoke_adapt(mh)==0 and not f.ctx.kind,'NULL is a successful reference result')
  check(f.invoke_adapt(mh,request=f.request((),3))==0 and not f.ctx.kind,'NULL remains valid after asType then strict')
  f.put64(f.state,16,f.holder)
  check(f.invoke_adapt(mh,request=f.request((),3))==0 and f.ctx.kind==7,'strict rejects a concrete result outside full caller return class')
  return dict(requests=3,NULL_reference_success=True,full_reference_result_checked=True)
 case('NULL_reference_and_full_return_assignability',returns)
 def partial_scratch(f):
  mh=f.prepare((3,),2);req=f.request((2,),2)
  tokens=(C.c_ubyte*(4095*32))();owned=[]
  acquire=fn(f.dll,'boom_mhn_method_scratch_acquire',U,P,P)
  release=fn(f.dll,'boom_mhn_method_scratch_release',U,P,P)
  check(f.old_enter()==0,'controlled exhaustion owner lease')
  try:
   for i in range(4095):
    at=C.addressof(tokens)+i*32;check(acquire(C.addressof(f.owner),at)==0,'actual scratch reservation');owned.append(at)
   check(U.from_address(C.addressof(f.owner)+80).value==4095,'one actual scratch token remains')
   before=bytes(f.owner_roots);f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=75,510938,2,0x88776655
   tail=bytes(f.ctx)[4:]
   check(f.invoke_adapt(mh,(f.other,),request=req)==0 and f.ctx.kind==20,'second required root fails without Java callbacks')
   check(bytes(f.ctx)[4:]==tail and bytes(f.owner_roots)==before,'partial acquisition leaves no root or context-origin changes')
   check(U.from_address(C.addressof(f.owner)+80).value==4095 and U.from_address(C.addressof(f.owner)+72).value==2,'per-call scratch and lease fully withdrawn')
   check(f.counters()==dict(MT=0,asType=0,target=0),'no side effects after partial root failure')
  finally:
   while owned:check(release(C.addressof(f.owner),owned.pop())==0,'release fixture scratch reservation')
   check(f.old_leave()==0,'release fixture exhaustion lease')
  return dict(requests=1,actual_reserved_tokens=4095,partial_root_failure_rolled_back=True)
 case('partial_Scratch_acquisition_failure_finally',partial_scratch)
 return results

def artifact(path):
 p=Path(path).resolve(strict=True)
 with p.open('rb')as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=h))
def save(path,v):
 with Path(path).open('x',encoding='utf8',newline='\n')as f:json.dump(v,f,indent=2);f.write('\n')
 return artifact(path)
def checked(ref):check(artifact(ref['path'])==ref,'Direct artifact identity '+ref['path']);return ref
def validate_inputs(args):
 cp=artifact(args.production_candidate);vp=artifact(args.production_verification)
 c=json.loads(args.production_candidate.read_bytes());v=json.loads(args.production_verification.read_bytes())
 f=json.loads(args.fixture_verification.read_bytes())
 check(v['verified']and v['candidate']==cp and v['complete_COFF_equal'],'Verified full production COFF identity')
 check(len(c['units'])==1 and c['units'][0]['role']=='mhn-true-invoke-reference-adaptation-service','One true invoke service')
 unit=c['units'][0]
 check(c['actual_replacements']==[]and c['new_oop_root_spans']==[]and c['additional_objects']==[unit['object']],'Independent frontend without a new oop bank')
 check(f['verified']and f['complete_fixture_COFF_equal']and f['complete_PE_byte_equal'],'Complete small fixture COFF/PE')
 check(f['production_candidate']==cp and f['production_verification']==vp and f['unit']==unit,'Exact production unit in actual fixture')
 check(f['asType_and_MT_factories_are_controlled_ASM_not_original_Java'],'Explicit callback test scope')
 direct=[cp,vp,artifact(args.fixture_verification),artifact(__file__),artifact(F.__file__),artifact(FIXTURE_ASSEMBLY)]
 direct += [artifact(m.__file__)for m in (F.D,F.D.F,F.D.F.F)]
 kernel=checked(c['source_kernel']);api=load('adapt_current_source_api',args.source_api)
 check(api.runtime_assembly(Path(kernel['path']).read_text(encoding='utf8')).encode()==Path(unit['assembly']['path']).read_bytes(),'Current formal renderer replays the complete compiled service ASM')
 direct += [kernel,artifact(args.source_api)]
 direct += [checked(unit[k])for k in ('assembly','object','canonical_assembly','canonical_object')]
 direct += [checked(f[k])for k in ('actual_image','canonical_image','runtime','fixture_assembly','kind6_canonicalizer_source')]
 check(f['fixture_assembly']==artifact(FIXTURE_ASSEMBLY),'Long-term callback ASM matches compiled fixture')
 combined=FIXTURE_ASSEMBLY.read_text(encoding='utf8')[:-4]+Path(f['kind6_canonicalizer_source']['path']).read_text(encoding='utf8')+'\nEND\n'
 for ref in f['fixture_objects']:
  direct.append(checked(ref));source=Path(ref['path']).with_suffix('.asm')
  check(source.read_bytes()==combined.encode(),'Compiled fixture contains unchanged production kind6 canonicalizer and current callback ASM')
  direct.append(artifact(source))
 check(f['actual_image']['digest']==f['canonical_image']['digest'],'Fixture PE bytes equal')
 recorded={str(Path(r['path']).resolve()).casefold():r for r in f['inputs']}
 for label in ('actual','canonical'):
  command_path=args.fixture_verification.parent/label/'link-command.json';direct.append(artifact(command_path))
  command=json.loads(command_path.read_bytes());key='object'if label=='actual'else'canonical_object'
  check(command.count(unit[key]['path'])==1,'Production service appears once in fixture')
  for value in command:
   if value.lower().endswith(('.obj','.lib','.exe')):
    identity=str(Path(value).resolve()).casefold();check(identity in recorded,'Recorded direct link dependency');direct.append(checked(recorded[identity]))
 direct=list({r['path'].casefold():r for r in direct}.values())
 return f,direct

def main(args):
 out=args.output.resolve();out.mkdir();direct=[];last=[];start=time.monotonic()
 try:
  fixture,direct=validate_inputs(args)
  if args.validate_inputs_only:
   check(all(artifact(r['path'])==r for r in direct),'Input guards before/after')
   print(json.dumps(save(out/'input-validation.json',dict(verified=True,native_executed=False,inputs=direct,inputs_before_after_equal=True))),flush=True);return
  save(out/'owned-job.json',dict(pid=os.getpid(),recommended_external_timeout_seconds=90))
  with os.add_dll_directory(str(Path(fixture['runtime']['path']).parent)):
   rt=C.WinDLL(fixture['runtime']['path'])
   def make_fixture(name):
    d=out/name;d.mkdir();p=d/'invoke-adapt.dll';shutil.copyfile(fixture['actual_image']['path'],p)
    f=Fixture(rt,C.WinDLL(str(p)));last[:]=[f,name];return f
   cases=run_cases(rt,make_fixture,args.smoke)
  check(all(artifact(r['path'])==r for r in direct),'Inputs before/after unchanged')
  print(json.dumps(save(out/'verification.json',dict(verified=True,case_count=len(cases),requests=sum(c['requests']for c in cases),cases=cases,production_object=fixture['unit']['object'],all_owners_heaps_closed=True,inputs=direct,inputs_before_after_equal=True,original_Java_asType_and_MT_factory_bodies_not_executed=True,original_LF_graph_and_whole_game_not_executed=True,elapsed_seconds=time.monotonic()-start))),flush=True)
 except BaseException as e:
  observation={}
  if last:
   f,name=last;observation=dict(case=name,Context=bytes(f.ctx).hex(),owner=bytes(f.owner).hex(),asType_state=bytes(f.astate).hex(),factory_state=bytes(f.wstate).hex(),counters=f.counters(),field_reads=list(f.field_reads))
  save(out/'first-failure.json',dict(error=repr(e),traceback=traceback.format_exc(),observation=observation,inputs=direct));raise
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--production-candidate',type=Path,required=True);p.add_argument('--production-verification',type=Path,required=True)
 p.add_argument('--fixture-verification',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 p.add_argument('--source-api',type=Path,default=ROOT/'scripts/method-handle-invoke-adapt-source.py')
 p.add_argument('--smoke',action='store_true');p.add_argument('--validate-inputs-only',action='store_true')
 main(p.parse_args())
