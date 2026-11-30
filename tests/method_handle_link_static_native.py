"""Production mode3 linkToStatic native regression, using explicit frozen objects.

Callbacks and their Class initializer are controlled ASM fixture functions.
This test does not claim original Java target execution or whole-game startup.
Python writes VM metadata only; all managed object fields are written by ASM.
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
  if (directory/'tests/method_handle_invoke_exact_native.py').is_file()and(directory/'native').is_dir():return directory
 raise RuntimeError('Installed normal MethodHandle fixture/project root not found')
ROOT=installed_root()
spec=importlib.util.spec_from_file_location('link_static_formal_exact_fixture',ROOT/'tests/method_handle_invoke_exact_native.py')
E=importlib.util.module_from_spec(spec);spec.loader.exec_module(E)
P,Q,U,fn,check=E.P,E.Q,E.U,E.fn,E.check
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_link_static.asm'

class Fixture(E.Fixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  self.put64(self.nmth,16,C.addressof(self.jcls));self.put64(self.nmth,24,C.addressof(self.cell))
  self.link_state=(C.c_ubyte*192).in_dll(dll,'fixture_link_static_state')
  self.put64(self.link_state,16,self.heap)
  self.link_entry=C.cast(fn(dll,'fixture_link_static_entry',Q,P,P),P).value
  self.put64(self.holder_desc,16,C.cast(fn(dll,'fixture_link_static_initialize',Q,P),P).value)
 def target(self,*,state=1):
  c=self.canonical_ids;mn=self.static_target([c['Object'],c['I']],c['Object'],entry=self.link_entry,state=state)
  self.put64(self.link_state,24,self.other);self.put64(self.link_state,32,mn)
  return mn
 def publish_link(self):
  c=self.canonical_ids;return self.publish(2,[c['Object'],c['I'],c['MemberName']],c['Object'])
 def site_link(self):
  return self.site([self.canonical_ids['Object'],self.canonical_ids['I']],self.canonical_ids['Object'],mode=3)
 def link(self,obj,ival,mn,*,site=None,ctx=None,pool=None):
  values=(Q*3)(obj,ival,mn);s=site or self.site_link()
  return fn(self.dll,'boom_mhn_link_static_external',Q,P,P,P,P)(C.byref(ctx or self.ctx),values,C.addressof(s),C.addressof(pool or self.exact_pool))
 def fill_member(self,mn,flags):
  fields=(Q*3)(self.fields(mn)['clazz'],self.fields(mn)['method'],flags)
  fn(self.dll,'fixture_fill_target_member',None,P,P)(mn,fields)
 def no_leaks(self):
  check(U.from_address(C.addressof(self.owner)+72).value==1,'only persistent intrinsic old-owner admission')
  check(U.from_address(C.addressof(self.owner)+80).value in(0,1),'only persistent rooted array scratch')
  check(U.from_address(C.addressof(self.intrinsic_owner)+64).value==0,'no intrinsic admission leaked')


F=types.SimpleNamespace(Fixture=Fixture,P=P,Q=Q,U=U,fn=fn,check=check)

def run_smoke_cases(rt,make_fixture):
 results=[]
 def case(name,body):
  f=make_fixture(name);data=body(f);f.no_leaks();f.ctx.kind=f.ctx.pending=0;f.close()
  row=dict(case=name,verified=True,**data);results.append(row);print(json.dumps(row),flush=True)
 def positive(f):
  mn=f.target();f.publish_link();f.ctx.pc=711;f.ctx.method=712;f.ctx.depth=3;f.ctx.opaque=0xfedcba9876543210;before=bytes(f.ctx)
  snapshot=bytes(f.intrinsic_records);used=U.from_address(C.addressof(f.intrinsic_owner)+68).value
  for value in (0x80000001,0x7fffffff):
   check(f.link(f.other,value,mn)==f.other and bytes(f.ctx)==before,'LIM->L actual pipeline and full Context32')
   check(Q.from_address(C.addressof(f.link_state)+72).value==f.other and Q.from_address(C.addressof(f.link_state)+80).value==value,'Object and int preserve argument declaration order')
  check(U.from_address(C.addressof(f.link_state)+4).value==1 and U.from_address(C.addressof(f.link_state)+8).value==2,'normal raw entry ensures once then target twice')
  check(bytes(f.intrinsic_records)==snapshot and U.from_address(C.addressof(f.intrinsic_owner)+68).value==used,'frontend reuses existing actual signature record')
  check(fn(rt,'boom_heap_contains',U,F.P,F.P)(f.heap,f.other)==1,'normal heap reference return')
  return dict(requests=2,real_signature_cache_hit=True,kind=2,basic_descriptor='LIM->L',controlled_entry_and_Class_initializer=True,original_full_Java_execution=False)
 case('existing_LIM_key_Object_and_int_raw_entry_return',positive)
 def missing(f):
  mn=f.target();before=(bytes(f.intrinsic_records),bytes(f.owner_roots),bytes(f.intrinsic_owner))
  check(f.link(f.other,123,mn)==0 and f.ctx.kind==20,'missing signature fails closed')
  check((bytes(f.intrinsic_records),bytes(f.owner_roots),bytes(f.intrinsic_owner))==before,'no missing-key publication, rooted array, or lease mutation')
  check(U.from_address(C.addressof(f.link_state)+4).value==0 and U.from_address(C.addressof(f.link_state)+8).value==0,'cache miss does not initialize or execute ordinary target')
  return dict(requests=1,no_auto_publication=True)
 case('missing_key_is_readonly_and_does_not_execute',missing)
 def gc(f):
  mn=f.target();f.publish_link();f.put32(f.link_state,0,3)
  check(f.link(f.other,0xdeadbeef,mn)==f.other and not f.ctx.kind,'initialize and raw target collect with live arguments')
  for off in(56,60,64,68):check(U.from_address(C.addressof(f.link_state)+off).value==1,'actual Object/MN survives initializer/target collector '+str(off))
  freed=[Q.from_address(C.addressof(f.link_state)+off).value for off in(40,48)]
  check(all(x!=0xffffffffffffffff for x in freed),'two real collector calls succeed')
  check(Q.from_address(C.addressof(f.link_state)+88).value>=3 and Q.from_address(C.addressof(f.link_state)+96).value>=1,'frontend, typed backend and intrinsic lifetimes held during callback')
  contains=fn(rt,'boom_heap_contains',U,F.P,F.P)
  reclaimed=fn(rt,'boom_heap_collect',Q,F.P,F.P,U)(f.heap,C.addressof(f.owner_roots),8192)
  check(reclaimed!=0xffffffffffffffff and contains(f.heap,f.other)==0 and contains(f.heap,mn)==0,'released per-call roots permit Object and terminal MemberName reclamation')
  return dict(requests=1,real_heap_collections=2,initializer_and_target_Object_MN_alive=True,root_withdrawal_reclaims_Object_and_MN=True,freed=freed)
 case('initializer_and_target_real_GC_rooting_and_finally',gc)
 return results


def run_boundary_cases(rt,make_fixture):
 results=[]
 def case(name,body):
  f=make_fixture(name);data=body(f);f.no_leaks();f.ctx.kind=f.ctx.pending=0;f.close()
  row=dict(case=name,verified=True,**data);results.append(row);print(json.dumps(row),flush=True)
 def pending(f):
  mn=f.target();f.publish_link();f.ctx.pc=71;f.ctx.method=72;f.ctx.depth=3;f.ctx.opaque=0xfedcba9876543210
  for kind in(16,0):
   f.ctx.kind=kind;f.ctx.pending=f.other;before=bytes(f.ctx);owner=bytes(f.owner);roots=bytes(f.owner_roots)
   check(f.link(f.other,77,mn)==0 and bytes(f.ctx)==before,'incoming pending all32 identity')
   check(bytes(f.owner)==owner and bytes(f.owner_roots)==roots,'incoming pending no owner mutation')
  check(U.from_address(C.addressof(f.link_state)+8).value==0,'pending prevents callback')
  return dict(requests=2,incoming_kind16_and_kind0_pending_Context32_exact=True)
 case('incoming_pending_and_opaque_precede_any_work',pending)
 def target_pending(f):
  mn=f.target();f.publish_link();desired=struct.pack('<4I2Q',16,731,732,3,f.other,0x1122334455667788)
  C.memmove(C.addressof(f.link_state)+128,desired,32);f.put32(f.link_state,0,8)
  check(f.link(f.other,123,mn)==0 and bytes(f.ctx)==desired,'target callback pending all32 preserved through all finally paths')
  return dict(requests=1,Context32=desired.hex())
 case('raw_target_pending32_with_finally',target_pending)
 def init_pending(f):
  mn=f.target();f.publish_link();desired=struct.pack('<4I2Q',7,741,742,2,0,0)
  C.memmove(C.addressof(f.link_state)+128,desired,32);f.put32(f.link_state,0,4)
  check(f.link(f.other,123,mn)==0 and bytes(f.ctx)==desired,'Class initializer failure keeps exact source Context32')
  check(U.from_address(C.addressof(f.link_state)+4).value==1 and U.from_address(C.addressof(f.link_state)+8).value==0,'initializer failed before target')
  return dict(requests=1,target_not_called=True)
 case('normal_Class_initializer_failure_before_target',init_pending)
 def classified(f):
  mn=f.target();f.publish_link();seen=[]
  for name,flags in(('CallerSensitive',0x06110009),('virtual',0x05010009),('constructor',0x07020001)):
   f.fill_member(mn,flags);before=bytes(f.intrinsic_records)
   check(f.link(f.other,123,mn)==0 and f.ctx.kind==20,'tail control rejects '+name)
   check(bytes(f.intrinsic_records)==before,'no cache mutation for '+name);f.ctx.kind=0;seen.append(name)
  check(U.from_address(C.addressof(f.link_state)+4).value==0,'classification errors precede init')
  return dict(requests=len(seen),rejected=seen)
 case('tail_MemberName_CS_REF5_and_ctor_rejected',classified)
 def wrong_tail(f):
  mn=f.target();f.publish_link();seen=[]
  for name,tail,kind in(('null',0,4),('normal_wrong_type',f.other,7)):
   check(f.link(f.other,1,tail)==0 and f.ctx.kind==kind,'tail '+name+' classified')
   f.ctx.kind=0;seen.append(name)
  check(U.from_address(C.addressof(f.link_state)+8).value==0,'bad tail no target')
  return dict(requests=len(seen),null_is_VM_entry_guard=True)
 case('null_and_normal_wrong_control_operand',wrong_tail)
 def sites(f):
  mn=f.target();f.publish_link();mutations=[('magic',0,4,0),('ABI',4,4,2),('mode1',12,4,1),('mode2',12,4,2),('too_many_users',16,4,32),('caller_cap',24,4,f.cap),('CPoverflow',28,4,65536),('epoch',40,8,f.epoch^1),('namespace',48,8,f.namespace_token^1),('reserved',56,8,1)]
  for name,off,width,value in mutations:
   site=f.site_link();C.memmove(C.addressof(site)+off,value.to_bytes(width,'little'),width)
   check(f.link(f.other,7,mn,site=site)==0 and f.ctx.kind==7,'Site gate '+name);f.ctx.kind=0
  copy=f.buffer(bytes(f.exact_pool))
  check(f.link(f.other,7,mn,pool=copy)==0 and f.ctx.kind==7,'canonical MHFE exported pool identity')
  check(U.from_address(C.addressof(f.link_state)+4).value==0,'bad Site/pool no initializer')
  return dict(requests=len(mutations)+1,rejected=[r[0]for r in mutations]+['copied_pool'])
 case('source_Site_and_canonical_pool_identity_guards',sites)
 def types(f):
  mn=f.target();f.publish_link();site=f.site_link();f.put32(site,20,f.canonical_ids['I'])
  check(f.link(f.other,123,mn,site=site)==0 and f.ctx.kind==20,'unimplemented return kind rejected');f.ctx.kind=0
  site=f.site_link();ids=(U*2)(2,f.canonical_ids['J']);f.keep.append(ids);f.put64(site,32,C.addressof(ids))
  check(f.link(f.other,123,mn,site=site)==0 and f.ctx.kind==20,'user long unsupported by source-bound seam');f.ctx.kind=0
  f.put32_at(C.addressof(f.class_records)+2*64,44,0)
  check(f.link(f.other,123,mn)==0 and f.ctx.kind==20,'unadmitted caller Class rejected')
  f.put32_at(C.addressof(f.class_records)+2*64,44,1)
  check(U.from_address(C.addressof(f.link_state)+8).value==0,'shape/class failure no target')
  return dict(requests=3,no_quiet_carrier_expansion=True)
 case('bounded_user_return_and_caller_source_domain',types)
 def domains(f):
  mn=f.target();f.publish_link();clone=f.buffer(bytes(f.cell));jclone=f.buffer(bytes(f.jcls));rclone=f.buffer(bytes(f.rmap));nclone=f.buffer(bytes(f.nmth));x=f.buffer(bytes(f.rmn_layout));desc=f.buffer(bytes(f.rmn_desc));ranges=f.buffer(bytes(f.method_ranges))
  mutations=[('NMTH_JCLS',f.nmth,16,C.addressof(jclone)),('NMTH_heapcell',f.nmth,24,C.addressof(clone)),('owner_NMTH',f.opool,120,C.addressof(nclone)),('owner_RTYP',f.opool,88,C.addressof(rclone)),('owner_JCLS',f.opool,80,C.addressof(jclone)),('owner_range',f.opool,96,C.addressof(ranges)),('owner_RMN_layout',f.opool,72,C.addressof(x)),('owner_RMN_descriptor',f.opool,64,C.addressof(desc))]
  kinds={}
  for name,buf,off,value in mutations:
   old=Q.from_address(C.addressof(buf)+off).value;f.put64(buf,off,value)
   try:check(f.link(f.other,123,mn)==0 and f.ctx.kind==20,'same-domain pointer guard '+name);kinds[name]=f.ctx.kind
   finally:f.put64(buf,off,old)
   f.ctx.kind=0;f.no_leaks()
  check(U.from_address(C.addressof(f.link_state)+4).value==0,'domain mismatch before initializer')
  return dict(requests=len(mutations),strict_pointer_identity=kinds)
 case('root_owner_NMTH_JCLS_RTYP_and_RMN_domain_joins',domains)
 def null_user(f):
  mn=f.target();f.publish_link();f.ctx.pc=801;f.ctx.method=802;f.ctx.opaque=0xfeedf00d;before=bytes(f.ctx)
  check(f.link(0,0xffffffff,mn)==0 and bytes(f.ctx)==before,'nullable Object argument/result is successful zero, no implicit MH receiver')
  check(U.from_address(C.addressof(f.link_state)+8).value==1 and Q.from_address(C.addressof(f.link_state)+80).value==0xffffffff,'raw static Object null and int delivered')
  return dict(requests=1,no_implicit_MethodHandle_receiver=True,successful_null_reference_return=True)
 case('nullable_user_Object_is_not_an_implicit_receiver',null_user)
 def threaded(f):
  mn=f.target();f.publish_link();check(f.link(f.other,1,mn)==f.other and not f.ctx.kind,'initialize source holder before concurrent target calls')
  barrier=threading.Barrier(4);lock=threading.Lock();errors=[];ids=[]
  record=bytes(f.intrinsic_records)
  def work(index):
   try:
    ctx=type(f.ctx)();ctx.pc=91+index;ctx.method=105+index;ctx.depth=2;ctx.opaque=0x1122000000000000+index;before=bytes(ctx);site=f.site_link();barrier.wait(timeout=8)
    for j in range(8):check(f.link(f.other,0x80000001+index,mn,site=site,ctx=ctx)==f.other and bytes(ctx)==before,'four OS native return/Context')
    check(fn(rt,'boom_trace_release',U,F.P)(C.addressof(f.trace))==0,'OS-thread Trace teardown')
    with lock:ids.append(threading.get_native_id())
   except BaseException as error:
    with lock:errors.append(repr(error))
  workers=[threading.Thread(target=work,args=(i,))for i in range(4)]
  for t in workers:t.start()
  for t in workers:t.join(12)
  check(not any(t.is_alive()for t in workers)and not errors and len(set(ids))==4,'four distinct OS threads terminated '+repr(errors))
  check(bytes(f.intrinsic_records)==record,'concurrent read-only signature lookups preserve existing records')
  return dict(requests=33,OS_thread_ids=ids,same_signature_and_original_RMN_reused=True)
 case('four_OS_threads_existing_signature_and_finally',threaded)
 return results


def artifact(path):
 p=Path(path).resolve(strict=True)
 with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))

def checked(ref):
 if artifact(ref['path'])!=ref:raise ValueError('Direct input changed: '+ref['path'])
 return Path(ref['path'])

def read(path):return json.loads(Path(path).read_bytes())

def save(path,value):
 with Path(path).open('x',encoding='utf8',newline='\n')as f:json.dump(value,f,indent=2);f.write('\n')
 return artifact(path)

def validate_inputs(args):
 cp=Path(args.production_candidate);vp=Path(args.production_verification);fp=Path(args.fixture_verification)
 candidate,verification,fixture=read(cp),read(vp),read(fp)
 check(verification['verified']and verification['candidate']==artifact(cp),'Production verification binds this exact candidate')
 check(len(candidate['units'])==1,'Only the frontend object is admitted; Site/thunks belong to independent support metadata')
 unit=candidate['units'][0]
 check(unit['role']=='mhn-link-static-mode3-frontend','Production frontend role')
 check(unit['exports']==['boom_mhn_link_static_external'],'Production frontend export')
 for key in ('assembly','canonical_assembly','object','canonical_object'):checked(unit[key])
 check(fixture['verified']and fixture['complete_fixture_COFF_equal']and fixture['complete_PE_byte_equal'],'Complete actual/canonical small-fixture evidence required')
 check(fixture['production_candidate']==artifact(cp)and fixture['production_verification']==artifact(vp)and fixture['production_object']==unit['object'],'Same frontend object was actually linked and tested')
 for key in ('actual_image','canonical_image','runtime'):checked(fixture[key])
 for ref in fixture['fixture_objects']:checked(ref)
 check(fixture['actual_image']['digest']==fixture['canonical_image']['digest'],'Actual/canonical complete DLL bytes equal')
 check(artifact(args.fixture_assembly)['digest']==fixture['fixture_assembly']['digest'],'Maintained ASM helper replays the exact compiled fixture source')
 if args.fixture_dll:check(artifact(args.fixture_dll)['digest']==fixture['actual_image']['digest'],'Explicit DLL is the tested actual image')
 if args.runtime_dll:check(artifact(args.runtime_dll)['digest']==fixture['runtime']['digest'],'Explicit runtime is the tested actual runtime')
 native=[]
 for path in args.native_verification:
  receipt=read(path)
  check(receipt['verified']and receipt['all_owners_heaps_closed']and receipt['inputs_before_after_equal'],'Recorded native terminal/cleanup proof')
  check(receipt['production_candidate']==artifact(cp)and receipt['production_verification']==artifact(vp)and receipt['production_object']==unit['object'],'Recorded native proof binds actual production object')
  check(receipt['fixture_verification']==artifact(fp),'Recorded native proof binds this complete DLL fixture')
  native.append(dict(receipt=artifact(path),case_count=receipt['case_count'],request_count=receipt['request_count']))
 refs=[artifact(p)for p in (__file__,args.fixture_assembly,E.__file__,cp,vp,fp)]
 refs += [unit[k]for k in ('assembly','canonical_assembly','object','canonical_object')]
 refs += [fixture[k]for k in ('actual_image','canonical_image','runtime')]+fixture['fixture_objects']
 refs += [n['receipt']for n in native]
 return dict(verified=True,production_candidate=artifact(cp),production_verification=artifact(vp),production_object=unit['object'],fixture_verification=artifact(fp),fixture=fixture,recorded_native=native,inputs=refs,
  historical_JSON_provenance_bound_without_recursive_Source_or_old_formal_hash_validation=True)

def run_cases(rt,make_fixture,suite):
 return (run_smoke_cases(rt,make_fixture)if suite in('smoke','all')else[])+(run_boundary_cases(rt,make_fixture)if suite in('boundary','all')else[])

def main(args):
 out=args.output;out.mkdir(parents=True,exist_ok=False);refs=[];started=time.monotonic()
 try:
  receipt=validate_inputs(args);refs=receipt['inputs']
  if args.validate_inputs_only:
   check(all(artifact(r['path'])==r for r in refs),'Direct inputs remain unchanged')
   print(json.dumps(save(out/'verification.json',dict(receipt,scope='Direct artifacts and maintained helper source replay only; no DLL load or native rerun',inputs_before_after_equal=True))),flush=True);return
  fixture=receipt['fixture'];runtime=Path(args.runtime_dll or fixture['runtime']['path']);image=Path(args.fixture_dll or fixture['actual_image']['path'])
  save(out/'owned-job.json',dict(pid=os.getpid(),requires_owned_external_timeout_seconds=45,whole_VM=False))
  with os.add_dll_directory(str(runtime.parent)):
   rt=C.WinDLL(str(runtime))
   def make(name):
    directory=out/name;directory.mkdir();dll=directory/'link-static.dll';shutil.copyfile(image,dll);return Fixture(rt,C.WinDLL(str(dll)))
   cases=run_cases(rt,make,args.suite)
  expected={'smoke':(3,4),'boundary':(10,65),'all':(13,69)}[args.suite]
  check((len(cases),sum(c['requests']for c in cases))==expected,'Exact selected regression group/request counts')
  check(all(artifact(r['path'])==r for r in refs),'Direct inputs remain unchanged')
  result=dict(verified=True,production_candidate=receipt['production_candidate'],production_verification=receipt['production_verification'],production_object=receipt['production_object'],fixture_verification=receipt['fixture_verification'],cases=cases,case_count=len(cases),request_count=sum(c['requests']for c in cases),all_owners_heaps_closed=True,inputs_before_after_equal=True,inputs=refs,elapsed_seconds=time.monotonic()-started,whole_VM_or_game_executed=False,scope='Controlled ordinary raw entry and Class initializer; actual production frontend, signature bridge and typed Static backend; no original full Java execution claim')
  print(json.dumps(save(out/'verification.json',result)),flush=True)
 except BaseException as error:save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),inputs=refs));raise

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ('production-candidate','production-verification','fixture-verification','output'):parser.add_argument('--'+name,type=Path,required=True)
 parser.add_argument('--fixture-assembly',type=Path,default=FIXTURE_ASSEMBLY)
 parser.add_argument('--fixture-dll',type=Path)
 parser.add_argument('--runtime-dll',type=Path)
 parser.add_argument('--native-verification',type=Path,action='append',default=[])
 parser.add_argument('--suite',choices=('smoke','boundary','all'),default='all')
 parser.add_argument('--validate-inputs-only',action='store_true',help='Bind current direct inputs and sealed prior native receipts without DLL load')
 main(parser.parse_args())
