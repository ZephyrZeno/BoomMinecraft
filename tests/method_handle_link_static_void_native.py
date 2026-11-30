"""Production mode3 linkToStatic Void native regression, using explicit frozen objects.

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
spec=importlib.util.spec_from_file_location('link_static_installed_base',ROOT/'tests/method_handle_link_static_native.py')
OLD=importlib.util.module_from_spec(spec);spec.loader.exec_module(OLD)
P,Q,U,fn,check=OLD.P,OLD.Q,OLD.U,OLD.fn,OLD.check
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_link_static_void.asm'

class Fixture(OLD.Fixture):
 def void_target(self):
  self.third=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.other_layout),C.byref(self.ctx))
  check(self.third and not self.ctx.kind,'separate normal reference third user argument')
  self.put64(self.link_state,168,self.third)
  self.put64(self.holder_desc,16,C.cast(fn(self.dll,'fixture_link_void_initialize',Q,P),P).value)
  entry=C.cast(fn(self.dll,'fixture_link_void_entry',Q,P,P),P).value
  c=self.canonical_ids
  mn=self.static_target([c['Object'],c['I'],c['Object']],c['V'],entry=entry)
  self.put64(self.link_state,24,self.other);self.put64(self.link_state,32,mn)
  return mn
 def publish_void(self):
  c=self.canonical_ids;return self.publish(2,[c['Object'],c['I'],c['Object'],c['MemberName']],c['V'])
 def void_site(self):
  c=self.canonical_ids;return self.site([c['Object'],c['I'],c['Object']],c['V'],mode=3)
 def link_void(self,mn,value=123,*,ctx=None):
  argv=(Q*4)(self.other,value,self.third,mn);site=self.void_site()
  return fn(self.dll,'boom_mhn_link_static_external',Q,P,P,P,P)(C.byref(ctx or self.ctx),argv,C.addressof(site),C.addressof(self.exact_pool))


def run_void_cases(rt,make):
 rows=[]
 def case(name,body):
  f=make(name);details=body(f);f.no_leaks();f.ctx.kind=f.ctx.pending=0;f.close()
  row=dict(case=name,verified=True,**details);rows.append(row);print(json.dumps(row),flush=True)
 def positive(f):
  mn=f.void_target();f.publish_void();f.ctx.pc=611;f.ctx.method=612;f.ctx.depth=4;f.ctx.opaque=0xfedcba9876543210
  before=bytes(f.ctx);records=bytes(f.intrinsic_records);used=U.from_address(C.addressof(f.intrinsic_owner)+68).value
  for value in (0x80000001,0x7fffffff):
   check(f.link_void(mn,value)==0 and bytes(f.ctx)==before,'V returns no value with exact32byte Context')
   check([Q.from_address(C.addressof(f.link_state)+i).value for i in (104,112,120)]==[f.other,value,f.third],'Object/int/Object raw argument order')
   check(U.from_address(f.third).value==value,'controlled void side effect proves raw entry executed')
  check(U.from_address(C.addressof(f.link_state)+4).value==1 and U.from_address(C.addressof(f.link_state)+8).value==2,'initializer once, target twice')
  check(bytes(f.intrinsic_records)==records and U.from_address(C.addressof(f.intrinsic_owner)+68).value==used,'existing V record reused without mutation')
  return dict(requests=2,descriptor='LIOM->V',actual_target_RAX_non_oop_sentinel_ignored=True,void_not_oop=True,raw_int_bits_preserved=True)
 case('published_LIOM_V_no_result_and_three_user_arguments',positive)
 def missing(f):
  mn=f.void_target();before=(bytes(f.intrinsic_records),bytes(f.owner_roots),bytes(f.intrinsic_owner))
  check(f.link_void(mn)==0 and f.ctx.kind==20,'missing V key rejected')
  check((bytes(f.intrinsic_records),bytes(f.owner_roots),bytes(f.intrinsic_owner))==before,'cache miss no publisher/root/lease change')
  check(U.from_address(C.addressof(f.link_state)+4).value==0 and U.from_address(C.addressof(f.link_state)+8).value==0,'no init or target on miss')
  return dict(requests=1,no_auto_publication=True)
 case('void_missing_key_stays_readonly',missing)
 def distinct(f):
  mn=f.void_target();c=f.canonical_ids;f.publish(2,[c['Object'],c['I'],c['Object'],c['MemberName']],c['Object'])
  records=bytes(f.intrinsic_records)
  check(f.link_void(mn)==0 and f.ctx.kind==20,'Object result key cannot satisfy V request')
  check(bytes(f.intrinsic_records)==records and U.from_address(C.addressof(f.link_state)+8).value==0,'wrong-return key untouched/no target')
  return dict(requests=1,full_return_signature_distinct=True)
 case('Object_key_does_not_match_void_key',distinct)
 def gc(f):
  mn=f.void_target();f.publish_void();f.put32(f.link_state,0,3)
  check(f.link_void(mn,0xdeadbeef)==0 and not f.ctx.kind,'void callback with two actual collector calls')
  check(all(U.from_address(C.addressof(f.link_state)+off).value==1 for off in (56,60,64,68,160,164)),'all Object/MN/third references survive initializer and target GC')
  contains=fn(rt,'boom_heap_contains',U,P,P)
  freed=fn(rt,'boom_heap_collect',Q,P,P,U)(f.heap,C.addressof(f.owner_roots),8192)
  check(freed!=0xffffffffffffffff and all(contains(f.heap,x)==0 for x in (f.other,mn,f.third)),'finally removes all per-call argument and MemberName roots')
  return dict(requests=1,actual_collections=3,three_managed_arguments_alive_across_callbacks=True,withdrawal_reclaims_inputs=True)
 case('void_initializer_target_GC_and_root_withdrawal',gc)
 def pending(f):
  mn=f.void_target();f.publish_void();pending=type(f.ctx)(32,901,902,9,f.third,0x1234567890abcdef)
  raw=bytes(pending)
  for index,value in enumerate(struct.unpack('<4Q',raw)):f.put64(f.link_state,128+index*8,value)
  f.put32(f.link_state,0,8)
  check(f.link_void(mn)==0 and bytes(f.ctx)==raw,'target pending preserves complete Context32')
  return dict(requests=1,pending32_preserved=True)
 case('void_target_pending_preserves_Context32',pending)
 def incoming(f):
  mn=f.void_target();f.publish_void();f.ctx.kind=32;f.ctx.pc=611;f.ctx.method=612;f.ctx.depth=4;f.ctx.pending=f.third;f.ctx.opaque=0xfedcba9876543210
  raw=bytes(f.ctx);records=bytes(f.intrinsic_records)
  check(f.link_void(mn)==0 and bytes(f.ctx)==raw and bytes(f.intrinsic_records)==records,'incoming pending untouched')
  check(U.from_address(C.addressof(f.link_state)+8).value==0,'pending does not call target')
  return dict(requests=1,pending32_preserved=True)
 case('void_incoming_pending_preserves_Context32',incoming)
 def wrong_sort(f):
  mn=f.void_target();f.publish_void();f.sorts[f.canonical_ids['V']]=1
  check(f.link_void(mn)==0 and f.ctx.kind==7,'wrong canonical void sort rejected before lookup/callback')
  check(U.from_address(C.addressof(f.link_state)+8).value==0,'corrupt type sort no target')
  f.sorts[f.canonical_ids['V']]=10
  return dict(requests=1,invalid_V_sort_rejected=True)
 case('void_canonical_sort_guard',wrong_sort)
 return rows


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
 refs=[artifact(p)for p in (__file__,args.fixture_assembly,OLD.__file__,cp,vp,fp)]
 refs += [unit[k]for k in ('assembly','canonical_assembly','object','canonical_object')]
 refs += [fixture[k]for k in ('actual_image','canonical_image','runtime')]+fixture['fixture_objects']
 refs += [n['receipt']for n in native]
 return dict(verified=True,production_candidate=artifact(cp),production_verification=artifact(vp),production_object=unit['object'],fixture_verification=artifact(fp),fixture=fixture,recorded_native=native,inputs=refs,
  historical_JSON_provenance_bound_without_recursive_Source_or_old_formal_hash_validation=True)

def run_cases(rt,make_fixture,suite):
 return (OLD.run_smoke_cases(rt,make_fixture)if suite in('smoke','all')else[])+(run_void_cases(rt,make_fixture)if suite in('void','all')else[])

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
  expected={'smoke':(3,4),'void':(7,8),'all':(10,12)}[args.suite]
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
 parser.add_argument('--suite',choices=('smoke','void','all'),default='all')
 parser.add_argument('--validate-inputs-only',action='store_true',help='Bind current direct inputs and sealed prior native receipts without DLL load')
 main(parser.parse_args())
