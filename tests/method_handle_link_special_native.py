"""Static linkToSpecial native regressions with explicit existing ASM artifacts.

The actual packet shape is LLILM->V in a controlled fixture namespace. Targets
are controlled raw Java ABI callbacks. The original captured tail RMN and full
Java/game execution are deliberately outside this component test's claim.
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
import time
import traceback
sys.dont_write_bytecode=True

def installed_root():
 for directory in Path(__file__).resolve().parents:
  if (directory/'tests/method_handle_special_dispatch_native.py').is_file() and (directory/'native').is_dir():return directory
 raise RuntimeError('Installed normal Special fixture/project root not found')
ROOT=installed_root()
FIXTURE_HELPER=Path(__file__).with_name('fixtures')/'mhn_link_special.py'
FIXTURE_ASSEMBLY=ROOT/'tests/fixtures/mhn_special_dispatch.asm'
spec=importlib.util.spec_from_file_location('link_special_formal_protocol_fixture',FIXTURE_HELPER)
HELPER=importlib.util.module_from_spec(spec);spec.loader.exec_module(HELPER)
Fixture=HELPER.Fixture
P,Q,U,fn,check=HELPER.P,HELPER.Q,HELPER.U,HELPER.fn,HELPER.check

def run_cases(rt,make):
 results=[]
 def case(name,body):
  f=make(name);details=body(f);f.no_leaks();f.ctx.kind=f.ctx.pending=0;f.close()
  row=dict(case=name,verified=True,**details);results.append(row);print(json.dumps(row),flush=True)
 def ordinary(f):
  f.prepare_shape();f.ctx.pc=631;f.ctx.method=632;f.ctx.depth=4;f.ctx.opaque=0xfedcba9876543210;before=bytes(f.ctx)
  snapshot=bytes(f.intrinsic_records);count=U.from_address(C.addressof(f.intrinsic_owner)+68).value
  for value in (0x80000001,0x7fffffff):
   check(f.exact_call(value)==0 and bytes(f.ctx)==before,'ordinary canonical REF7 LLILM->V, no oop result and exact Context32')
   observed=[Q.from_address(C.addressof(f.typed_state)+64+8*i).value for i in range(4)]
   check(observed==[f.other,f.a,value,f.b],'receiver,Object,int,Object declaration order; trailing MN removed')
  check(bytes(f.intrinsic_records)==snapshot and U.from_address(C.addressof(f.intrinsic_owner)+68).value==count,'signature invocation is readonly, reuses record')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==0,'ordinary invokespecial does not initialize holder')
  return dict(requests=2,shape='LLILM->V',actual_MHVR_query_RMN_MHCT=True,non_oop_RAX_sentinel_discarded=True,ordinary_holder_not_initialized=True)
 case('exact_979_shape_ordinary_REF7_raw_I_and_void',ordinary)
 def ctor(f):
  member=f.legacy_target(True);f.publish_special((2,4939),28);key=f.signature(3,[2,4939],28)
  f.put64(f.typed_state,16,0xbad0bad0bad0bad0)
  check(f.signature_call((f.other,member),key)==0 and not f.ctx.kind,'constructor Special V still works through same published-key bridge')
  check(Q.from_address(C.addressof(f.typed_state)+64).value==f.other,'constructor reuses exact receiver')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==1,'original constructor holder ensure remains')
  return dict(requests=1,constructor_REF7=True,existing_receiver=True,actual_979_tail_inferred_to_be_ctor=False)
 case('existing_constructor_domain_same_signature_bridge',ctor)
 def missing(f):
  f.prepare_shape(publish=False);before=(bytes(f.intrinsic_owner),bytes(f.intrinsic_records),bytes(f.owner_roots))
  check(f.exact_call()==0 and f.ctx.kind==20,'missing full Special signature key rejected')
  check((bytes(f.intrinsic_owner),bytes(f.intrinsic_records),bytes(f.owner_roots))==before,'no publication/roots/lease mutation on miss')
  check(Q.from_address(C.addressof(f.typed_state)).value==0,'missing key never calls target')
  return dict(requests=1,no_auto_publication=True)
 case('missing_979_key_has_no_publisher_or_target',missing)
 def gc(f):
  f.prepare_shape();f.put32(f.typed_state,12,2);f.put64(f.typed_state,40,f.a)
  check(f.exact_call()==0 and not f.ctx.kind,'raw target actual GC while returning void')
  contains=fn(rt,'boom_heap_contains',U,P,P)
  check(all(contains(f.heap,x)==1 for x in (f.other,f.a,f.b,f.member_value)),'receiver/two ref args/control survived callback collector')
  check(U.from_address(C.addressof(f.typed_state)+60).value>=4,'at least receiver/two Object/MN roots; void has no result root')
  freed=fn(rt,'boom_heap_collect',Q,P,P,U)(f.heap,C.addressof(f.owner_roots),8192)
  check(freed!=0xffffffffffffffff and all(contains(f.heap,x)==0 for x in (f.other,f.a,f.b,f.member_value)),'per-call roots withdrawn, managed inputs reclaimed without native stack assumption')
  return dict(requests=1,actual_callback_GC=True,required_reference_inputs=4,callback_observed_root_cells=U.from_address(C.addressof(f.typed_state)+60).value,argument_and_MN_liveness=True,root_withdrawal_counterproof=True)
 case('979_shape_real_GC_and_withdrawal',gc)
 def pending(f):
  f.prepare_shape();f.put32(f.typed_state,12,1)
  expected=struct.pack('<4I2Q',32,701,702,9,f.a,0x1122334455667788)
  C.memmove(C.addressof(f.typed_state)+320,expected,32)
  check(f.exact_call()==0 and bytes(f.ctx)==expected,'raw target preserves full pending Context32')
  return dict(requests=1,Context32_exact=True)
 case('979_shape_target_pending_preserved',pending)
 def incoming(f):
  f.prepare_shape();f.ctx.kind=32;f.ctx.pc=711;f.ctx.method=712;f.ctx.depth=8;f.ctx.pending=f.a;f.ctx.opaque=0xfedcba9876543210;before=bytes(f.ctx)
  check(f.exact_call()==0 and bytes(f.ctx)==before and Q.from_address(C.addressof(f.typed_state)).value==0,'incoming pending prevents query/call and stays exact')
  return dict(requests=1,Context32_exact=True)
 case('979_shape_incoming_pending_preserved',incoming)
 def unavailable(f):
  f.prepare_shape(unavailable=1)
  check(f.exact_call()==0 and f.ctx.kind==20 and Q.from_address(C.addressof(f.typed_state)).value==0,'source signature-unavailable cannot become callable')
  return dict(requests=1,signature_gap_retained=True)
 case('ordinary_signature_gap_stays_unsupported',unavailable)
 def receiver(f):
  f.prepare_shape();args=(0,f.a,1,f.b,f.member_value)
  check(f.signature_call(args,f.sig)==0 and f.ctx.kind==4,'null existing receiver gives original builtin4')
  check(Q.from_address(C.addressof(f.typed_state)).value==0,'no receiver replacement allocation/call')
  return dict(requests=1,null_receiver_not_allocated=True)
 case('null_receiver_does_not_allocate_replacement',receiver)
 return results

def artifact(path):
 p=Path(path).resolve(strict=True)
 with p.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
 return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))

def checked(ref):
 check(isinstance(ref,dict)and set(ref)=={'path','digest'}and isinstance(ref['digest'],dict)and set(ref['digest'])=={'size','sha256'},'Exact artifact path/size/SHA256 required')
 check(artifact(ref['path'])==ref,'Direct input differs: '+str(ref['path']))
 return ref

def read(path):return json.loads(Path(path).read_bytes())

def save(path,value):
 with Path(path).open('x',encoding='utf8',newline='\n')as stream:json.dump(value,stream,indent=2);stream.write('\n')
 return artifact(path)

def validate_inputs(args):
 cp,vp,bp,bv,fp=map(Path,(args.production_candidate,args.production_verification,args.bridge_candidate,args.bridge_verification,args.fixture_verification))
 candidate,verification,bridge_candidate,bridge_verification,fixture=map(read,(cp,vp,bp,bv,fp))
 check(verification['verified']and verification['complete_COFF_equal']and verification['candidate']==artifact(cp),'Exact typed Special production candidate/COFF proof required')
 check(len(candidate['units'])==1,'Single existing typed Special unit required')
 unit=candidate['units'][0]
 check(unit['role']=='mhn-intrinsic-typed-dispatch'and 'boom_mhn_intrinsic_dispatch_special'in unit['exports'],'Existing typed Special export required')
 check(bridge_verification['verified']and bridge_verification['complete_COFF_equal']and bridge_verification['candidate']==artifact(bp),'Exact existing signature bridge candidate/COFF proof required')
 bridges=[u for u in bridge_candidate['units']if u['role']=='mhn-intrinsic-signature-call-bridge']
 check(len(bridges)==1,'Unique signature call bridge required');bridge=bridges[0]
 check('boom_mhn_intrinsic_signature_invoke'in bridge['exports'],'Existing signature bridge export required')
 check(fixture['verified']and fixture['complete_PE_byte_equal']and fixture['all_existing_production_objects_reused'],'Complete actual/canonical linked fixture required')
 check(fixture['production_candidate']==artifact(cp)and fixture['production_verification']==artifact(vp)and fixture['production_object']==unit['object'],'Fixture must bind the exact existing typed Special component')
 check(fixture['signature_bridge_candidate']==artifact(bp)and fixture['signature_bridge_verification']==artifact(bv)and fixture['signature_bridge_unit']==bridge,'Fixture must bind the exact existing signature bridge')
 old_ref=checked(fixture['existing_complete_fixture']);old=read(old_ref['path'])
 check(old['verified']and old['complete_fixture_COFF_equal']and old['complete_PE_byte_equal']and old['production_object']==unit['object'],'Original complete Special fixture evidence required')
 check(artifact(args.fixture_assembly)['digest']==old['fixture_assembly']['digest'],'Maintained existing ASM metadata helper differs from its exact compiled source')
 direct=[]
 for component in(unit,bridge):
  for key in('assembly','canonical_assembly','object','canonical_object'):direct.append(checked(component[key]))
 for key in('actual_image','canonical_image','runtime'):direct.append(checked(fixture[key]))
 check(fixture['actual_image']['digest']==fixture['canonical_image']['digest'],'Complete fixture DLL images differ')
 for ref in old['fixture_objects']:direct.append(checked(ref))
 if args.fixture_dll:check(artifact(args.fixture_dll)['digest']==fixture['actual_image']['digest'],'Explicit fixture DLL differs')
 if args.runtime_dll:check(artifact(args.runtime_dll)['digest']==fixture['runtime']['digest'],'Explicit runtime DLL differs')
 native=[]
 for path in args.native_verification:
  receipt=read(path)
  check(receipt['verified']and receipt['all_owners_heaps_closed']and receipt['inputs_before_after_equal'],'Recorded native receipt must be complete and clean')
  check(receipt['production_candidate']==artifact(cp)and receipt['production_verification']==artifact(vp)and receipt['production_object']==unit['object'],'Recorded native typed Special object identity differs')
  check(receipt['signature_bridge_unit']==bridge and receipt['fixture_verification']==artifact(fp),'Recorded native bridge/fixture identity differs')
  check((receipt['case_count'],receipt['request_count'])==(8,9),'Recorded complete suite must contain exactly eight groups/nine requests')
  native.append(artifact(path))
 refs=[artifact(path)for path in(__file__,FIXTURE_HELPER,HELPER.OLD.__file__,args.fixture_assembly,cp,vp,bp,bv,fp)]+[old_ref]+direct+native
 return dict(verified=True,production_candidate=artifact(cp),production_verification=artifact(vp),production_object=unit['object'],signature_bridge_unit=bridge,
  fixture_verification=artifact(fp),fixture=fixture,recorded_native=native,inputs=refs,
  historical_receipts_bound_without_recursive_Source_or_old_formal_hash_validation=True)

def main(args):
 out=args.output;out.mkdir(parents=True,exist_ok=False);refs=[];started=time.monotonic()
 try:
  admitted=validate_inputs(args);refs=admitted['inputs']
  if args.validate_inputs_only:
   check(all(artifact(ref['path'])==ref for ref in refs),'Direct inputs changed during validation')
   print(json.dumps(save(out/'verification.json',dict(admitted,inputs_before_after_equal=True,no_DLL_load_or_native_rerun_or_ML64=True))),flush=True);return
  fixture=admitted['fixture'];runtime=Path(args.runtime_dll or fixture['runtime']['path']);image=Path(args.fixture_dll or fixture['actual_image']['path'])
  save(out/'owned-job.json',dict(pid=os.getpid(),requires_owned_external_timeout_seconds=45,whole_VM=False))
  with os.add_dll_directory(str(runtime.parent)):
   rt=C.WinDLL(str(runtime))
   def make(name):
    directory=out/name;directory.mkdir();dll=directory/'special-call.dll';shutil.copyfile(image,dll);return Fixture(rt,C.WinDLL(str(dll)))
   cases=run_cases(rt,make)
  check((len(cases),sum(case['requests']for case in cases))==(8,9),'Exact complete eight-group/nine-request suite required')
  check(all(artifact(ref['path'])==ref for ref in refs),'Direct inputs changed during native execution')
  result=dict(verified=True,production_candidate=admitted['production_candidate'],production_verification=admitted['production_verification'],production_object=admitted['production_object'],
   signature_bridge_unit=admitted['signature_bridge_unit'],fixture_verification=admitted['fixture_verification'],cases=cases,case_count=8,request_count=9,
   all_owners_heaps_closed=True,inputs_before_after_equal=True,inputs=refs,elapsed_seconds=time.monotonic()-started,
   actual_979_packet_shape_tested_in_controlled_namespace=True,original_979_tail_RMN_target_not_observed_or_executed=True,
   controlled_raw_Java_targets=True,production_kernels_not_changed=True,whole_VM_or_game_executed=False)
  print(json.dumps(save(out/'verification.json',result)),flush=True)
 except BaseException as error:save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),inputs=refs));raise

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 for name in('production-candidate','production-verification','bridge-candidate','bridge-verification','fixture-verification','output'):
  parser.add_argument('--'+name,type=Path,required=True)
 parser.add_argument('--fixture-assembly',type=Path,default=FIXTURE_ASSEMBLY)
 parser.add_argument('--fixture-dll',type=Path)
 parser.add_argument('--runtime-dll',type=Path)
 parser.add_argument('--native-verification',type=Path,action='append',default=[])
 parser.add_argument('--validate-inputs-only',action='store_true',help='Validate exact direct inputs and sealed native receipt without loading any DLL')
 main(parser.parse_args())
