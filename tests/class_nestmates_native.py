"""Frozen Reflection.areNestMates native regression fixtures.

All game-facing behavior comes from explicit production service/facade objects.
VM metadata is controlled; managed Class fields are written by the existing ASM
runtime/builders. Reflection initializer and Trace observers are controlled
fixture callbacks, not original Java/Trace runtime execution. Raw JNI defensive
NULL/primitive/array cases do not replace the public Class Java shortcuts.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import types
sys.dont_write_bytecode=True

def installed_root():
    for root in Path(__file__).resolve().parents:
        if (root/'Cargo.toml').is_file() and (root/'tests/method_handle_constructor_resolve_native.py').is_file():
            return root
    raise ValueError('Installed formal constructor fixture/project root required')

ROOT=installed_root()
s=importlib.util.spec_from_file_location('nestmates_formal_constructor_fixture',ROOT/'tests/method_handle_constructor_resolve_native.py')
B=importlib.util.module_from_spec(s);s.loader.exec_module(B)
P,Q,U,fn,check,T=B.P,B.Q,B.U,B.fn,B.check,B.T
Ptr=P
F=types.SimpleNamespace(B=B)
FIXTURE_ASSEMBLY_PATH=ROOT/'tests/fixtures/class_nestmates.asm'

class CanonicalFixture(B.Fixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  mapping=(C.c_ubyte*64).in_dll(dll,'boom_runtime_type_map')
  C.memmove(C.addressof(mapping),C.addressof(self.rmap),48)
  self.rmap=mapping
  for obj,off in((self.jcls,40),(self.pool,24),(self.opool,88)):
   self.put64(obj,off,C.addressof(mapping))
  # Source-correct Object classification: class1 with root marker1.
  self.put32(self.type_by_id[4591],8,1);self.put32(self.type_by_id[4591],12,1)
  # Valid canonical array mirrors still use the actual JCLS component protocol.
  self.put32_at(C.addressof(self.records)+58257*48,8,2)
  self.requests=0
 def query(self,left=None,right=None,*,ctx=None,pool=None,op=0,entry='service'):
  self.requests+=1
  a=(Q*2)(self.target if left is None else left,self.caller if right is None else right)
  if entry=='facade':return fn(self.dll,'boom_m117034',U,P,P)(C.byref(ctx or self.ctx),a)
  if entry=='leaf':return fn(self.dll,'boom_m117034_native',U,P,P)(C.byref(ctx or self.ctx),a)
  if entry=='external':return fn(self.dll,'boom_class_are_nestmates_external',U,P,P)(C.byref(ctx or self.ctx),a)
  rom=C.addressof((C.c_ubyte*64).in_dll(self.dll,'boom_class_nest_pool'))if pool is None else pool
  return fn(self.dll,'boom_class_nestmates_service',U,P,P,P,U)(C.byref(ctx or self.ctx),a,rom,op)

class Fixture(CanonicalFixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  for ident in(111959,111960,52041):self.put32_at(C.addressof(self.class_records)+ident*64,12,975)

def run_cases(rt,make,smoke_only=False):
 results=[]
 def case(name,body):
  f=make(name)
  try:
   extra=body(f)or{}
   check(f.users()==0 and U.from_address(C.addressof(f.owner)+80).value==0,'query did not open owner/root resources')
   f.clear();f.close()
   result=dict(case=name,passed=True,requests=f.requests,all_owners_heaps_closed=True,**extra)
   results.append(result);print(json.dumps(result),flush=True)
  except BaseException:
   print('CONTEXT',bytes(f.ctx).hex(),flush=True);raise
 def actual(f):
  f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=72,129864,31,0x8877665544332211
  before=bytes(f.ctx);state=C.string_at(f.heap,128);roots=bytes(f.owner_roots);jroots=bytes(f.class_roots)
  check(f.query()==1 and bytes(f.ctx)==before,'real actual canonical pair111959/52041')
  check(C.string_at(f.heap,128)==state and bytes(f.owner_roots)==roots and bytes(f.class_roots)==jroots,'no heap/root/cache publication')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==0 and U.in_dll(f.dll,'fixture_rmn_initializations').value==0,'no represented Class or RMN initialization')
  return dict(canonical_type_IDs=[111959,52041],nest_host=52041,boolean=True,all32_Context_bytes_preserved=True,no_allocation_or_new_roots=True)
 case('actual_pair_hidden_nestmate_to_original_host',actual)
 def facade(f):
  f.ctx.pc,f.ctx.method,f.ctx.opaque=263,129858,0x1234567887654321;before=bytes(f.ctx)
  check(f.query(entry='facade')==1 and bytes(f.ctx)==before,'actual production standard facade execution')
  check(U.in_dll(f.dll,'fixture643_reflection_initializations').value==1 and
        U.in_dll(f.dll,'fixture643_trace_enters').value==1 and U.in_dll(f.dll,'fixture643_trace_leaves').value==1 and
        U.in_dll(f.dll,'fixture643_trace_valid').value==1,'controlled ensure/trace protocol')
  check(f.query(entry='leaf')==1 and f.query(entry='external')==1,'raw native leaf/external use same readonly service')
  return dict(frozen_production_facade_executed=True,controlled_Reflection_initializer=True,controlled_trace=True,
   original_Reflection_Java_initializer_executed=False,original_Trace_runtime_executed=False)
 case('standard_native_facade_raw_leaf_and_external_entry',facade)
 if smoke_only:return results
 def unrelated(f):
  other=f.mirror(111960);f.put32_at(C.addressof(f.class_records)+111960*64,16,111960)
  before=bytes(f.ctx);check(f.query(right=other)==0 and bytes(f.ctx)==before,'different complete nests false')
 case('different_complete_source_nests_false',unrelated)
 def same(f):
  check(f.query(right=f.target)==1 and not f.ctx.kind,'same ordinary complete source class')
  obj=f.mirror(4591);check(f.query(left=obj,right=obj)==1 and not f.ctx.kind,'Object root type1 marker1')
  return dict(defensive_same_instance_Class_result=True,public_wrapper_not_replaced=True)
 case('same_instance_Class_and_Object_root_marker',same)
 def interface(f):
  f.put32(f.type_by_id[111960],8,2)
  f.put32_at(C.addressof(f.class_records)+111960*64,4,0x601)
  f.put32_at(C.addressof(f.class_records)+111960*64,16,111960)
  mirror=f.mirror(111960);check(f.query(left=mirror,right=mirror)==1,'interface kind2 is InstanceKlass')
  check(f.query(right=mirror)==0 and not f.ctx.kind,'interface own nest differs from class host')
  return dict(TYPE_kind=2,interface_InstanceKlass_admitted=True)
 case('interface_TYPE2_classifies_as_InstanceKlass',interface)
 def raw(f,which):
  value=0 if which=='NULL'else f.mirror(109944 if which=='primitive_void'else 58257)
  before=bytes(f.owner_roots);got=f.query(left=value)
  check(got==0 and f.ctx.kind==(4 if which=='NULL'else 20) and bytes(f.owner_roots)==before,'finite defensive raw-native rejection '+which)
  return dict(outside_original_raw_JNI_contract=True,Context_kind=f.ctx.kind,public_Class_shortcut_not_claimed=True)
 for which in('NULL','primitive_void','array'):case('raw_native_defensive_'+which,lambda f,w=which:raw(f,w))
 def pending(f,kind):
  f.ctx.kind,f.ctx.pc,f.ctx.method,f.ctx.depth=kind,11,22,33;f.ctx.pending=f.target;f.ctx.opaque=0x123456789abcdef0
  before=bytes(f.ctx);check(f.query()==0 and bytes(f.ctx)==before,'incoming pending32/opaque preserved')
 for kind in(32,0):case('pending_kind'+str(kind)+'_all32_Context_preserved',lambda f,k=kind:pending(f,k))
 def known(f,which):
  if which=='left_status2':obj,off,value=f.class_records,111959*64+20,2;expected=20
  elif which=='right_status2':obj,off,value=f.class_records,52041*64+20,2;expected=20
  elif which=='unusable':obj,off,value=f.class_records,111959*64+44,0;expected=20
  elif which=='host_oob':obj,off,value=f.class_records,111959*64+16,f.cap;expected=7
  elif which=='host_chain':obj,off,value=f.class_records,52041*64+16,111960;expected=7
  elif which=='package':obj,off,value=f.class_records,111959*64+12,999;expected=7
  elif which=='loader':obj,off,value=f.class_records,111959*64+8,1;expected=20
  elif which=='TYPE_magic':obj,off,value=f.type_by_id[111959],0,0;expected=7
  elif which=='TYPE_unknown':obj,off,value=f.type_by_id[111959],8,4;expected=20
  else:raise AssertionError(which)
  f.put32(obj,off,value);check(f.query()==0 and f.ctx.kind==expected,'source status/host/type rejection '+which)
  return dict(unsupported_not_false=f.ctx.kind!=0,Context_kind=f.ctx.kind)
 for which in('left_status2','right_status2','unusable','host_oob','host_chain','package','loader','TYPE_magic','TYPE_unknown'):
  case('reject_source_'+which,lambda f,w=which:known(f,w))
 def order(f):
  f.put32_at(C.addressof(f.class_records)+111959*64,20,2)
  check(f.query(right=f.other)==0 and f.ctx.kind==20,'left unsupported precedes invalid right Class typeid')
 case('left_nest_failure_precedes_right_mirror_validation',order)
 def fake(f):
  p=fn(rt,'boom_object_new',Ptr,Ptr,Ptr,Ptr)(f.heap,C.addressof(f.class_layout),C.byref(f.ctx))
  check(p and not f.ctx.kind,'normal Class-layout shaped object')
  check(f.query(left=p)==0 and f.ctx.kind==7,'normal shape without canonical reverse identity rejected')
 case('fake_normal_Class_layout_without_reverse_identity',fake)
 def domain(f,which):
  if which=='JCLS_pointer':obj,off=f.pool,32;replacement=f.buffer(C.string_at(C.addressof(f.jcls),144));value=C.addressof(replacement)
  elif which=='RTYP_pointer':obj,off=f.pool,24;replacement=f.buffer(C.string_at(C.addressof(f.rmap),64));value=C.addressof(replacement)
  elif which=='epoch':obj,off=f.opool,48;value=f.epoch+1
  elif which=='capacity':obj,off=f.pool,208;value=f.cap-1
  else:raise AssertionError(which)
  width=4 if which=='capacity'else 8;old=(U if width==4 else Q).from_address(C.addressof(obj)+off).value
  (f.put32 if width==4 else f.put64)(obj,off,value)
  try:check(f.query()==0 and f.ctx.kind==7,'exact metadata domain rejection '+which)
  finally:(f.put32 if width==4 else f.put64)(obj,off,old)
 for which in('JCLS_pointer','RTYP_pointer','epoch','capacity'):
  case('reject_same_value_different_domain_'+which,lambda f,w=which:domain(f,w))
 def operation(f):
  check(f.query(op=1)==0 and f.ctx.kind==7,'unknown operation');f.clear()
  rom=(C.c_ubyte*64).in_dll(f.dll,'boom_class_nest_pool');copy=f.buffer(bytes(rom))
  check(f.query(pool=C.addressof(copy))==0 and f.ctx.kind==7,'same value other readonly pool identity rejected')
 case('finite_operation_and_exact_JNST_pool_identity',operation)
 def noalloc(f):
  roots=bytes(f.class_roots),bytes(f.owner_roots);heap=C.string_at(f.heap,128)
  for _ in range(32):check(f.query()==1,'repeat source relation')
  check(roots==(bytes(f.class_roots),bytes(f.owner_roots)) and heap==C.string_at(f.heap,128),'read-only query heap/root exact')
 case('repeated_query_zero_heap_or_root_changes',noalloc)
 def os_threads(f):
  barrier=threading.Barrier(4);found=[];errors=[]
  def work():
   try:
    ctx=F.B.F.T.B.Context();barrier.wait(5);values=[f.query(ctx=ctx)for _ in range(16)];found.append((ctx.kind,values))
   except BaseException as e:errors.append(repr(e))
  ts=[threading.Thread(target=work)for _ in range(4)]
  for t in ts:t.start()
  for t in ts:t.join(5)
  check(not errors and all(not t.is_alive()for t in ts)and len(found)==4 and all(k==0 and v==[1]*16 for k,v in found),'four OS readonly canonical queries '+str(errors))
  return dict(OS_threads=4,parallel_requests=64)
 case('four_OS_threads_read_same_immutable_nest_relation',os_threads)
 return results


def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))

def checked(ref):
    check(isinstance(ref,dict) and set(ref)=={'path','digest'} and set(ref['digest'])=={'size','sha256'} and
          artifact(ref['path'])==ref,'Changed direct artifact: '+str(ref))
    return Path(ref['path'])

def save(path,value):
    with Path(path).open('x',encoding='utf8',newline='\n')as stream:
        json.dump(value,stream,indent=2);stream.write('\n')
    return artifact(path)

def validate_inputs(args):
    candidate=json.loads(args.production_candidate.read_text(encoding='utf8'))
    verification=json.loads(args.production_verification.read_text(encoding='utf8'))
    cr,vr=artifact(args.production_candidate),artifact(args.production_verification)
    check(verification['verified'] and verification['candidate']==cr,'Production C/V exact join required')
    units={u['role']:u for u in candidate['units']}
    check(set(units)=={'reflection-nestmates-service','reflection-nestmates-native'},'Exact service/facade pair required')
    service=units['reflection-nestmates-service'];facade=units['reflection-nestmates-native']
    check(set(service['exports'])=={'boom_class_nest_pool','boom_class_are_nestmates_external','boom_class_nestmates_service'} and
          set(facade['exports'])=={'boom_m117034','boom_m117034_native'},'Original native/service exports differ')
    refs=[cr,vr,artifact(args.fixture_verification),artifact(__file__),artifact(FIXTURE_ASSEMBLY_PATH),
          artifact(B.__file__),artifact(B.F.__file__),artifact(ROOT/'tests/method_handle_constructor_native.py')]
    for unit in units.values():
        for key in('assembly','object','canonical_assembly','canonical_object'):
            checked(unit[key]);refs.append(unit[key])
    fixture=json.loads(args.fixture_verification.read_text(encoding='utf8'))
    check(fixture['verified'] and fixture['production_candidate']==cr and fixture['production_verification']==vr and
          fixture['production_service_object']==service['object'] and fixture['production_facade_object']==facade['object'] and
          fixture['complete_fixture_COFF_equal'] and fixture['complete_PE_byte_equal'],'Exact tested fixture/service/facade binding required')
    for key in('actual_image','canonical_image','runtime'):
        checked(fixture[key]);refs.append(fixture[key])
    for ref in fixture['fixture_objects']:
        obj=checked(ref);refs.append(ref);assembly=obj.with_suffix('.asm')
        check(assembly.read_bytes()==FIXTURE_ASSEMBLY_PATH.read_bytes(),'Whole tested fixture ASM replay differs')
        refs.append(artifact(assembly))
    command_path=Path(fixture['actual_image']['path']).with_name('link-command.json')
    refs.append(artifact(command_path));command=json.loads(command_path.read_text(encoding='utf8'))
    for item in command:
        if not item.startswith('/') and Path(item).suffix.lower()in('.obj','.lib','.exe'):refs.append(artifact(item))
    receipts=[]
    for path in args.native_receipt:
        receipt=json.loads(path.read_text(encoding='utf8'));refs.append(artifact(path))
        check(receipt['verified'] and receipt['production_candidate']==cr and receipt['production_verification']==vr and
              receipt['production_objects']==[service['object'],facade['object']] and
              receipt['fixture_verification']==artifact(args.fixture_verification),
              'Native receipt must bind both exact production objects and fixture')
        check(receipt['all_owners_heaps_closed'] and receipt['inputs_before_after_equal'] and
              receipt['groups']==len(receipt['cases']) and receipt['requests']==sum(c['requests']for c in receipt['cases']) and
              all(c['passed'] and c['all_owners_heaps_closed']for c in receipt['cases']),
              'Closed native cases/counts and fresh inputs required')
        for ref in receipt['inputs']:checked(ref);refs.append(ref)
        receipts.append(receipt)
    # Historical source-model trees are not recursively replayed. Current
    # execution inputs, both linked production objects and fixture bytes are.
    return fixture,service,facade,list({r['path']:r for r in refs}.values()),receipts

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in('production-candidate','production-verification','fixture-verification','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--native-receipt',type=Path,action='append',default=[])
    p.add_argument('--validate-inputs-only',action='store_true');args=p.parse_args();out=args.output.resolve()
    check(not out.exists() and any(out.is_relative_to(ROOT/n)for n in('.boom','target','dist')),'Fresh ignored output required')
    fixture,service,facade,refs,receipts=validate_inputs(args);out.mkdir(parents=True)
    cases=[]
    if not args.validate_inputs_only:
        runtime=out/'boom-runtime.dll';shutil.copyfile(fixture['runtime']['path'],runtime)
        with os.add_dll_directory(str(out)):
            rt=C.WinDLL(str(runtime));counter=0
            def make(name):
                nonlocal counter
                path=out/('case-'+str(counter)+'.dll');counter+=1
                shutil.copyfile(fixture['actual_image']['path'],path)
                return Fixture(rt,C.WinDLL(str(path)))
            cases=run_cases(rt,make)
    check(refs==[artifact(r['path'])for r in refs],'Direct inputs changed during validation')
    proof=save(out/'verification.json',dict(verified=True,production_candidate=artifact(args.production_candidate),
        production_verification=artifact(args.production_verification),production_objects=[service['object'],facade['object']],
        fixture_verification=artifact(args.fixture_verification),native_execution_this_run=not args.validate_inputs_only,
        validated_prior_groups=sum(r['groups']for r in receipts),validated_prior_requests=sum(r['requests']for r in receipts),
        groups=len(cases),requests=sum(c['requests']for c in cases),cases=cases,all_owners_heaps_closed=all(c['all_owners_heaps_closed']for c in cases),
        inputs=refs,inputs_before_after_equal=True,controlled_Reflection_initializer_and_Trace_callbacks=True,
        original_Java_Reflection_initializer_executed=False,original_Trace_runtime_executed=False,whole_game_verified=False))
    print(json.dumps(dict(verification=proof)),flush=True)

if __name__=='__main__':main()
