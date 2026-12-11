"""Int-projected Unsafe offsets on the actual assembly heap, not Java/JMH.

Python constructs explicit fixture metadata and reads objects. All allocation,
managed-field stores, atomics, array accesses and collection execute in MASM.
Sparse field inventories are boundary fixtures, not production Source catalogs.
"""
from pathlib import Path
import argparse,ctypes as C,importlib.util,json,os,shutil,struct,threading,time,traceback

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('compact_instance_fixture',ROOT/'tests/unsafe_static_memory_native.py');B=importlib.util.module_from_spec(spec);spec.loader.exec_module(B)
P,Q,U,fn,check=B.P,B.Q,B.U,B.fn,B.check
MASK=(1<<64)-1

class Fixture(B.Fixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll);self.requests=0;self.reference_holder=0
  # The older static fixture never exercised its placeholder primitive row.
  # Supply a real byte-array TypeDesc, not its primitive component descriptor.
  byte=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,0,1,0,0,0,0))
  array=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,3,0,C.addressof(byte),0,0,0))
  count=U.from_address(C.addressof(self.rmap)+8).value;address=Q.from_address(C.addressof(self.rmap)+16).value;rows=bytearray(C.string_at(address,count*40))
  primitive_rows=[i for i in range(count)if struct.unpack_from('<Q',rows,i*40)[0]==264];check(len(primitive_rows)==1,'one fixture byte-array tag')
  struct.pack_into('<QI',rows,primitive_rows[0]*40+8,C.addressof(array),5);storage=self.buffer(bytes(rows));self.put64(self.rmap,16,C.addressof(storage));self.put32(self.rmap,44,0)
  check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'actual byte-array fixture registry')
 def memory(self,action,kind,token,*,base=None,value=0,expected=0,ctx=None,receiver=None,api=None):
  argv=(Q*5)(self.unsafe if receiver is None else receiver,self.other if base is None else base,token,expected if action>=4 else value,value)
  self.requests+=1
  return (api or fn(self.rt,'boom_java_unsafe_memory',Q,P,P,P,U))(C.byref(ctx or self.ctx),argv,C.addressof(self.ufmp),(action<<4)|kind)
 def anchor(self,token,base):
  self.requests+=1
  return fn(self.rt,'boom_java_unsafe_field_address',P,P,P,P,Q)(C.byref(self.ctx),C.addressof(self.ufmp),base,token)
 def reference_field(self,ident=11):
  if not self.reference_holder:
   parent=C.addressof(self.type_by_id[2]);ancestors=self.buffer(struct.pack('<Q',parent))
   self.reference_type=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,1,0,parent,C.addressof(ancestors),1,0))
   self.reference_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,8,1,1))
   count=U.from_address(C.addressof(self.rmap)+8).value;old=Q.from_address(C.addressof(self.rmap)+16).value
   rows=self.buffer(C.string_at(old,count*40)+struct.pack('<QQIIQII',C.addressof(self.reference_layout),C.addressof(self.reference_type),4,0,8,1,0));index=(Q*128)();self.keep.append(index)
   for off,value in [(8,count+1),(40,127),(44,0)]:self.put32(self.rmap,off,value)
   for off,value in [(16,C.addressof(rows)),(32,C.addressof(index))]:self.put64(self.rmap,off,value)
   check(fn(self.rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'actual reference fixture RTYP2')
   self.reference_holder=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.reference_layout),C.byref(self.ctx));check(self.reference_holder and not self.ctx.kind,'actual reference-prefix object')
   Q.in_dll(self.dll,'fixture_instance_layout_pointer').value=C.addressof(self.reference_layout)
  names=self.buffer((''.join('s'+str(i)for i in range(10))+'i0r0').encode('utf-16-le'));self.put64(self.ufmp,64,C.addressof(names));self.put32(self.ufmp,88,24)
  old_ranges=Q.from_address(C.addressof(self.ufmp)+72).value;ranges=self.buffer(C.string_at(old_ranges,self.cap*8));struct.pack_into('<2I',ranges,4*8,ident,1);self.put64(self.ufmp,72,C.addressof(ranges))
  count=ident+1;page_count=(count+1023)//1024;pages=(Q*page_count)();pages[0]=C.addressof(self.pages);self.keep.append(pages)
  target=self.pages if ident<1024 else self.buffer(bytes(65536));pages[ident>>10]=C.addressof(target)
  address=C.cast(fn(self.dll,'fixture_instance_address',P,P,P),P).value
  record=struct.pack('<8I2Q2IQ',4,0,1,9,22,2,8,1,address,0,ident,0,0);C.memmove(C.addressof(target)+(ident&1023)*64,record,64)
  self.put32(self.ufmp,12,count);self.put32(self.ufmp,92,page_count);self.put64(self.ufmp,80,C.addressof(pages))
  return self.reference_holder

def main(args):
 out=args.output.resolve();check(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored project output');out.mkdir(parents=True)
 refs=[];current=[];start=time.monotonic();cases=[]
 try:
  receipt=B.validate_inputs(args);refs=receipt['inputs']+[B.artifact(__file__)]
  if args.baseline_runtime_dll:refs.append(B.artifact(args.baseline_runtime_dll))
  with os.add_dll_directory(str(args.runtime_dll.resolve().parent)):
   rt=C.WinDLL(str(args.runtime_dll.resolve()));baseline=C.WinDLL(str(args.baseline_runtime_dll.resolve()))if args.baseline_runtime_dll else None
   def group(name,body):
    d=out/name;d.mkdir();image=d/'fixture.dll';shutil.copyfile(args.fixture_dll,image);f=Fixture(rt,C.WinDLL(str(image)));current[:]=[name,f]
    details=body(f);check(U.from_address(C.addressof(f.owner)+72).value==U.from_address(C.addressof(f.owner)+80).value==0,'no leaked native lease/scratch')
    f.clear();f.close();current.clear();cases.append(dict(case=name,verified=True,Unsafe_requests=f.requests,**details));print(name+' PASS',flush=True)
   def primitive(f):
    token=0xb80;before=bytes(f.ctx)
    for action in [1,3]:
     check(f.memory(action,5,token,value=0xfedcba98)==0,'int projected put')
     check(f.memory(0 if action==1 else 2,5,token)==(0xfedcba98-0x100000000)&MASK,'int projected get')
    check(f.memory(4,5,token,expected=0,value=1)==0,'CAS mismatch')
    check(f.memory(4,5,token,expected=0xfedcba98,value=1)==1,'CAS success')
    check(f.memory(5,5,token,expected=1,value=2)==1 and f.memory(0,5,token)==2,'CAE actual old value')
    check(f.memory(0,5,f.cookie(10))==2 and bytes(f.ctx)==before,'tagged alias and Context unchanged')
    check(f.anchor(token,f.other)==f.other and not f.ctx.kind,'checked direct compact anchor')
    check(f.memory(1,5,token,value=0x11223344)==0 and f.memory(0,3,token+1)==0x2233,'plain subfield view stays within declared int')
    check(f.memory(2,3,token+1)==0 and f.ctx.kind==20,'unaligned volatile view remains unprovided');f.clear()
    check(f.memory(0,6,token)==0 and f.ctx.kind==7,'wide access cannot escape declared int');f.clear()
    check(f.memory(0,9,token)==0 and f.ctx.kind==7,'reference view cannot alias primitive field');f.clear()
    return dict(plain_volatile_CAS_CAE=True,original_Field64_flags_unchanged=bytes(f.pages)==f.snapshot[0])
   group('compact_instance_int',primitive)
   def narrow(f):
    f.put32(f.pages,10*64+12,2);f.put32(f.pages,10*64+24,1);token=0xb80
    check(f.memory(1,2,token,value=0xfd)==0 and f.memory(0,5,token)==0xfd,'compact source byte projected as zero-padded int')
    check(f.memory(1,5,token,value=0x100)==0 and f.ctx.kind==20,'nonzero virtual padding rejected');f.clear()
    check(f.memory(4,5,token,expected=0xfd,value=0xfe)==1 and f.memory(0,2,token)==MASK-1,'compact narrow int-carrier CAS updates only the byte')
    check(C.string_at(f.other,8)==bytes([0xfe])+bytes(7),'actual neighboring bytes preserved')
    return dict(original_narrow_carrier_algorithm=True,physical_padding_not_written=True)
   group('compact_narrow_int_carrier',narrow)
   def reference(f):
    base=f.reference_field();token=0xc80;before=bytes(f.ctx)
    for action in [1,3]:
     check(f.memory(action,9,token,base=base,value=f.other)==0,'actual compact reference put')
     check(f.memory(0 if action==1 else 2,9,token,base=base)==f.other,'actual compact reference get')
    check(f.memory(4,9,token,base=base,expected=0,value=0)==0,'reference CAS mismatch')
    check(f.memory(4,9,token,base=base,expected=f.other,value=0)==1,'reference CAS success')
    check(f.memory(5,9,token,base=base,expected=0,value=f.other)==0,'reference CAE old null')
    check(f.memory(0,9,f.cookie(11),base=base)==f.other and bytes(f.ctx)==before,'tagged and projected reference aliases')
    check(f.anchor(token,base)==base,'reference direct anchor')
    return dict(real_reference_prefix=True,all_stores_and_atomics_MASM=True)
   group('compact_instance_reference',reference)
   def arrays(f):
    primitive=fn(rt,'boom_array_new',P,P,U,U,P)(f.heap,4096,8,C.byref(f.ctx));check(primitive and not f.ctx.kind,'real byte array')
    counts=(Q*1)(512);reference=fn(rt,'boom_typed_multi_new',P,P,P,P,U,P)(f.heap,counts,C.addressof(f.type_by_id[5206]),1,C.byref(f.ctx));check(reference and not f.ctx.kind,'real typed reference array')
    token=0xb80
    check(f.memory(1,5,token,base=primitive,value=0x11223344)==0 and f.memory(0,5,token,base=primitive)==0x11223344,'field-shaped array byte offset stays an array offset')
    check(f.memory(1,9,token,base=reference,value=f.other)==0 and f.memory(0,9,token,base=reference)==f.other,'field-shaped reference array byte offset')
    check(f.memory(0,9,token,base=primitive)==0 and f.ctx.kind==7,'primitive/reference array kinds remain distinct');f.clear()
    check(not f.anchor(token,reference)and f.ctx.kind==7,'direct field API never accepts array byte offset');f.clear()
    check(f.memory(0,9,token+1,base=reference)==0 and f.ctx.kind==7,'reference array alignment preserved');f.clear()
    check(f.memory(0,5,4095,base=primitive)==0 and f.ctx.kind==7,'array view cannot escape length')
    return dict(compact_field_shape_not_an_array_tag=True,real_primitive_and_reference_arrays=True)
   group('array_offset_domain_disambiguation',arrays)
   def boundaries(f):
    base=f.reference_field();good=0xc80
    check(f.memory(1,9,good,base=base,value=f.other)==0,'establish real reference')
    for token in [0xc7f,0xc81,0xc88,0x1180,0x100000c80,0xffffffff00000c80]:
     check(f.memory(1,9,token,base=base,value=0)==0 and f.ctx.kind==7,'malformed/unknown reference cookie rejected '+hex(token));f.clear()
     check(f.memory(0,9,good,base=base)==f.other,'no rejected store changed object')
    check(f.memory(1,9,0x980,base=base,value=0)==0 and f.ctx.kind==20,'projected static token is not an instance binding');f.clear()
    check(f.memory(1,9,good,base=f.other,value=0)==0 and f.ctx.kind==7,'wrong source receiver layout rejected');f.clear()
    check(f.memory(1,9,good,base=base,value=0x12345000)==0 and f.ctx.kind==7,'foreign reference is not stored');f.clear()
    check(f.memory(0,9,good,base=0x12345000)==0 and f.ctx.kind==7,'foreign base is rejected before dereference');f.clear()
    check(f.memory(0,9,good,base=base,receiver=f.other)==0 and f.ctx.kind==7,'wrong Unsafe receiver rejected');f.clear()
    check(f.memory(0,9,good,base=base,receiver=0)==0 and f.ctx.kind==4,'null Unsafe receiver preserved')
    return dict(source_layout_width_alignment_reference_and_domain_guards=True)
   group('compact_cookie_boundaries',boundaries)
   def signed(f):
    observations=[]
    for ident in [185598,0x800000,0xfffffe]:
     base=f.reference_field(ident);low=((ident+1)<<8)|0x80;token=C.c_int64(C.c_int32(low).value).value&MASK
     check(f.memory(1,9,token,base=base,value=f.other)==0 and f.memory(0,9,token,base=base)==f.other and not f.ctx.kind,'signed int projection at full Field64 ID boundary')
     check(f.anchor(token,base)==base,'signed projected direct anchor')
     if low&0x80000000:
      check(f.memory(1,9,low,base=base,value=0)==0 and f.ctx.kind==7,'noncanonical zero-extended negative int rejected');f.clear()
      check(f.memory(0,9,token,base=base)==f.other,'rejected zero extension wrote no field')
     observations.append(dict(field_id=ident,projected_cookie=hex(token)))
    return dict(sparse_fixture_not_production_inventory=True,field_ID_boundaries=observations)
   group('signed_int_and_Field64_ID_boundaries',signed)
   def abi1(f):
    base=f.reference_field();f.put32(f.ufmp,4,1);f.put64(f.ufmp,112,0x55464c4400000000);tag=0x55464c440000000c
    check(f.memory(1,9,tag,base=base,value=f.other)==0 and f.memory(0,9,tag,base=base)==f.other,'original ABI1 tagged field retained')
    check(f.memory(1,9,12,base=base,value=0)==0 and f.ctx.kind==7,'ABI1 does not accept int-projected ABI2 token');f.clear()
    check(f.memory(0,9,tag,base=base)==f.other,'ABI1 rejection preserves field')
    return dict(ABI1_not_reinterpreted_as_ABI2=True)
   group('original_tagged_ABI1',abi1)
   def context(f):
    base=f.reference_field();f.memory(1,9,0xc80,base=base,value=f.other)
    f.ctx.kind=23;f.ctx.pending=f.other;f.ctx.pc=123;f.ctx.method=456;f.ctx.depth=7;f.ctx.opaque=0x1122334455667788;before=bytes(f.ctx)
    check(f.memory(1,9,0xc80,base=base,value=0)==0 and bytes(f.ctx)==before,'existing first failure is preserved')
    f.clear();check(f.memory(0,9,0xc80,base=base)==f.other,'failed Context performed no store')
    f.ctx.pending=f.other;before=bytes(f.ctx)
    check(f.memory(1,9,0xc80,base=base,value=0)==0 and bytes(f.ctx)==before,'pending-only memory Context is preserved')
    check(not f.anchor(0xc80,base)and bytes(f.ctx)==before,'pending-only direct address Context is preserved');f.clear()
    return dict(incoming_error_Context32_exact=True)
   group('first_error_Context_preserved',context)
   def gc(f):
    base=f.reference_field();fn(f.dll,'fixture_register_runtime_roots',None,P,P)(f.unsafe,base)
    check(f.memory(1,9,0xc80,base=base,value=f.other)==0,'store sole referent through compact Unsafe offset')
    collect=fn(rt,'boom_heap_collect',Q,P,P,U);contains=fn(rt,'boom_heap_contains',U,P,P);freed=[]
    for _ in range(2):
     n=collect(f.heap,C.addressof(f.roots),4);check(n!=MASK and contains(f.heap,f.other)==1 and f.memory(0,9,0xc80,base=base)==f.other,'real reference prefix traces compact-stored referent');freed.append(n)
    check(f.memory(1,9,0xc80,base=base,value=0)==0,'withdraw real reference through ASM')
    n=collect(f.heap,C.addressof(f.roots),4);check(n!=MASK and contains(f.heap,f.other)==0,'unreachable referent reclaimed')
    return dict(collections=3,initial_freed=freed,withdrawal_freed=n,no_concurrent_GC=True,no_host_oop_field_write=True)
   group('actual_reference_GC_retention_and_withdrawal',gc)
   def threaded(f):
    f.memory(1,5,0xb80,value=0);lock=threading.Lock();barrier=threading.Barrier(4);results=[];errors=[]
    def work(ident):
     try:
      ctx=type(f.ctx)();ctx.pc=ident+10;ctx.method=ident+20;ctx.opaque=0x1020304000000000+ident;before=bytes(ctx);attempts=0;barrier.wait(timeout=10)
      for _ in range(100):
       while True:
        previous=f.memory(2,5,0xb80,ctx=ctx);success=f.memory(4,5,0xb80,ctx=ctx,expected=previous,value=previous+1);attempts+=1
        check(bytes(ctx)==before,'thread-local Context preserved');check(attempts<10000,'bounded native contention')
        if success:break
      with lock:results.append(dict(OSID=threading.get_native_id(),attempts=attempts))
     except BaseException as error:
      with lock:errors.append(repr(error))
    workers=[threading.Thread(target=work,args=(i,))for i in range(4)]
    for t in workers:t.start()
    for t in workers:t.join(15)
    check(not any(t.is_alive()for t in workers)and not errors and len(results)==4,'actual OS workers completed '+repr(errors));final=f.memory(2,5,0xb80)
    check(final==400 and not f.ctx.kind and len({r['OSID']for r in results})==4,'no lost compact-offset native CAS increments')
    return dict(workers=results,final_value=final,no_concurrent_GC=True,game_multicore_performance_not_inferred=True)
   group('four_OS_threads_compact_instance_CAS',threaded)
   if baseline:
    def regression(f):
     base=f.reference_field();api=fn(baseline,'boom_java_unsafe_memory',Q,P,P,P,U)
     check(f.memory(0,9,0xc80,base=base,api=api)==0 and f.ctx.kind==7,'old runtime reproduces compact ordinary-reference failure');f.clear()
     check(f.memory(1,9,0xc80,base=base,value=f.other)==0 and f.memory(0,9,0xc80,base=base)==f.other and not f.ctx.kind,'new runtime fixes same normal-heap operation')
     return dict(old_direct_function_kind=7,new_direct_function_kind=0,normal_heap_ABI_unchanged=True,not_original_game_execution=True)
    group('old_runtime_regression_reproduced',regression)
  check(refs==[B.artifact(r['path'])for r in refs],'direct test inputs unchanged')
  report=dict(verified=True,case_count=len(cases),cases=cases,counted_Unsafe_requests=sum(r['Unsafe_requests']for r in cases),all_heaps_closed=True,actual_MASM_heap_fields_arrays_GC_and_atomics=True,no_host_Java_oop_field_writes=True,fixture_metadata_not_production_Source_catalog=True,complete_game=False,game_multicore_performance_verified=False,inputs=refs,inputs_before_after_equal=True,elapsed_seconds=time.monotonic()-start)
  print(json.dumps(B.save(out/'verification.json',report)),flush=True)
 except BaseException as error:
  observation={}if not current else dict(case=current[0],Context=bytes(current[1].ctx).hex())
  B.save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),observation=observation,inputs=refs));raise

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 for name in ['fixture-verification','negative-verification','fixture-dll','negative-dll','runtime-dll','output']:parser.add_argument('--'+name,type=Path,required=True)
 parser.add_argument('--source-api',type=Path,default=ROOT/'scripts/unsafe-static-memory-source.py');parser.add_argument('--kernel-source',type=Path,default=ROOT/'native/providers/unsafe_static_memory.asm.inc');parser.add_argument('--fixture-assembly',type=Path,default=ROOT/'tests/fixtures/unsafe_static_memory.asm');parser.add_argument('--baseline-runtime-dll',type=Path)
 main(parser.parse_args())
