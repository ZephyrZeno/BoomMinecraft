"""Actual full-key bridge and typed Static int path with real heap/cache owners.

Only metadata and target ASM callbacks are controlled. This does not execute
the original Java target/initializer or establish whole-game startup.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_key_actual_fixture',ROOT/'tests/method_handle_virtual_dispatch_native.py')
P,Q,U,fn,check=V.P,V.Q,V.U,V.fn,V.check

def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))

class Fixture(V.Fixture):
    def target(self,ids,result):
        holder,state=self.holder,self.state;self.holder,self.state=self.object_holder,self.typed_state
        try:return V.S.B.D.Fixture.static_target(self,ids,result)
        finally:self.holder,self.state=holder,state
    def key(self,ids,result,kind=2):
        return V.S.B.O.Fixture.signature(self,kind,ids,result)
    def invoke_key(self,signature,values,context=None):
        argv=(Q*len(values))(*values)
        return fn(self.dll,'boom_mhn_intrinsic_signature_invoke',Q,P,P,P)(C.byref(context or self.ctx),argv,C.addressof(signature))

def run(args):
    proofref=artifact(args.fixture);proof=json.loads(args.fixture.read_bytes());assert proof['verified']and proof['complete_COFF_equal']and proof['complete_PE_byte_equal']and proof['all_production_objects_retained_in_actual_parent']
    inputs=[proofref,artifact(__file__),artifact(V.__file__),artifact(V.S.__file__),artifact(V.S.B.__file__),artifact(V.S.B.D.__file__),artifact(V.S.B.O.__file__),proof['actual_image'],proof['runtime']]
    for ref in proof['inputs']:assert artifact(ref['path'])==ref
    for ref in inputs:assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);cases=[]
    with os.add_dll_directory(str(Path(proof['runtime']['path']).parent)):
        runtime=C.WinDLL(proof['runtime']['path'])
        def case(name,body):
            folder=out/name;folder.mkdir();image=folder/'static-key.dll';shutil.copyfile(proof['actual_image']['path'],image);fixture=Fixture(runtime,C.WinDLL(str(image)))
            details=body(fixture);fixture.no_leaks();fixture.ctx.kind=fixture.ctx.pending=0;fixture.close();cases.append(dict(case=name,verified=True,**details));print(json.dumps(cases[-1]),flush=True)
        def prepared(f,publish=True):
            ids=[f.canonical_ids['Object']]*2;result=f.canonical_ids['I'];member=f.target(ids,result);signature=f.key(ids+[f.canonical_ids['MemberName']],result)
            if publish:f.legacy_publish(2,ids+[f.canonical_ids['MemberName']],result)
            return member,signature
        def bits(f):
            member,signature=prepared(f);before=bytes(signature);f.ctx.pc=411;f.ctx.method=412;f.ctx.depth=3;f.ctx.opaque=0x123456789abcdef0;context=bytes(f.ctx)
            values=[0,1,0x7fffffff,0x80000000,0xffffffff,0xfedcba9880000001]
            for value in values:
                f.put64(f.typed_state,16,value);actual=f.invoke_key(signature,[f.other,f.object_holder,member]);check(actual&0xffffffff==value&0xffffffff and bytes(f.ctx)==context,'Exact I bits and complete Context32')
                check(list((Q*2).from_address(C.addressof(f.typed_state)+64))==[f.other,f.object_holder],'Static user arguments have no implicit receiver')
            check(bytes(signature)==before,'Complete key input unchanged');return dict(requests=len(values),all_int_bits_preserved=True,implicit_receiver=False)
        case('kind2_exact_int_and_argument_order',bits)
        def missing(f):
            member,signature=prepared(f,False);before=bytes(f.intrinsic_owner);check(f.invoke_key(signature,[f.other,f.object_holder,member])==0 and f.ctx.kind==20,'Missing key refuses without publication');check(bytes(f.intrinsic_owner)==before and Q.from_address(C.addressof(f.typed_state)).value==0,'No publication or target on miss');return dict(requests=1)
        case('missing_key_does_not_publish_or_execute',missing)
        def distinct(f,kind,result):
            member,_=prepared(f);signature=f.key([f.canonical_ids['Object']]*2+[f.canonical_ids['MemberName']],result,kind);check(f.invoke_key(signature,[f.other,f.object_holder,member])==0 and f.ctx.kind==20 and Q.from_address(C.addressof(f.typed_state)).value==0,'Distinct complete kind/result key refuses');return dict(requests=1)
        case('kind1_cannot_match_kind2',lambda f:distinct(f,1,f.canonical_ids['I']))
        case('object_return_cannot_match_int',lambda f:distinct(f,2,f.canonical_ids['Object']))
        def incoming(f):
            member,signature=prepared(f);f.ctx.pc=121;f.ctx.method=122;f.ctx.depth=3;f.ctx.pending=f.other;f.ctx.opaque=0x12345678;before=bytes(f.ctx);check(f.invoke_key(signature,[f.other,f.object_holder,member])==0 and bytes(f.ctx)==before and Q.from_address(C.addressof(f.typed_state)).value==0,'Incoming pending Context untouched');return dict(requests=1)
        case('incoming_pending_preserved',incoming)
        def pending(f):
            member,signature=prepared(f);desired=(0,713,714,3,f.other,0xfedcba9876543210);import struct
            payload=struct.pack('<4I2Q',*desired);C.memmove(C.addressof(f.typed_state)+320,payload,32);f.put32(f.typed_state,12,1);check(f.invoke_key(signature,[f.other,f.object_holder,member])==0 and bytes(f.ctx)==payload,'Callback pending preserved through both owners and key bridge');return dict(requests=1)
        case('callback_pending_preserved',pending)
        def gc(f):
            member,signature=prepared(f);f.put32(f.typed_state,12,2);f.put64(f.typed_state,40,member);f.put64(f.typed_state,16,0x80000001);check(f.invoke_key(signature,[f.other,f.object_holder,member])&0xffffffff==0x80000001 and not f.ctx.kind,'Real callback collector and scalar return');check(U.from_address(C.addressof(f.typed_state)+48).value==1,'Actual control survives collector');return dict(requests=1,actual_collections=1)
        case('actual_callback_gc_and_non_oop_int',gc)
        def integer_target(f):
            ids=[f.canonical_ids['I']]*2;result=f.canonical_ids['I'];member=f.target(ids,result);signature=f.key(ids+[f.canonical_ids['MemberName']],result);f.legacy_publish(2,ids+[f.canonical_ids['MemberName']],result);return member,signature
        def integer_arguments(f):
            member,signature=integer_target(f);f.put64(f.typed_state,16,0x80000001)
            pairs=[(0,0),(0xffffffff,1),(0x80000000,0x7fffffff),(0x7fffffff,0x80000000),(1,0xffffffff),(0xffffffff,0xffffffff)]
            for a,b in pairs:
                check(f.invoke_key(signature,[a,b,member])&0xffffffff==0x80000001 and not f.ctx.kind,'Actual I/I signature bridge and int result');check(list((Q*2).from_address(C.addressof(f.typed_state)+64))==[a,b],'Exact scalar argument order')
            return dict(requests=len(pairs),integer_user_slots_are_not_receivers=True)
        case('kind2_int_int_argument_flow',integer_arguments)
        def integer_pointer_bits(f):
            member,signature=integer_target(f);orphan=f.new_rmn();f.put32(f.typed_state,12,2);f.put64(f.typed_state,40,orphan);f.put64(f.typed_state,16,0x80000001)
            check(f.invoke_key(signature,[orphan,0x80000001,member])&0xffffffff==0x80000001 and not f.ctx.kind,'Scalar bits resembling an oop must not be dereferenced');check(U.from_address(C.addressof(f.typed_state)+48).value==0,'Unrooted object is collected despite its address in an I slot');return dict(requests=1,actual_collections=1,oop_shaped_int_not_a_root=True)
        case('int_bits_do_not_keep_heap_object_alive',integer_pointer_bits)
        def long_target(f):
            ids=[f.canonical_ids['J']]*2;result=f.canonical_ids['I'];member=f.target(ids,result);signature=f.key(ids+[f.canonical_ids['MemberName']],result);f.legacy_publish(2,ids+[f.canonical_ids['MemberName']],result);return member,signature
        def long_arguments(f):
            member,signature=long_target(f);f.put64(f.typed_state,16,0x80000001)
            pairs=[(0,0),(1,0xffffffffffffffff),(0x8000000000000000,0x7fffffffffffffff),(0x100000000,0xfedcba9880000001),(0x7fffffffffffffff,0x8000000000000000),(0xffffffffffffffff,0xffffffff00000000)]
            for a,b in pairs:
                check(f.invoke_key(signature,[a,b,member])&0xffffffff==0x80000001 and not f.ctx.kind,'Actual J/J signature bridge and I result');check(list((Q*2).from_address(C.addressof(f.typed_state)+64))==[a,b],'Complete 64-bit arguments and order')
            return dict(requests=len(pairs),long_arguments_not_truncated=True)
        case('kind2_long_long_argument_flow',long_arguments)
        def long_pointer_bits(f):
            member,signature=long_target(f);orphan=f.new_rmn();f.put32(f.typed_state,12,2);f.put64(f.typed_state,40,orphan);f.put64(f.typed_state,16,0x80000001)
            check(f.invoke_key(signature,[orphan,0x8000000000000000,member])&0xffffffff==0x80000001 and not f.ctx.kind,'Long bits resembling an oop are scalar');check(U.from_address(C.addressof(f.typed_state)+48).value==0,'Unrooted object collected despite address in J slot');return dict(requests=1,actual_collections=1,oop_shaped_long_not_a_root=True)
        case('long_bits_do_not_keep_heap_object_alive',long_pointer_bits)
        def floating_target(f,kind):
            ids=[f.canonical_ids[kind]]*2;result=f.canonical_ids['I'];member=f.target(ids,result);signature=f.key(ids+[f.canonical_ids['MemberName']],result);f.legacy_publish(2,ids+[f.canonical_ids['MemberName']],result);return member,signature
        def floating_arguments(f,kind):
            member,signature=floating_target(f,kind);f.put64(f.typed_state,16,0x80000001)
            pairs=[(0,0x80000000),(0x7f800000,0xff800000),(0x7fc00001,0xffc12345),(0x7f800001,0xff800001),(1,0x007fffff),(0x3f800000,0xbf800000)]if kind=='F'else[(0,0x8000000000000000),(0x7ff0000000000000,0xfff0000000000000),(0x7ff8000000000001,0xfff8123456789abc),(0x7ff0000000000001,0xfff0000000000001),(1,0x000fffffffffffff),(0x3ff0000000000000,0xbff0000000000000)]
            before=bytes(signature)
            for a,b in pairs:
                check(f.invoke_key(signature,[a,b,member])&0xffffffff==0x80000001 and not f.ctx.kind,'Actual floating signature bridge and I result');check(list((Q*2).from_address(C.addressof(f.typed_state)+64))==[a,b],'Floating raw bits, NaN payloads and argument order')
            check(bytes(signature)==before,'Floating full signature key unchanged');return dict(requests=len(pairs),floating_type=kind,raw_bits_and_signed_zero_and_infinities_and_NaN_payloads_checked=True)
        for kind in('F','D'):
            case('kind2_'+kind+'_raw_argument_flow',lambda f,kind=kind:floating_arguments(f,kind))
        def floating_pointer_bits(f,kind):
            member,signature=floating_target(f,kind);orphan=f.new_rmn();f.put32(f.typed_state,12,2);f.put64(f.typed_state,40,orphan);f.put64(f.typed_state,16,0x80000001)
            check(f.invoke_key(signature,[orphan,0x80000000 if kind=='F'else 0x8000000000000000,member])&0xffffffff==0x80000001 and not f.ctx.kind,'Floating scalar slots are never references');check(U.from_address(C.addressof(f.typed_state)+48).value==0,'Object collected despite its address-shaped floating scalar slot');return dict(requests=1,actual_collections=1,floating_type=kind,oop_shaped_floating_bits_not_a_root=True)
        for kind in('F','D'):
            case(kind+'_bits_do_not_keep_heap_object_alive',lambda f,kind=kind:floating_pointer_bits(f,kind))
    for ref in inputs:assert artifact(ref['path'])==ref
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,fixture=proofref,typed_unit=proof['typed_unit'],signature_bridge=proof['signature_bridge'],cases=cases,case_count=len(cases),request_count=sum(row['requests']for row in cases),actual_production_bridge_and_typed_dispatch_executed=True,all_owners_and_heaps_closed=True,controlled_metadata_and_target_callbacks=True,original_Java_or_game_executed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,verification=artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--fixture',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
