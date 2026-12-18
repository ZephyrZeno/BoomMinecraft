"""Typed virtual calls with real ASM heap/owners and controlled DSPV targets.

The actual production typed unit is used. Metadata is deliberately fixture-local;
the full original DSPV tables and whole-game behavior require separate evidence.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import shutil
import struct
import threading
import textwrap
import traceback

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=load('virtual_native_previous_special',ROOT/'tests/method_handle_special_dispatch_native.py')
P,Q,U,fn,check=S.P,S.Q,S.U,S.fn,S.check
_before="label='boom_mhn_intrinsic_dispatch_static'if kind==2 else"
_after="label='boom_mhn_intrinsic_dispatch_virtual'if kind==1 else 'boom_mhn_intrinsic_dispatch_static'if kind==2 else"
_original_init=inspect.getsource(S.B.Fixture.__init__);assert _original_init.count(_before)==1
_projected_init=_original_init.replace(_before,_after);assert _projected_init.replace(_after,_before)==_original_init
_scope=dict(S.B.Fixture.__init__.__globals__);exec(compile(textwrap.dedent(_projected_init),__file__,'exec'),_scope);basic_init=_scope['__init__']
INIT_SOURCE_INVERSE=dict(whole_previous_function_inverse=True,original_SHA256=hashlib.sha256(_original_init.encode()).hexdigest(),projected_SHA256=hashlib.sha256(_projected_init.encode()).hexdigest(),edits=[dict(before=_before,after=_after)])


class Fixture(S.Fixture):
    MIDP_ABI = 3

    def __init__(self,rt,dll):
        basic_init(self,rt,dll)
        self.virtual_pool=(C.c_ubyte*128).in_dll(dll,'boom_mhn_virtual_pool');self.virtual_rows=(C.c_ubyte*8192).in_dll(dll,'boom_mhn_virtual_rows');self.virtual_selectors=(C.c_ubyte*16).in_dll(dll,'boom_mhn_virtual_selectors')
        self.midp=(C.c_ubyte*128).in_dll(dll,'boom_mhn_intrinsic_dispatch_pool');check(U.from_address(C.addressof(self.midp)+4).value==self.MIDP_ABI,'Actual typed dispatch ABI')
        for off,value in ((0,0x5256484d),(4,1),(8,128),(12,256),(64,32),(68,0),(72,16),(76,self.cap),(80,0),(84,0),(88,0),(92,1)):self.put32(self.virtual_pool,off,value)
        for off,value in ((16,C.addressof(self.pool)),(24,C.addressof(self.nmth)),(32,C.addressof(self.virtual_rows)),(40,C.addressof(self.virtual_selectors)),(48,self.epoch),(56,self.namespace_token)):self.put64(self.virtual_pool,off,value)
        self.directory=(C.c_ubyte*64).in_dll(dll,'boom_mhn_virtual_dispatch_directory');self.directory_rows=(C.c_ubyte*48).in_dll(dll,'fixture_virtual_directory_rows');self.constraints=(Q*2).in_dll(dll,'fixture_virtual_constraints');self.table=(C.c_ubyte*40).in_dll(dll,'fixture_virtual_table');self.receiver_rows=(C.c_ubyte*16).in_dll(dll,'fixture_virtual_receiver_rows')
        for off,value in ((0,0x4456484d),(4,1),(8,64),(12,1),(56,self.cap),(60,256)):self.put32(self.directory,off,value)
        for off,value in ((16,C.addressof(self.pool)),(24,C.addressof(self.virtual_pool)),(32,C.addressof(self.directory_rows)),(40,self.epoch),(48,self.namespace_token)):self.put64(self.directory,off,value)
        self.put32(self.directory_rows,0,201);self.put64(self.directory_rows,8,C.cast(fn(dll,'fixture_virtual_dispatch_thunk',Q,P,P),P).value)
        self.constraints[:]=(C.addressof(self.type_by_id[3]),)*2
        targetmap=(C.c_ubyte*48).in_dll(dll,'boom_runtime_type_map');C.memmove(C.addressof(targetmap),C.addressof(self.rmap),48)

    def virtual_target(self,ids=(),result=24,*,mods=1,unavailable=0):
        holder,uid,slot=3,201,1;self.method_ranges[6:8]=(200,3);self.put32_at(C.addressof(self.class_records)+holder*64,4,1)
        params=(U*len(ids))(*ids);self.keep.append(params);row=self.buffer(bytes(144));self.method_row=row
        for off,value in ((0,holder),(4,slot),(8,mods),(12,len(ids)),(36,unavailable),(52,result)):self.put32(row,off,value)
        self.put64(row,16,C.addressof(params));self.put32(self.nmth,12,1);self.put64(self.nmth,40,C.addressof(row))
        flags=0x05010000|mods;C.memmove(C.addressof(self.virtual_rows)+uid*32,struct.pack('<4Iq2I',uid,holder,slot,flags,0,1,0),32);C.memmove(C.addressof(self.virtual_selectors),struct.pack('<4I',uid,holder,slot,0),16)
        for off,value in ((68,1),(80,1),(84,1)):self.put32(self.virtual_pool,off,value)
        check(fn(self.dll,'boom_mhn_virtual_source_query',P,P,U,P)(C.addressof(self.virtual_pool),uid,C.addressof(row))==C.addressof(self.virtual_rows)+uid*32,'Actual canonical virtual source query')
        mirror=self.mirror(holder);fresh=self.new_rmn();commit=self.buffer(struct.pack('<4I6Q',uid,holder,slot,flags,C.addressof(row),0,mirror,fresh,self.epoch,0))
        check(self.old_enter()==0,'Virtual publication enter')
        try:check(fn(self.dll,'boom_mhn_virtual_owner_intern',U,P,P,P)(C.addressof(self.owner),C.addressof(commit),C.addressof(self.virtual_pool))==0,'Actual virtual RMN intern')
        finally:check(self.old_leave()==0,'Virtual publication leave')
        member=self.new_member();fields=(Q*3)(mirror,Q.from_address(C.addressof(commit)+56).value,flags);fn(self.dll,'fixture_fill_target_member',None,P,P)(member,fields);self.put32(self.typed_state,8,len(ids)+1);return member

    def call_virtual(self,record,args,ctx=None):return fn(self.dll,'boom_mhn_intrinsic_dispatch_virtual',Q,P,P,P)(C.byref(ctx or self.ctx),(Q*len(args))(*args),record)


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);proofref=artifact(args.fixture);fixture=json.loads(args.fixture.read_bytes());assert fixture['verified']and fixture['complete_COFF_equal']and fixture['complete_PE_byte_equal'];inputs=[proofref,artifact(__file__),artifact(S.__file__),artifact(S.B.__file__),fixture['actual_image'],fixture['runtime']]
    for ref in fixture['inputs']:assert artifact(ref['path'])==ref
    for ref in inputs:assert artifact(ref['path'])==ref
    last=[];cases=[]
    try:
        with os.add_dll_directory(str(Path(fixture['runtime']['path']).parent)):
            rt=C.WinDLL(fixture['runtime']['path'])
            def make(name):
                path=out/name;path.mkdir();image=path/'virtual.dll';shutil.copyfile(fixture['actual_image']['path'],image);f=Fixture(rt,C.WinDLL(str(image)));last[:]=[f,name];return f
            def case(name,body):
                f=make(name);detail=body(f);f.no_leaks();f.ctx.kind=f.ctx.pending=0;f.close();cases.append(dict(case=name,verified=True,**detail))
            def prepared(f,ids=(),result=24,**options):
                member=f.virtual_target(ids,result,**options);record=f.legacy_publish(1,[2,*ids,4939],result);return member,record
            def raw(f,result,bits):
                ids=(2,24,25,26,27);m,r=prepared(f,ids,result);f.put64(f.typed_state,16,bits);values=(f.other,f.holder,0x80000001,0xfedcba9876543210,0x7fc01234,0x7ff8000012345678,m)
                check(f.call_virtual(r,values)==(0 if result==28 else bits)and not f.ctx.kind,'Actual typed virtual raw bits')
                check(list((Q*6).from_address(C.addressof(f.typed_state)+64))==list(values[:-1]),'Receiver and all arguments retain order');return dict(requests=1)
            for name,result,bits in [('L',2,None),('I',24,0x80000001),('J',25,0xfedcba9876543210),('F',26,0x7fc01234),('D',27,0x7ff8000012345678),('V',28,0x12345678)]:
                case('virtual_raw_'+name,lambda f,result=result,bits=bits:raw(f,result,f.other if bits is None else bits))
            def errors(f):
                m,r=prepared(f);check(not f.call_virtual(r,(0,m))and f.ctx.kind==4,'Virtual null receiver');f.ctx.kind=0;check(not f.call_virtual(r,(f.object_holder,m))and f.ctx.kind==12,'Wrong actual receiver type');check(Q.from_address(C.addressof(f.typed_state)).value==0,'No target on invalid receivers');return dict(requests=2)
            case('null_and_wrong_receiver',errors)
            def directory_failure(f,offset):
                m,r=prepared(f);self_value=Q.from_address(C.addressof(f.directory)+offset).value;f.put64(f.directory,offset,self_value^1);check(not f.call_virtual(r,(f.other,m))and f.ctx.kind==7 and Q.from_address(C.addressof(f.typed_state)).value==0,'Directory authority mismatch before target');return dict(requests=1)
            for offset in(16,24,40,48):case('directory_authority_'+str(offset),lambda f,offset=offset:directory_failure(f,offset))
            def missing(f):
                m,r=prepared(f);f.put32(f.directory_rows,0,202);check(not f.call_virtual(r,(f.other,m))and f.ctx.kind==20,'Absent declaration is explicitly unsupported');return dict(requests=1)
            case('missing_declared_UID',missing)
            def error_row(f):
                m,r=prepared(f);f.put32(f.receiver_rows,4,14);check(not f.call_virtual(r,(f.other,m))and f.ctx.kind==14,'Real DSPV abstract-method error retained');return dict(requests=1)
            case('actual_DSPV_error_row',error_row)
            def pending(f):
                m,r=prepared(f);f.ctx.pending=f.other;f.ctx.opaque=0x123456789;before=bytes(f.ctx);check(not f.call_virtual(r,(f.other,m))and bytes(f.ctx)==before,'Incoming pending preserved');f.ctx.pending=0
                desired=struct.pack('<4I2Q',0,419,511,3,f.other,0xfedcba9876543210);C.memmove(C.addressof(f.typed_state)+320,desired,32);f.put32(f.typed_state,12,1);check(not f.call_virtual(r,(f.other,m))and bytes(f.ctx)==desired,'Callback pending-only Context32 survives real cleanup');return dict(requests=2)
            case('incoming_and_callback_pending',pending)
            def gc(f):
                m,r=prepared(f,(2,),2);f.put32(f.typed_state,12,2);f.put64(f.typed_state,16,f.other);f.put64(f.typed_state,40,f.other)
                for _ in range(2):check(f.call_virtual(r,(f.other,f.other,m))==f.other and not f.ctx.kind,'Virtual arguments survive real callback collection')
                check(U.from_address(C.addressof(f.typed_state)+48).value==1,'Real rooted receiver survives');return dict(requests=2,real_callback_GC=True)
            case('real_callback_GC',gc)
            def threads(f):
                m,r=prepared(f);f.put64(f.typed_state,16,0x80000001);results=[]
                def worker():
                    ctx=type(f.ctx)()
                    for _ in range(32):
                        if f.call_virtual(r,(f.other,m),ctx)!=0x80000001 or ctx.kind or ctx.pending:raise AssertionError('Concurrent virtual call')
                    results.append(bytes(ctx))
                workers=[threading.Thread(target=worker)for _ in range(4)]
                for worker_ in workers:worker_.start()
                for worker_ in workers:worker_.join()
                check(len(results)==4,'Four real threads completed');return dict(requests=128,threads=4)
            case('four_real_OS_threads',threads)
            cases +=S.run_smoke_cases(rt,make)+S.run_extended_cases(rt,make)
        for ref in inputs:assert artifact(ref['path'])==ref
        result=dict(verified=True,fixture=proofref,typed_unit=fixture['typed_unit'],cases=cases,case_count=len(cases),requests=sum(row['requests']for row in cases),all_owners_heaps_closed=True,init_Source_inverse=INIT_SOURCE_INVERSE,inputs=inputs,inputs_before_after_equal=True,controlled_ASM_targets=True,full_original_Java_or_game_executed=False,full_game_ready=False);path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),requests=result['requests'],verification=artifact(path))),flush=True)
    except BaseException as error:
        observation={}
        if last:f,name=last;observation=dict(case=name,Context=bytes(f.ctx).hex(),typed_state=bytes(f.typed_state).hex())
        (out/'first-failure.json').write_text(json.dumps(dict(error=repr(error),traceback=traceback.format_exc(),observation=observation),indent=2),encoding='utf8');raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--fixture',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
