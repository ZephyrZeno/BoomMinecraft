"""Typed intrinsic Static/Special native tests with explicit prebuilt artifacts.

The fixtures use the real normal heap and MHRO/MHIO owners. The copied original
Objects.nonNull entry/body run with controlled Class/Trace metadata; these tests
do not validate the complete original Objects initializer or compiler callsites.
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
        if (directory/'tests/method_handle_intrinsic_owner_native.py').is_file() and (directory/'native').is_dir():
            return directory
    raise RuntimeError('Formal intrinsic owner fixture/project root not found')

ROOT=installed_root()

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

F=load('typed_formal_owner_fixture',ROOT/'tests/method_handle_intrinsic_owner_native.py')
P,Q,U,fn,check=F.P,F.Q,F.U,F.fn,F.check
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_intrinsic_dispatch.asm'

def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=digest))

def checked(ref):
    if not isinstance(ref,dict) or set(ref)!= {'path','digest'} or set(ref['digest'])!= {'size','sha256'}:
        raise ValueError('Exact artifact path/size/SHA256 required')
    if artifact(ref['path'])!=ref:
        raise ValueError('Artifact identity mismatch: '+str(ref.get('path')))
    return ref

def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n') as f:
        json.dump(value,f,indent=2);f.write('\n')
    return artifact(path)

def read(path):return json.loads(Path(path).read_bytes())

def validate_inputs(args):
    candidate_ref=artifact(args.production_candidate);candidate=read(args.production_candidate)
    production_verification_ref=artifact(args.production_verification);verification=read(args.production_verification)
    if not verification.get('verified') or verification.get('candidate')!=candidate_ref or verification.get('complete_COFF_equal') is not True:
        raise ValueError('Production candidate/full COFF proof identity required')
    units=candidate.get('units',[])
    if len(units)!=1 or units[0].get('role')!='mhn-intrinsic-typed-dispatch':
        raise ValueError('Exactly one real typed-dispatch unit required')
    unit=units[0]
    if candidate.get('actual_replacements')!=[] or candidate.get('additional_objects')!=[unit['object']] or candidate.get('additional_oop_roots')!=[]:
        raise ValueError('Typed dispatch must not replace old objects or add managed banks')
    if not any(u.get('object')==unit['object'] for u in verification.get('units',[])):
        raise ValueError('Production verification unit mismatch')
    source_model=checked(candidate['source_model']);model=read(source_model['path'])
    if model.get('maximum_machine_argc')!=32 or model.get('reference_arguments_and_result_use_actual_MHRO_Scratch32') is not True:
        raise ValueError('Exact root/argument domain required')
    direct=[checked(unit[k]) for k in ('assembly','object','canonical_assembly','canonical_object')]
    api=load('typed_formal_renderer_current',args.source_api)
    if api.render().encode()!=Path(unit['assembly']['path']).read_bytes():
        raise ValueError('Current formal renderer does not replay production machine source')
    fixture_ref=artifact(args.fixture_verification);fixture=read(args.fixture_verification)
    if not fixture.get('verified') or fixture.get('complete_PE_byte_equal') is not True or fixture.get('complete_fixture_COFF_equal') is not True:
        raise ValueError('Complete actual/canonical fixture comparison required')
    if fixture.get('dispatch_unit')!=unit or fixture.get('original_Code_entry_and_body_exact') is not True or fixture.get('original_Java_Class_initializer_is_controlled_fixture') is not True:
        raise ValueError('Fixture must execute exact production unit and retain explicit AOT scope')
    image=checked(fixture['actual_image']);canonical_image=checked(fixture['canonical_image'])
    if image['digest']!=canonical_image['digest']:
        raise ValueError('Complete fixture PE digests differ')
    if checked(fixture['runtime'])!=artifact(args.runtime_dll) or image!=artifact(args.fixture_dll):
        raise ValueError('Execution DLL/runtime must be the verified artifacts')
    direct += [checked(fixture['fixture_object'])]
    for name in ('owner_unit','basic_signature_unit'):
        direct += [checked(fixture[name][k]) for k in ('object','canonical_object')]
    if fixture.get('new_scratch_exports_only'):
        old=read(checked(fixture['previous_complete_fixture'])['path'])
        if old.get('dispatch_unit')!=unit or old.get('fixture_object')!=fixture['fixture_object']:
            raise ValueError('Export-only fixture lineage mismatch')
        source=Path(old['fixture_object']['path']).with_suffix('.asm')
    else:
        source=Path(fixture['fixture_object']['path']).with_suffix('.asm')
    if source.read_bytes()!=Path(args.fixture_assembly).read_bytes():
        raise ValueError('Current long-term fixture source is not the compiled fixture source')
    expected=[('boom_m65268','f3291e7f8eaa33ed4521dec70c3e7ff195c52e7f1d06728deaeff41df336f1aa'),
              ('boom_m65268_body','7ae7d69f17cf476275965493edfd8fd1b5c34649b4fea192bff09a106b4f9d14')]
    if [(r['symbol'],r['sha256']) for r in fixture.get('original_Java_functions',[])]!=expected:
        raise ValueError('Original Java entry/body source facts changed')
    for symbol in ('boom_mhn_method_scratch_acquire','boom_mhn_method_scratch_release'):
        if not fixture.get('new_scratch_exports_only'):
            raise ValueError('Scratch exhaustion cases require explicit export-only fixture evidence')
    refs=[candidate_ref,production_verification_ref,source_model,fixture_ref,*direct,
          artifact(args.source_api),artifact(api.SHAPE),artifact(api.KERNEL),artifact(args.fixture_assembly),artifact(source),artifact(F.__file__),artifact(__file__)]
    return dict(verified=True,inputs=refs,unit=unit,fixture=fixture,source_model=source_model,
                historical_source_inputs_not_recursively_revalidated=True)

class Fixture(F.Fixture):
    def __init__(self,rt,dll):
        handlers={k:C.cast(fn(dll,'boom_mhn_intrinsic_dispatch_'+n,Q,P,P,P),P).value for k,n in ((2,'static'),(3,'special'))}
        super().__init__(rt,dll,handler_entries=handlers)
        self.mhct=(C.c_ubyte*128).in_dll(dll,'boom_mhn_call_target_pool')
        self.nivk=(C.c_ubyte*96).in_dll(dll,'boom_provider_constructor_invoke_pool')
        self.state=(C.c_ubyte*512).in_dll(dll,'fixture_typed_state')
        self.trace=(C.c_ubyte*48).in_dll(dll,'boom_trace_pool')
        self.frame=(C.c_ubyte*32).in_dll(dll,'boom_trace_method65268')
        self.put64(self.frame,8,C.addressof(self.type_by_id[2]))
        for off,value in ((0,0x5452504c),(4,3),(12,0xffffffff),(16,1)):self.put32(self.trace,off,value)
        self.put64(self.trace,24,C.addressof(self.frame))
        self.target_pointer=C.cast(fn(dll,'fixture_typed_target',Q,P,P),P).value
        self.put64(self.state,24,self.heap)

    def old_enter(self):
        return fn(self.dll,'boom_mhn_method_owner_enter',U,P)(C.addressof(self.owner))
    def old_leave(self):
        return fn(self.dll,'boom_mhn_method_owner_leave',U,P)(C.addressof(self.owner))
    def static_target(self,ids,result,*,entry=None,state=1,unavailable=0,mods=9):
        params=(U*len(ids))(*ids);self.keep.append(params)
        self.row=self.buffer(bytes(144))
        for off,value in ((0,2),(4,1),(8,mods),(12,len(ids)),(36,unavailable),(52,result)):self.put32(self.row,off,value)
        self.put64(self.row,16,C.addressof(params))
        self.put32(self.nmth,12,1);self.put64(self.nmth,40,C.addressof(self.row))
        self.target_row=self.buffer(struct.pack('<4I2Q',101,2,mods&0x1dff,state,entry or self.target_pointer if state==1 else 0,entry or self.target_pointer if state==2 else 0))
        for off,value in ((0,0x5443484d),(4,1),(8,128),(12,1),(56,256),(60,self.cap),(64,32),(68,144),(72,int(state==1)),(76,int(state==2)),(80,int(state==0))):self.put32(self.mhct,off,value)
        for off,value in ((16,self.epoch),(24,self.namespace_token),(32,C.addressof(self.nmth)),(40,C.addressof(self.pool)),(48,C.addressof(self.target_row))):self.put64(self.mhct,off,value)
        rmn=self.new_rmn()
        commit=self.buffer(struct.pack('<4I6Q',101,2,1,0x06010000|mods,C.addressof(self.row),0,self.holder,rmn,self.epoch,0))
        check(self.old_enter()==0,'old target admission')
        try:check(fn(self.dll,'boom_mhn_method_owner_intern',U,P,P)(C.addressof(self.owner),C.addressof(commit))==0,'original static target intern')
        finally:check(self.old_leave()==0,'old target publication finally')
        self.target_member=self.new_member()
        fields=(Q*3)(self.holder,Q.from_address(C.addressof(commit)+56).value,0x06010000|mods)
        fn(self.dll,'fixture_fill_target_member',None,P,P)(self.target_member,fields)
        self.put32(self.state,8,len(ids))
        return self.target_member

    def special_target(self,*,noninstantiable=0):
        self.target_member=self.new_member();self.init(self.target_member,self.new_ctor())
        check(not self.ctx.kind,'real constructor init provider')
        self.site=self.buffer(struct.pack('<6I4Q2I',0x564e4943,1,2,0,noninstantiable,0,C.addressof(self.other_layout),C.addressof(self.holder_desc),self.target_pointer,0,100,0))
        self.sites=self.buffer(struct.pack('<4Q',C.addressof(self.site),0,0,0))
        self.ctor_records=self.buffer(bytes(64))
        for off,value in ((0,0x4b56494e),(4,1),(8,self.cap),(12,2)):self.put32(self.nivk,off,value)
        for off,value in ((16,C.addressof(self.ctor_pool)),(24,C.addressof(self.jcls)),(32,C.addressof(self.cell)),(40,C.addressof(self.rmap)),(48,C.addressof(self.ctor_records)),(56,C.addressof(self.sites))):self.put64(self.nivk,off,value)
        self.put32(self.state,8,1)
        return self.target_member

    def publish(self,kind,args,result):
        signature=self.signature(kind,args,result)
        check(self.enter()==0,'intrinsic publication admission')
        try:
            check(self.ensure()==0 and not self.ctx.kind,'actual rooted array')
            commit=self.commit(signature)
            check(self.intern(commit)==0,'actual intrinsic canonical intern')
            self.intrinsic_rmn=Q.from_address(C.addressof(commit)+32).value
            self.intrinsic_record=Q.from_address(C.addressof(commit)+40).value
        finally:check(self.leave()==0,'intrinsic publication finally')
        return self.intrinsic_record

    def invoke(self,args,*,wrapper=False,ctx=None):
        argv=(Q*len(args))(*args)
        name='boom_mhn_intrinsic_invoke' if wrapper else 'boom_mhn_intrinsic_dispatch_'+('static' if self.kind==2 else 'special')
        value=fn(self.dll,name,Q,P,P,P)(C.byref(ctx or self.ctx),argv,self.intrinsic_rmn if wrapper else self.intrinsic_record)
        return value

    def close(self):
        check(fn(self.rt,'boom_trace_release',U,P)(C.addressof(self.trace))==0,'quiescent real Trace TLS release')
        super().close()

def run_cases(rt,make_fixture):
    results=[]
    def case(name,body):
        f=make_fixture(name)
        extra=body(f)
        check(U.from_address(C.addressof(f.owner)+72).value==1,'only persistent old root-array lease remains')
        check(U.from_address(C.addressof(f.intrinsic_owner)+64).value==0,'no leaked intrinsic admission')
        check(U.from_address(C.addressof(f.owner)+80).value==1,'only persistent old root-array scratch remains')
        f.ctx.kind=0;f.ctx.pending=0
        f.close()
        results.append(dict(case=name,verified=True,**(extra or {})))

    def raw(f):
        c=f.canonical_ids;f.kind=2
        ids=[c[n] for n in ('Object','I','J','F','D')]
        mn=f.static_target(ids,c['J']);f.publish(2,ids+[c['MemberName']],c['J'])
        bits=[f.other,0xffffffff80000001,0xfedcba9876543210,0x7fc01234,0x7ff8000012345678]
        f.put64(f.state,16,bits[2]);f.ctx.pc=177;f.ctx.method=188;f.ctx.depth=0;f.ctx.opaque=0x8899aabbccddeeff
        before=C.string_at(C.byref(f.ctx),32)
        for wrapper in (False,True):
            check(f.invoke(bits+[mn],wrapper=wrapper)==bits[2] and not f.ctx.kind,'generic raw static call')
            check(C.string_at(C.byref(f.ctx),32)==before,'success Context32 identity')
        got=list((Q*5).from_address(C.addressof(f.state)+64))
        check(got==bits,'L/I/J/F/D bits and declaration order')
        check(U.from_address(C.addressof(f.state)+52).value>=2 and U.from_address(C.addressof(f.state)+56).value>=1,'both callback admissions held')
        return dict(calls=2,raw_args=got,return_bits=bits[2],opaque_and_Context32_preserved=True)
    case('raw_L_I_J_F_D_and_invocation_wrapper',raw)

    def original(f):
        c=f.canonical_ids;f.kind=2
        entry=C.cast(fn(f.dll,'boom_m65268',Q,P,P),P).value
        mn=f.static_target([c['Object']],c['Z'],entry=entry);f.publish(2,[c['Object'],c['MemberName']],c['Z'])
        observed=[f.invoke([value,mn]) for value in (0,f.other,0,f.other)]
        check(observed==[0,1,0,1] and not f.ctx.kind,'exact original nonNull Java entry/body')
        check(U.from_address(C.addressof(f.state)+352).value==1,'raw Java entry Class.ensure once')
        return dict(calls=4,results=observed,original_entry_and_body_exact=True,Class_initializer_is_controlled_fixture=True,whole_original_Objects_initialization_not_claimed=True)
    case('original_Java_nonNull_entry_and_body',original)

    def ctor(f):
        c=f.canonical_ids;f.kind=3
        mn=f.special_target(noninstantiable=1);f.publish(3,[c['Object'],c['MemberName']],c['V'])
        f.put64(f.state,16,0xfeedcafe)
        check(f.invoke([f.other,mn])==0 and not f.ctx.kind,'existing receiver special void result')
        check(Q.from_address(C.addressof(f.state)+64).value==f.other,'same receiver argv0')
        check(Q.from_address(C.addressof(f.state)).value==1,'raw ctor entry called')
        check(f.invoke([0,mn])==0 and f.ctx.kind==4,'null existing receiver')
        return dict(calls=2,receiver_reused=True,no_allocation_reflection_unboxing_or_exception_wrap=True,noninstantiable_reflection_flag_does_not_block_existing_receiver=True)
    case('canonical_special_existing_receiver',ctor)

    def pending(f):
        c=f.canonical_ids;f.kind=2;mn=f.static_target([c['Object']],c['Object']);f.publish(2,[c['Object'],c['MemberName']],c['Object'])
        f.ctx.kind=16;f.ctx.pc=71;f.ctx.method=72;f.ctx.depth=9;f.ctx.pending=f.other;f.ctx.opaque=0x12345678abcdef01
        before=C.string_at(C.byref(f.ctx),32)
        check(f.invoke([f.other,mn])==0 and C.string_at(C.byref(f.ctx),32)==before,'incoming pending all32 bytes protected')
        check(Q.from_address(C.addressof(f.state)).value==0,'incoming pending no target')
        f.ctx.kind=0;f.ctx.pending=0;f.ctx.depth=0
        desired=struct.pack('<4I2Q',16,419,511,3,f.other,0xfedcba9876543210)
        C.memmove(C.addressof(f.state)+320,desired,32);f.put32(f.state,12,1)
        check(f.invoke([f.other,mn])==0 and C.string_at(C.byref(f.ctx),32)==desired,'callback pending all32 bytes preserved through finally')
        return dict(calls=2,preexisting_and_callback_Context32_exact=True)
    case('pending_Context32_and_finally',pending)

    def gc(f):
        c=f.canonical_ids;f.kind=2;mn=f.static_target([c['Object']],c['Object']);f.publish(2,[c['Object'],c['MemberName']],c['Object'])
        f.put32(f.state,12,2);f.put64(f.state,16,f.other);f.put64(f.state,40,f.other)
        freed=[]
        for _ in range(2):
            check(f.invoke([f.other,mn])==f.other and not f.ctx.kind,'reference return survives callback GC')
            check(U.from_address(C.addressof(f.state)+48).value==1,'actual reference argument marked by real roots')
            value=Q.from_address(C.addressof(f.state)+32).value;check(value!=0xffffffffffffffff,'actual collector success');freed.append(value)
            check(U.from_address(C.addressof(f.state)+60).value>=7,'argument/member/result scratch roots published')
        contains=fn(rt,'boom_heap_contains',U,P,P)
        check(contains(f.heap,f.other)==1,'real object still present after second callback')
        # Per-call scratch was released. The result/arg has no lasting root.
        value=fn(rt,'boom_heap_collect',Q,P,P,U)(f.heap,C.addressof(f.owner_roots),8192)
        check(value!=0xffffffffffffffff and contains(f.heap,f.other)==0,'released per-call roots permit reclaim')
        return dict(calls=2,real_callback_collections=freed,withdrawn_root_collection_freed=value,no_native_stack_root_assumption=True)
    case('reference_arguments_during_real_callback_GC',gc)
    def maxargc(f):
        c=f.canonical_ids;f.kind=2;ids=[c['I']]*31
        mn=f.static_target(ids,c['I']);f.publish(2,ids+[c['MemberName']],c['I'])
        bits=[0x80000000+i for i in range(31)];f.put64(f.state,16,0x8000001e)
        check(f.invoke(bits+[mn])==0x8000001e and not f.ctx.kind,'32 argument maximum executes')
        check(list((Q*31).from_address(C.addressof(f.state)+64))==bits,'all31 ordinary raw args')
        bigger=f.signature(2,[c['I']]*32+[c['MemberName']],c['I'])
        check(f.enter()==0,'shape rejection admission')
        try:
            result=f.intern(f.commit(bigger));check(result==6,'33args rejected by actual owner shape gate')
        finally:check(f.leave()==0,'shape rejection finally')
        return dict(calls=1,maximum_total_argc=32,over_limit_rejected_status=6)
    case('argc32_all_arguments_and_argc33_refused',maxargc)

    def wrongref(f):
        c=f.canonical_ids;f.kind=2;mn=f.static_target([13],c['Object']);f.publish(2,[c['Object'],c['MemberName']],c['Object'])
        check(f.invoke([f.other,mn])==0 and f.ctx.kind==12,'wrong ordinary reference kind12')
        check(Q.from_address(C.addressof(f.state)).value==0,'wrong reference did not enter target')
        f.ctx.kind=0
        check(f.invoke([0,mn])==0 and not f.ctx.kind,'null reference accepted at typed argument')
        f.ctx.kind=0
        check(f.invoke([0,0])==0 and f.ctx.kind==4,'null MemberName kind4')
        return dict(calls=3,wrong_reference_builtin=12,null_member_builtin=4,target_calls=1)
    case('concrete_reference_check_and_null_member',wrongref)

    def returnref(f):
        c=f.canonical_ids;f.kind=2;mn=f.static_target([],13);f.publish(2,[c['MemberName']],c['Object'])
        f.put64(f.state,16,f.other)
        check(f.invoke([mn])==0 and f.ctx.kind==12,'wrong original concrete reference result')
        return dict(calls=1,wrong_result_builtin=12)
    case('concrete_reference_return_check',returnref)

    def invalid(f):
        c=f.canonical_ids;f.kind=2;mn=f.static_target([],c['I']);f.publish(2,[c['MemberName']],c['I'])
        f.put64(f.mhct,16,f.epoch+1)
        check(f.invoke([mn])==0 and f.ctx.kind==7,'foreign directory epoch rejected')
        f.put64(f.mhct,16,f.epoch);f.ctx.kind=0
        value=fn(f.dll,'boom_mhn_intrinsic_dispatch_static',Q,P,P,P)(C.byref(f.ctx),(Q*1)(mn),f.intrinsic_record+8)
        check(value==0 and f.ctx.kind==20,'unaligned foreign record rejected by owner')
        f.ctx.kind=0
        fields=(Q*3)(f.holder,f.fields(mn)['method'],0x06110009)
        fn(f.dll,'fixture_fill_target_member',None,P,P)(mn,fields)
        check(f.invoke([mn])==0 and f.ctx.kind==20,'CallerSensitive target outside initial typed domain')
        check(Q.from_address(C.addressof(f.state)).value==0,'invalid metadata did not call raw target')
        return dict(calls=3,epoch_mismatch=7,foreign_record=20,CallerSensitive_not_admitted=20)
    case('epoch_record_and_CallerSensitive_guard',invalid)

    def pending(f):
        c=f.canonical_ids;f.kind=2;mn=f.static_target([],c['I'],state=2);f.publish(2,[c['MemberName']],c['I'])
        desired=struct.pack('<4I2Q',45057,871,991,4,0,0x123456789abcdef0)
        f.put32(f.state,12,1);C.memmove(C.addressof(f.state)+320,desired,32)
        check(f.invoke([mn])==0 and C.string_at(C.byref(f.ctx),32)==desired,'actual pending callback kept exact Context32')
        return dict(calls=1,ready_entry_not_substituted=True,actual_pending_Context32=desired.hex())
    case('MHCT_real_pending_callback_not_gap_or_ready',pending)

    def specials(f):
        c=f.canonical_ids;f.kind=3
        ids=[c['I'],c['J'],c['F'],c['D'],13];params=(U*len(ids))(*ids);f.keep.append(params)
        f.put32(f.ctor_rows,12,len(ids));f.put64(f.ctor_rows,16,C.addressof(params))
        mn=f.special_target()
        p16=[]
        for ident in ids:
            kind=8 if ident==13 else {'I':4,'J':5,'F':6,'D':7}[next(n for n in 'IJFD' if c[n]==ident)]
            p16.append(struct.pack('<2IQ',kind,ident,C.addressof(f.type_by_id[ident])))
        parameters=f.buffer(b''.join(p16));f.put32(f.site,12,len(ids));f.put64(f.site,48,C.addressof(parameters))
        f.publish(3,[c['Object'],c['I'],c['J'],c['F'],c['D'],c['Object'],c['MemberName']],c['V'])
        string=f.string('typed-ctor');values=[f.other,0xfffffffe,0x123456789abcdef0,0x7fc01234,0x7ff8000012345678,string]
        f.put32(f.state,8,len(values));f.put64(f.state,16,0xdeadbeef)
        check(f.invoke(values+[mn])==0 and not f.ctx.kind,'all primitive/reference existing receiver args')
        check(list((Q*len(values)).from_address(C.addressof(f.state)+64))==values,'receiver and constructor raw declaration order')
        return dict(calls=1,raw_args=values,no_allocation_or_boxing=True)
    case('constructor_L_I_J_F_D_L_declaration_order',specials)

    def threaded(f):
        c=f.canonical_ids;f.kind=2;mn=f.static_target([c['Object']],c['J']);f.publish(2,[c['Object'],c['MemberName']],c['J'])
        f.put64(f.state,16,0xfedcba9876543210)
        barrier=threading.Barrier(4);failures=[];ids=[];counts=[];lock=threading.Lock()
        def work(i):
            try:
                ctx=type(f.ctx)();ctx.pc=91+i;ctx.method=105+i;ctx.opaque=0x1111222200000000+i
                before=C.string_at(C.byref(ctx),32);barrier.wait(timeout=10)
                for j in range(8):
                    check(f.invoke([f.other,mn],wrapper=bool(j&1),ctx=ctx)==0xfedcba9876543210,'OS thread typed raw result')
                    check(C.string_at(C.byref(ctx),32)==before,'OS thread Context32')
                with lock:ids.append(threading.get_native_id());counts.append(8)
            except BaseException as e:
                with lock:failures.append(repr(e))
        threads=[threading.Thread(target=work,args=(i,))for i in range(4)]
        for t in threads:t.start()
        for t in threads:t.join(15)
        check(not any(t.is_alive()for t in threads) and not failures and len(set(ids))==4,'four actual OS threads finished '+repr(failures))
        return dict(calls=sum(counts),OS_thread_ids=ids,same_canonical_intrinsic_record=True)
    case('four_OS_threads_raw_and_wrapper',threaded)
    def scratch_failure(f):
        c=f.canonical_ids;f.kind=2
        owned=[]
        mn=f.static_target([c['Object']],c['Object']);f.publish(2,[c['Object'],c['MemberName']],c['Object'])
        check(f.old_enter()==0,'owned exhaustion admission');entered=True
        tokenbank=(C.c_ubyte*(4094*32))()
        acquire=fn(f.dll,'boom_mhn_method_scratch_acquire',U,P,P)
        release=fn(f.dll,'boom_mhn_method_scratch_release',U,P,P)
        for i in range(4094):
            at=C.addressof(tokenbank)+i*32
            check(acquire(C.addressof(f.owner),at)==0,'reserve actual scratch token '+str(i));owned.append(at)
        check(U.from_address(C.addressof(f.owner)+80).value==4095,'one actual free scratch left')
        roots=bytes(f.owner_roots);f.ctx.pc=117;f.ctx.method=118;f.ctx.opaque=0x1020304050607080
        check(f.invoke([f.other,mn])==0 and f.ctx.kind==20,'second root acquisition reports real unsupported capacity')
        check(Q.from_address(C.addressof(f.state)).value==0,'no target after partial-root failure')
        check(U.from_address(C.addressof(f.owner)+80).value==4095 and bytes(f.owner_roots)==roots,'partially acquired token/root fully rolled back')
        check(U.from_address(C.addressof(f.owner)+72).value==2 and U.from_address(C.addressof(f.intrinsic_owner)+64).value==0,'both per-call leases released; explicit test lease retained')
        check(f.ctx.pc==117 and f.ctx.method==118 and f.ctx.opaque==0x1020304050607080,'failure kept origin/opaque')
        while owned:check(release(C.addressof(f.owner),owned.pop())==0,'test reservation release')
        check(f.old_leave()==0,'test exhaustion lease release');entered=False
        return dict(calls=1,actual_reserved_tokens=4094,partial_root_failure_rolls_back=True,no_target_called=True)
    case('partial_scratch_failure_rolls_back',scratch_failure)

    return results

def main(args):
    started=time.monotonic();out=args.output;out.mkdir(parents=True,exist_ok=False)
    refs=[]
    try:
        receipt=validate_inputs(args);refs=receipt['inputs']
        if args.validate_inputs_only:
            print(json.dumps(save(out/'verification.json',dict(receipt,scope='direct inputs/source replay only; no DLL load or native rerun'))),flush=True)
            return
        save(out/'owned-job.json',dict(pid=os.getpid(),requires_owned_external_timeout_seconds=120))
        runtime=Path(args.runtime_dll).resolve(strict=True)
        with os.add_dll_directory(str(runtime.parent)):
            rt=C.WinDLL(str(runtime))
            def make_fixture(name):
                directory=out/name;directory.mkdir()
                image=directory/'typed-dispatch.dll';shutil.copyfile(args.fixture_dll,image)
                return Fixture(rt,C.WinDLL(str(image)))
            results=run_cases(rt,make_fixture)
        if refs!=[artifact(r['path'])for r in refs]:
            raise ValueError('Direct native inputs changed during execution')
        total=sum(r['calls']for r in results)
        if len(results)!=13 or total!=55:
            raise ValueError('Exact 13 groups/55 typed dispatch requests required')
        report=dict(verified=True,cases=results,case_count=len(results),typed_dispatch_requests=total,
            all_owners_heaps_and_Trace_TLS_closed=True,exact_production_unit=receipt['unit'],
            original_Java_entry_and_body_executed=True,Class_initializer_is_controlled_fixture=True,
            original_Objects_full_initialization_executed=False,compiler_sigpoly_invocation_seam_connected=False,
            whole_VM_or_game_executed=False,inputs=refs,inputs_before_after_equal=True,
            elapsed_seconds=time.monotonic()-started)
        print(json.dumps(save(out/'verification.json',report)),flush=True)
    except BaseException as error:
        save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),inputs=refs))
        raise

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('production-candidate','production-verification','fixture-verification','runtime-dll','fixture-dll','output'):
        parser.add_argument('--'+key,type=Path,required=True)
    parser.add_argument('--source-api',type=Path,default=ROOT/'scripts/method-handle-intrinsic-dispatch-source.py')
    parser.add_argument('--fixture-assembly',type=Path,default=FIXTURE_ASSEMBLY)
    parser.add_argument('--validate-inputs-only',action='store_true',help='Verify direct artifacts and replay source without loading a DLL')
    main(parser.parse_args())
