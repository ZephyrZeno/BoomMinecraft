"""Native virtual MemberName resolver regression tests on explicit small DLLs.

The class and interface groups use declared normal-heap VM
metadata fixtures. Error rows share an InternalError fixture constructor;
fixture message labels identify branches, not original JDK exception classes.
Legacy null/pending tests validate forwarding to explicit sentinel handlers.
No original Java consumer, typed invocation or whole-game success is inferred.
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
        if (directory/'tests/method_handle_constructor_native.py').is_file() and (directory/'native').is_dir():
            return directory
    raise RuntimeError('Normal-heap fixture/project root not found')

ROOT=installed_root()

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

T=load('virtual_service_normal_helpers',ROOT/'tests/method_handle_constructor_native.py')
R=load('virtual_service_symbolic_objects',ROOT/'tests/method_handle_intrinsic_resolve_native.py')
P,Q,U,fn,check=T.P,T.Q,T.U,T.fn,T.check
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_virtual_resolve.asm'

def artifact(path):
    p=Path(path).resolve(strict=True)
    with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))

def checked(ref):
    if not isinstance(ref,dict)or set(ref)!= {'path','digest'}or set(ref['digest'])!= {'size','sha256'}or artifact(ref['path'])!=ref:
        raise ValueError('Direct artifact identity mismatch')
    return ref

def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as f:json.dump(value,f,indent=2);f.write('\n')
    return artifact(path)

def fixture_class(module):
    F=module
    Helper=R.fixture_class(F)
    class BaseFixture(F.Fixture):
     method_type=Helper.method_type
     literal=Helper.literal
     def __init__(self,rt,dll):
      super().__init__(rt,dll)
      Q.in_dll(dll,'boom_heap_ptr').value=self.heap
      mt=self.buffer(struct.pack('<4I2Q2I',0x54595045,1,1,0,C.addressof(self.type_by_id[2]),0,0,0));self.type_by_id[15]=mt
      self.put64_at(C.addressof(self.records)+15*48,0,C.addressof(mt))
      layout=(C.c_ubyte*24).in_dll(dll,'fixture_method_type_layout')
      self.put64(self.pool,104,C.addressof(layout));self.put64(self.pool,112,C.addressof(mt))
      self.put32(self.pool,248,0);self.put32(self.pool,252,8)
      count=U.from_address(C.addressof(self.rmap)+8).value;old=Q.from_address(C.addressof(self.rmap)+16).value
      rows=self.buffer(C.string_at(old,count*40)+struct.pack('<QQIIQII',C.addressof(layout),C.addressof(mt),15,0,16,2,0))
      index=(Q*128)();self.keep.append(index)
      for off,val in ((8,count+1),(40,127),(44,0)):self.put32(self.rmap,off,val)
      self.put64(self.rmap,16,C.addressof(rows));self.put64(self.rmap,32,C.addressof(index))
      check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'extended type registry')
      namespaces=(U*(self.cap*3))(*list(range(self.cap))*3);self.keep.append(namespaces);self.put64(self.pool,216,C.addressof(namespaces))
      self.type_names=self.buffer(bytes(self.cap*16))
      for ident,text in ((2,'Ljava/lang/Object;'),(3,'Lfixture/Other;')):
       words=self.buffer(text.encode('utf-16-le'));C.memmove(C.addressof(self.type_names)+ident*16,struct.pack('<QII',C.addressof(words),len(text),1),16)
      self.put64(self.dummy,56,C.addressof(self.type_names))
      # Real production exception classes are separate; this fixture deliberately
      # maps all five error rows to its declared InternalError constructor.
      errors=self.buffer(C.string_at(C.addressof(self.exceptions),24)*5);messages=self.buffer(bytes(6*16))
      self.put64(self.pool,192,C.addressof(errors));self.put64(self.pool,200,C.addressof(messages))
     def member(self,name='speciesData',result=3,holder=None,flags=0x05010000):
      typ=self.method_type([],result);a=(Q*6)(self.heap,self.holder if holder is None else holder,self.string(name),typ,self.other,flags)
      value=fn(self.dll,'fixture_new_symbolic_member',P,P,P)(C.byref(self.ctx),a);check(value and not self.ctx.kind,'symbolic MemberName');return value
     def resolve(self,m,caller=0):
      a=(Q*4)(m,caller,0,0);return fn(self.dll,'boom_mhn_virtual_resolve_external',P,P,P)(C.byref(self.ctx),a)
     def info(self,m):
      a=(Q*1)(m);return fn(self.dll,'boom_mhn_virtual_vm_info_external',P,P,P)(C.byref(self.ctx),a)
     def view(self,m,flags):
      a=(Q*2)(m,flags);return fn(self.dll,'fixture_member_view',P,P,P)(C.byref(self.ctx),a)
    class Fixture(BaseFixture):
        def __init__(self,rt,dll):
            super().__init__(rt,dll)
            self.error_words=[]
            self.messages=Q.from_address(C.addressof(self.pool)+200).value
            for index,text in enumerate(['FIXTURE_NULL','FIXTURE_UNUSED','FIXTURE_NOTHING','FIXTURE_MISSING_OR_ICCE','FIXTURE_ACCESS','FIXTURE_OLD_STATIC']):
                chars=self.buffer(text.encode('utf-16-le'));self.error_words.append(text)
                C.memmove(self.messages+index*16,struct.pack('<QII',C.addressof(chars),len(text),0),16)

        def invoke(self,m,*,caller=0,lookup_mode=0,speculative=False,info=False,ctx=None):
            a=(Q*1)(m)if info else(Q*4)(m,caller,lookup_mode,int(speculative))
            return fn(self.dll,'boom_mhn_virtual_vm_info_external'if info else'boom_mhn_virtual_resolve_external',P,P,P)(C.byref(ctx or self.ctx),a)

        def pending_message(self):
            pending=self.ctx.pending
            check(pending and fn(self.rt,'boom_heap_contains',U,P,P)(self.heap,pending)==1,'real fixture pending exception')
            string=Q.from_address(pending+8).value
            check(string and fn(self.rt,'boom_heap_contains',U,P,P)(self.heap,string)==1,'real exception detail String')
            value=Q.from_address(string).value;coder=C.c_ubyte.from_address(string+12).value
            check(value and coder in (0,1)and fn(self.rt,'boom_heap_contains',U,P,P)(self.heap,value)==1,'normal String byte array')
            size=Q.from_address(value-16).value;check(size<=1024,'fixture bounded String decode')
            return C.string_at(value,size).decode('latin-1'if not coder else'utf-16-le')

        def clear(self):
            self.ctx.kind=0;self.ctx.pending=0

    return Fixture

def run_original_cases(rt,make_fixture):
    results=[]
    def case(name,body):
        f=make_fixture('original_'+name)
        try:
            body(f)
            check(U.from_address(C.addressof(f.owner)+72).value==0,'old user leak')
            check(U.from_address(C.addressof(f.owner)+80).value==0,'scratch leak')
            results.append(dict(case=name,passed=True))
        finally:
            f.clear();f.close()
    def basic(f):
     m=f.member();before=f.fields(m);f.ctx.pc=18;f.ctx.method=24;f.ctx.opaque=0x1122334455667788;ctx=bytes(f.ctx)
     got=f.resolve(m);check(got==m and not f.ctx.kind,'abstract resolve '+str((got,f.ctx.kind)))
     fields=f.fields(m);check(fields['flags']==0x05010400 and fields['method'],'real abstract RMN')
     check(all(fields[k]==before[k]for k in ('name','type','resolution'))and bytes(f.ctx)==ctx,'fields/Context preserved')
     a,b=f.info(m),f.info(m);check(a and b and a!=b and not f.ctx.kind,'fresh VMInfo')
     check(Q.from_address(a).value!=Q.from_address(b).value and C.c_int64.from_address(Q.from_address(a).value).value==0,'source logical index')
     check(Q.from_address(a+8).value==m,'same MemberName VMInfo')
    case('abstract_Code0_canonical_RMN_and_fresh_virtual_VMInfo',basic)
    def direct(f):
     m=f.member('privateMethod',2);check(f.resolve(m)==m and f.fields(m)['flags']==0x07010002,'private normalization')
     a=f.info(m);check(a and C.c_int64.from_address(Q.from_address(a).value).value==-2,'direct index')
    case('private_REF5_normalizes_to_REF7',direct)
    def views(f):
     a=f.member();check(f.resolve(a)==a,'resolve virtual');rmn=f.fields(a)['method']
     f.view(a,0x07010400);info=f.info(a);check(info and C.c_int64.from_address(Q.from_address(info).value).value==0 and f.fields(a)['method']==rmn,'special view preserves canonical virtual index')
     b=f.member('privateMethod',2);check(f.resolve(b)==b,'resolve direct');f.view(b,0x05010002)
     info=f.info(b);check(info and C.c_int64.from_address(Q.from_address(info).value).value==-2,'normal view preserves canonical direct index')
    case('both_Java_5_7_views_share_RMN_and_source_index',views)
    def shared(f):
     a,b=f.member(),f.member();check(f.resolve(a)==a and f.resolve(b)==b,'both resolutions')
     check(f.fields(a)['method']==f.fields(b)['method'],'unique RMN')
    case('same_declared_identity_reuses_RMN',shared)
    def inherited(f):
     f.put32_at(C.addressof(f.class_records)+3*64,0,2)
     m=f.member(holder=f.mirror(3));check(f.resolve(m)==m and f.fields(m)['clazz']==f.holder,'canonical inherited declaring holder')
    case('inherited_abstract_member_keeps_declaring_holder',inherited)
    def reject(f):
     m=f.member('absent',2);before=f.fields(m);check(not f.resolve(m) and f.ctx.kind==16 and not f.fields(m)['method'],'missing native exception');f.ctx.kind=0;f.ctx.pending=0
    case('missing_member_propagates_real_fixture_exception',reject)
    def legacy(f):
     m=f.member(flags=0x06010000);before=bytes(f.ctx);check(f.resolve(m)==0x5720 and bytes(f.ctx)==before,'old route')
    case('ordinary_static_requests_delegate_to_prior_intrinsic_route',legacy)

    return results

def run_cases(rt,make_fixture):
    results=[]
    def case(name,body):
        f=make_fixture(name)
        try:
            extra=body(f)
            check(U.from_address(C.addressof(f.owner)+72).value==0,'old owner lease leak')
            check(U.from_address(C.addressof(f.owner)+80).value==0,'temporary Scratch32 leak')
            f.clear();f.close()
            results.append(dict(case=name,verified=True,**(extra or {})));print(name,'PASS',flush=True)
        except BaseException:
            f._failure_context=bytes(f.ctx).hex()
            raise

    def private_static(f):
        row=f.method_by_uid[105];f.put32_at(row['row_pointer'],8,0xa)
        for ident,pkg in ((2,100),(3,200)):
            at=C.addressof(f.class_records)+ident*64
            f.put32_at(at,12,pkg);f.put32_at(at,16,ident);f.put32_at(at,20,1)
        caller=f.mirror(3);member=f.member('staticMethod',2);before=f.fields(member)
        check(not f.invoke(member,caller=caller)and f.ctx.kind==16,'private static fixture error')
        message=f.pending_message();check(message=='FIXTURE_ACCESS','access must precede static conflict '+message)
        check(f.fields(member)==before,'error did not publish MemberName')
        return dict(calls=1,fixture_exception_message=message,original_JDK_exception_class_not_claimed=True)
    case('private_static_access_failure_precedes_static_conflict',private_static)

    def loader_static(f):
        f.put32_at(f.method_by_uid[105]['row_pointer'],8,9)
        caller=f.mirror(3);member=f.member('staticMethod',2);before=f.fields(member)
        namespaces=Q.from_address(C.addressof(f.pool)+216).value
        U.from_address(namespaces+2*4).value=3
        check(not f.invoke(member,caller=caller)and f.ctx.kind==20 and not f.ctx.pending,'loader mismatch must remain explicitly unsupported before static error')
        check(f.fields(member)==before,'loader mismatch did not publish')
        return dict(calls=1,loader_constraint_current_domain='unsupported kind20',fixture_ICCE_not_thrown_first=True,original_loader_error_not_claimed=True)
    case('loader_mismatch_precedes_static_conflict',loader_static)

    def static_public(f):
        f.put32_at(f.method_by_uid[105]['row_pointer'],8,9)
        member=f.member('staticMethod',2)
        check(not f.invoke(member)and f.ctx.kind==16,'actual fixture static mismatch')
        message=f.pending_message();check(message=='FIXTURE_MISSING_OR_ICCE','fixture static error branch')
        return dict(calls=1,fixture_exception_message=message,real_ICCE_type_not_claimed=True)
    case('accessible_static_reaches_static_conflict_branch',static_public)

    def views(f):
        calls=0
        for name,result,expected,canonical in [('speciesData',3,0,0x05010400),('privateMethod',2,-2,0x07010002),('finalMethod',2,-2,0x07010011)]:
            member=f.member(name,result);check(f.invoke(member)==member,'normal canonical resolution');calls+=1
            rmn=f.fields(member)['method'];record=f.read_record(rmn);record_bytes=C.string_at(record,128)
            for view in (5,7):
                flags=(canonical&~0x0f000000)|(view<<24);f.view(member,flags)
                value=f.invoke(member,info=True);calls+=1
                check(value and not f.ctx.kind,'both Java view kinds accepted')
                index=C.c_int64.from_address(Q.from_address(value).value).value
                check(index==expected and f.fields(member)['method']==rmn and Q.from_address(value+8).value==member,'source index/record identity retained across view')
                check(C.string_at(record,128)==record_bytes,'view did not mutate canonical Record128')
            f.view(member,canonical^1)
            check(not f.invoke(member,info=True)and f.ctx.kind==20,'other modifier bit tamper rejected');calls+=1;f.clear()
            f.view(member,canonical^0x100000)
            check(not f.invoke(member,info=True)and f.ctx.kind==20,'CallerSensitive bit tamper rejected');calls+=1;f.clear()
            f.view(member,canonical)
        return dict(calls=calls,canonical_Record128_unchanged=True,source_index_from_canonical_metadata=True,modifier_and_CS_tamper_rejected=True)
    case('all_5_7_views_only_refkind_may_change',views)

    def pending(f):
        member=f.member();f.ctx.kind=16;f.ctx.pc=83;f.ctx.method=84;f.ctx.depth=9;f.ctx.pending=f.other;f.ctx.opaque=0xfedcba9876543210
        before=bytes(f.ctx);a=f.invoke(member);b=f.invoke(member,info=True)
        check((a,b)==(0x5720,0x5721)and bytes(f.ctx)==before,'pending route delegates without any Context32 change')
        check(U.in_dll(f.dll,'fixture_legacy_resolve_count').value==1 and U.in_dll(f.dll,'fixture_legacy_info_count').value==1,'explicit old-route sentinels')
        return dict(calls=2,all_Context32_bytes_preserved=True,scope='router forwarding to declared fixture sentinels; not prior native pending semantics')
    case('incoming_pending_and_opaque_delegation',pending)

    def nulls(f):
        before=bytes(f.ctx)
        check(f.invoke(0)==0x5720 and f.invoke(0,info=True)==0x5721 and bytes(f.ctx)==before,'null input delegates exact old-route sentinel')
        unresolved_special=f.member(flags=0x07010000)
        check(f.invoke(unresolved_special)==0x5720 and not f.ctx.kind,'unresolved findSpecial is prior domain')
        return dict(calls=3,scope='null/unresolved-special router forwarding only',actual_NullPointerException_not_claimed=True)
    case('null_and_unresolved_REF7_boundary',nulls)

    def interface(f):
        f.put32_at(C.addressof(f.class_records)+2*64,4,0x201)
        # A class selector must never be inferred from an interface identity.
        f.put32_at(C.addressof(f.virtual_rows)+101*32,24,0)
        member=f.member();before=f.fields(member)
        check(not f.invoke(member)and f.ctx.kind==20,'no ordinary REF5 selector for interface')
        check(f.fields(member)==before,'no REF5 publication for interface')
        return dict(calls=1,class_selector_rejected=True)
    case('interface_is_not_an_ordinary_REF5_selector',interface)

    def array(f):
        # Normal JCLS ArrayClass row requires the real Object component ID.
        f.put32_at(C.addressof(f.records)+5206*48,8,2)
        holder=f.mirror(5206);member=f.member(holder=holder);before=f.fields(member)
        check(not f.invoke(member)and f.ctx.kind==20,'array symbolic owner remains unprovided')
        check(f.fields(member)==before,'array did not publish')
        return dict(calls=1,Object_clone_array_access_not_granted=True)
    case('unprovided_array_symbolic_owner_boundary',array)

    def rmn_failure(f):
        member=f.member();before=f.fields(member);extension=f.buffer(b'OPAQUE32'+bytes(152));opaque=C.addressof(extension);f.ctx.opaque=opaque
        U.in_dll(f.dll,'fixture_callback_failure').value=20
        check(not f.invoke(member)and f.ctx.kind==20,'actual RMN Class callback failure')
        check(f.fields(member)==before and f.ctx.opaque==opaque,'failed RMN callback retains MemberName and opaque')
        check(U.in_dll(f.dll,'fixture_rmn_initializations').value==1,'actual fixture Class init executed once')
        return dict(calls=1,normal_Class_ensure_failure=True,no_canonical_RMN_published=True)
    case('RMN_Class_callback_failure_releases_owner',rmn_failure)

    def long_failure(f):
        member=f.member();check(f.invoke(member)==member,'resolved before VMInfo Long failure')
        roots=bytes(f.owner_roots);rmn=f.fields(member)['method']
        initializer=Q.from_address(C.addressof(f.rmn_desc)+16).value
        f.put64(f.long_desc,16,initializer)
        U.in_dll(f.dll,'fixture_callback_failure').value=20;extension=f.buffer(b'OPAQUE32'+bytes(152));opaque=C.addressof(extension);f.ctx.opaque=opaque
        check(not f.invoke(member,info=True)and f.ctx.kind==20,'actual Long Class callback failure after array allocation')
        check(bytes(f.owner_roots)==roots and f.fields(member)['method']==rmn and f.ctx.opaque==opaque,'VMInfo scratch released while strong canonical roots stay exact')
        check(U.in_dll(f.dll,'fixture_rmn_initializations').value==2,'Long descriptor invoked declared fixture initializer')
        return dict(calls=2,array_root_rollback_after_Long_ensure_failure=True,canonical_roots_preserved=True)
    case('VMInfo_Long_callback_failure_releases_Scratch32',long_failure)

    def threads(f,flags=0x05010000):
        members=[[f.member(flags=flags)for _ in range(8)]for _ in range(4)]
        barrier=threading.Barrier(4);failures=[];reports=[];lock=threading.Lock()
        def work(ordinal):
            try:
                ctx=type(f.ctx)();ctx.pc=170+ordinal;ctx.method=180+ordinal;ctx.opaque=0x1020304050607000+ordinal
                incoming=bytes(ctx);ids=[];barrier.wait(timeout=10)
                for member in members[ordinal]:
                    check(f.invoke(member,ctx=ctx)==member and bytes(ctx)==incoming,'thread local Context32 and real resolution')
                    ids.append(f.fields(member)['method'])
                with lock:reports.append(dict(OS_thread=threading.get_native_id(),RMNs=ids,calls=len(ids)))
            except BaseException as error:
                with lock:failures.append(repr(error))
        workers=[threading.Thread(target=work,args=(i,))for i in range(4)]
        for thread in workers:thread.start()
        for thread in workers:thread.join(15)
        check(not any(t.is_alive()for t in workers)and not failures and len(reports)==4,'four workers finished '+repr(failures))
        allrmns={x for r in reports for x in r['RMNs']}
        check(len(allrmns)==1 and next(iter(allrmns))and len({r['OS_thread']for r in reports})==4,'one canonical RMN across four actual OS threads')
        return dict(calls=sum(r['calls']for r in reports),OS_thread_ids=[r['OS_thread']for r in reports],canonical_RMN=next(iter(allrmns)),all_thread_Context32_exact=True)
    case('four_OS_threads_share_original_canonical_RMN',threads)

    def interface_source(f,uid=101,mods=0x401):
        row=f.method_by_uid[uid]
        f.put32_at(C.addressof(f.class_records)+2*64,4,0x601)
        f.put32_at(row['row_pointer'],8,mods)
        # The class selector catalog carries the original identity only.
        slot=C.addressof(f.virtual_rows)+uid*32
        C.memmove(slot,struct.pack('<4Iq2I',uid,2,row['slot'],0,0,0,0),32)
        return slot

    def resolve_interface(f):
        interface_source(f)
        members=[f.member(flags=0x09010000)for _ in range(2)]
        ctx=bytes(f.ctx);table=bytes(f.virtual_rows);rmns=set()
        for m in members:
            before=f.fields(m)
            check(f.invoke(m)==m and f.invoke(m)==m,'new and resolved REF9')
            after=f.fields(m);rmns.add(after['method'])
            check(after['flags']==0x09010401 and after['method'],'canonical public abstract interface')
            check(all(after[k]==before[k]for k in ('clazz','type','name','resolution')),'retain Java identity')
            a=f.info(m);b=f.info(m)
            check(a and b and a!=b and Q.from_address(a).value!=Q.from_address(b).value,'fresh VMInfo')
            for info in (a,b):
                check(Q.from_address(info+8).value==m and
                      C.c_int64.from_address(Q.from_address(info).value).value==1,'interface slot, not class selector')
        check(len(rmns)==1 and bytes(f.ctx)==ctx and bytes(f.virtual_rows)==table,'one RMN, unchanged Context and table')
        return dict(calls=8)
    case('REF9_abstract_identity_and_fresh_VMInfo',resolve_interface)

    def default_interface(f):
        interface_source(f,106,1)
        m=f.member('sensitiveMethod',2,flags=0x09010000)
        check(f.invoke(m)==m and f.fields(m)['flags']==0x09110001,'caller-sensitive interface default')
        info=f.info(m)
        check(info and C.c_int64.from_address(Q.from_address(info).value).value==6,'declared default slot')
        f.view(m,0x09010001)
        check(not f.info(m) and f.ctx.kind==20,'lost CallerSensitive rejected')
        f.clear();f.view(m,0x05110001)
        check(not f.info(m) and f.ctx.kind==20,'interface cannot alias a class selector')
        return dict(calls=4)
    case('REF9_default_method_and_view_checks',default_interface)

    def wrong_class(f):
        m=f.member(flags=0x09010000);before=f.fields(m)
        check(not f.invoke(m) and f.ctx.kind==20 and f.fields(m)==before,'REF9 on ordinary class')
        return dict(calls=1)
    case('REF9_class_holder_rejected',wrong_class)

    def malformed(f):
        slot=interface_source(f)
        m=f.member(flags=0x09010000);before=f.fields(m)
        for offset in range(0,32,4):
            v=U.from_address(slot+offset);v.value^=1
            try:
                check(not f.invoke(m) and f.ctx.kind==20 and f.fields(m)==before,'noncanonical identity')
            finally:
                v.value^=1;f.clear()
        check(f.invoke(m)==m,'valid declaration after rejected rows')
        return dict(calls=9)
    case('REF9_conflicting_identity_and_reserved_words',malformed)

    def authority(f):
        interface_source(f)
        m=f.member(flags=0x09010000);before=f.fields(m)
        mark=C.addressof(f.normal_ranges)+2*16
        method=f.method_by_uid[101]['row_pointer']
        invalid=[(mark,1),(mark+4,0),(mark+4,8),(mark+8,0),(mark+12,1),
                 (method+8,2),(method+8,0x11),(method+8,0x101)]
        for address,value in invalid:
            cell=U.from_address(address);original=cell.value;cell.value=value
            try:
                check(not f.invoke(m) and f.ctx.kind and f.fields(m)==before,'invalid range or modifiers')
            finally:
                cell.value=original;f.clear()
        check(f.invoke(m)==m,'range restoration')
        return dict(calls=len(invalid)+1)
    case('REF9_reject_invalid_range_and_ineligible_modifiers',authority)

    def constraints(f):
        interface_source(f)
        caller=f.mirror(3);m=f.member(flags=0x09010000);before=f.fields(m)
        namespaces=Q.from_address(C.addressof(f.pool)+216).value
        result=U.from_address(namespaces+3*4);original=result.value;result.value=2
        try:
            check(not f.invoke(m,caller=caller) and f.ctx.kind==20 and not f.ctx.pending,'loader mismatch')
            check(f.fields(m)==before,'failed loader constraint published a method')
        finally:
            result.value=original;f.clear()
        check(f.invoke(m,caller=caller)==m,'loader constraint restored')
        return dict(calls=2)
    case('REF9_loader_constraint_before_publication',constraints)

    def signature(f):
        interface_source(f)
        m=f.member(result=2,flags=0x09010000);before=f.fields(m)
        check(not f.invoke(m,speculative=True) and not f.ctx.kind and not f.ctx.pending,'speculative miss')
        check(not f.invoke(m) and f.ctx.kind==16 and f.ctx.pending and f.fields(m)==before,'signature mismatch')
        return dict(calls=2)
    case('REF9_wrong_return_type_and_speculative_miss',signature)

    def conflict(f):
        interface_source(f,105,9)
        m=f.member('staticMethod',2,flags=0x09010000);before=f.fields(m)
        check(not f.invoke(m) and f.ctx.kind==16 and f.fields(m)==before,'static interface conflict')
        return dict(calls=1)
    case('REF9_static_conflict',conflict)

    def concurrent(f):
        interface_source(f)
        return threads(f,0x09010000)
    case('REF9_four_OS_threads_share_one_RMN',concurrent)
    return results

def validate_inputs(args):
    production_ref=artifact(args.production_verification)
    production=json.loads(args.production_verification.read_bytes())
    if not production.get('verified')or production.get('complete_COFF_equal')is not True:
        raise ValueError('Actual production complete COFF proof required')
    def production_unit(role):
        unit,=[u for u in production['units'] if u.get('role')==role]
        if unit['complete_COFF_equal'] is not True:
            raise ValueError('Missing paired assembly proof for '+role)
        return unit
    unit=production_unit('mhn-virtual-resolver')
    owner=production_unit('mhn-virtual-owner')
    refs=[production_ref,*[checked(u[k])for u in (unit,owner)
                           for k in ('assembly','object','canonical_assembly','canonical_object')]]
    source=load('formal_virtual_service_source',args.source_api)
    owner_api=ROOT/'scripts/method-handle-virtual-owner-source.py'
    owner_kernel=ROOT/'native/kernels/mhn_virtual_owner.asm.inc'
    renderer=load('formal_virtual_owner_source',owner_api)
    for u,text in ((unit,source.render_runtime()),(owner,renderer.assembly(owner_kernel.read_text('utf8')))):
        for key in ('assembly','canonical_assembly'):
            if text.encode()!=Path(u[key]['path']).read_bytes():
                raise ValueError('Current sources must replay both production units')
    refs += [artifact(args.source_api),artifact(source.SERVICE),artifact(source.LOOKUP),
             artifact(owner_api),artifact(owner_kernel)]
    native_ref=artifact(args.fixture_receipt);native=json.loads(args.fixture_receipt.read_bytes())
    if not native.get('verified')or native.get('all_owners_heaps_closed')is not True:
        raise ValueError('Actual completed small-fixture native receipt required')
    image=checked(native['actual_DLL'])
    if image!=artifact(args.fixture_dll):
        raise ValueError('Fixture image differs from the tested DLL')
    runtime=artifact(args.runtime_dll)
    if runtime not in native.get('inputs',[]):
        raise ValueError('Runtime DLL is not the receipt runtime')
    checked(runtime)
    original=json.loads(args.fixture_link_command.read_bytes())
    linked=[Path(v)for v in original if str(v).lower().endswith('.obj')]
    paths=[p.resolve()for p in linked]
    for path in (args.fixture_object,Path(unit['object']['path']),Path(owner['object']['path'])):
        if paths.count(path.resolve())!=1:
            raise ValueError('Expected exactly one linked copy of '+path.name)
    if args.fixture_object.with_suffix('.asm').read_bytes()!=args.fixture_assembly.read_bytes():
        raise ValueError('Long-term fixture source differs from the linked assembly source')
    if any(not Path(v).is_file()for v in linked):
        raise ValueError('Missing directly consumed fixture object')
    refs += [native_ref,image,runtime,artifact(args.fixture_link_command),artifact(args.fixture_object),
             artifact(args.fixture_object.with_suffix('.asm')),artifact(args.fixture_assembly),artifact(args.fixture_module),
             artifact(R.__file__),artifact(T.__file__),artifact(__file__)]
    refs += [artifact(v)for v in linked]
    return dict(verified=True,scope='direct artifacts and current source replay; no native execution',
                production_unit=unit,owner_unit=owner,inputs=refs,historical_source_inputs_not_recursively_revalidated=True)

def main(args):
    out=args.output;out.mkdir(parents=True,exist_ok=False);refs=[];started=time.monotonic();last=[]
    try:
        receipt=validate_inputs(args);refs=receipt['inputs']
        if args.validate_inputs_only:
            print(json.dumps(save(out/'verification.json',receipt)),flush=True);return
        module=load('formal_virtual_owner_fixture_selected',args.fixture_module)
        Class=fixture_class(module)
        save(out/'owned-job.json',dict(pid=os.getpid(),requires_external_owned_timeout_seconds=90))
        with os.add_dll_directory(str(args.runtime_dll.resolve().parent)):
            rt=C.WinDLL(str(args.runtime_dll.resolve()))
            def make(name):
                directory=out/name;directory.mkdir();image=directory/'virtual-resolve.dll';shutil.copyfile(args.fixture_dll,image)
                value=Class(rt,C.WinDLL(str(image)));last[:]=[value,name];return value
            original=run_original_cases(rt,make)
            extra=run_cases(rt,make)
        check(refs==[artifact(r['path'])for r in refs],'current direct inputs changed')
        check(len(original)==7 and len(extra)==20,'exact regression group count')
        proof=dict(verified=True,original_seven=original,extended_eleven=extra[:11],interface_cases=extra[11:],case_count=27,
            original_native_groups=7,extended_native_groups=11,extended_service_requests=sum(r['calls']for r in extra[:11]),
            interface_service_requests=sum(r['calls']for r in extra[11:]),
            all_owners_heaps_closed=True,actual_DLL=artifact(args.fixture_dll),
            fixture_errors_not_original_JDK_exception_types=True,legacy_null_pending_scope_is_sentinel_forwarding=True,
            Python_managed_field_writes=False,original_Java_consumer_or_whole_VM_executed=False,
            inputs=refs,inputs_before_after_equal=True,elapsed_seconds=time.monotonic()-started)
        print(json.dumps(save(out/'verification.json',proof)),flush=True)
    except BaseException as error:
        observation={}
        if last:
            value,name=last;observation=dict(case=name,Context=bytes(value.ctx).hex(),owner=C.string_at(value.owner,128).hex())
        save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),observation=observation,inputs=refs));raise

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('production-verification','fixture-receipt','fixture-link-command','fixture-object','fixture-dll','runtime-dll','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--fixture-module',type=Path,default=ROOT/'tests/method_handle_virtual_owner_native.py')
    parser.add_argument('--source-api',type=Path,default=ROOT/'scripts/method-handle-virtual-resolve-source.py')
    parser.add_argument('--fixture-assembly',type=Path,default=FIXTURE_ASSEMBLY)
    parser.add_argument('--validate-inputs-only',action='store_true')
    main(parser.parse_args())
