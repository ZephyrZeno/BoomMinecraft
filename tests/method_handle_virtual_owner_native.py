"""Controlled source-virtual metadata on the actual normal-heap Ctor fixture.

Python writes VM metadata only; normal Class/RMN creation uses original ASM.
The small profile is synthetic and does not claim original Java body execution.
"""
import ctypes as C
import importlib.util
from pathlib import Path
import struct
import argparse
import hashlib
import json
import os
import shutil
import sys
import threading
import time
import traceback
sys.dont_write_bytecode=True

def installed_root():
    for directory in Path(__file__).resolve().parents:
        if (directory/'tests/method_handle_constructor_native.py').is_file() and (directory/'native').is_dir():
            return directory
    raise RuntimeError('Original formal constructor fixture/project root not found')


ROOT = installed_root()


def load(name,path):
    s=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m


F=load('virtual_owner_original_fixture',ROOT/'tests/method_handle_constructor_native.py')
T,P,Q,U,fn,check=F.T,F.P,F.Q,F.U,F.fn,F.check


class Fixture(F.Fixture):
    def __init__(self,rt,dll):
        super().__init__(rt,dll)
        self.virtual_pool=(C.c_ubyte*128).in_dll(dll,'boom_mhn_virtual_pool')
        self.virtual_rows=(C.c_ubyte*(256*32)).in_dll(dll,'boom_mhn_virtual_rows')
        self.virtual_selectors=(C.c_ubyte*256).in_dll(dll,'boom_mhn_virtual_selectors')
        self.bspc=(C.c_ubyte*128).in_dll(dll,'boom_mhn_basic_signature_pool')
        self.namespace_token=0x33445566778899aa
        self.methods=[dict(uid=101,holder=2,slot=1,mods=0x400,kind=5,index=0,name='speciesData',result=3),
            dict(uid=103,holder=2,slot=3,mods=2,kind=7,index=-2,name='privateMethod',result=2),
            dict(uid=104,holder=2,slot=4,mods=0x11,kind=7,index=-2,name='finalMethod',result=2),
            dict(uid=105,holder=2,slot=5,mods=8,kind=0,index=0,name='staticMethod',result=2),
            dict(uid=106,holder=2,slot=6,mods=1,kind=5,index=1,name='sensitiveMethod',result=2,CS=True),
            dict(uid=107,holder=2,slot=7,mods=1,kind=5,index=2,name='virtualMethod',result=2),
            dict(uid=200,holder=3,slot=0,mods=1,kind=7,index=-2,name='finalClassMethod',result=2)]
        self.method_by_uid={r['uid']:r for r in self.methods}
        self.method_ranges[4:8]=(100,8,200,1)
        self.put32_at(C.addressof(self.class_records)+2*64,4,1)
        self.put32_at(C.addressof(self.class_records)+3*64,4,0x11)
        self.method_facts[106]=1
        self.normal_rows=self.buffer(bytes(144*len(self.methods)))
        for ordinal,row in enumerate(self.methods):
            row['ordinal']=ordinal
            row['flags']=(row['kind']<<24)|0x10000|row['mods']|(0x100000 if row.get('CS')else 0)
            row['row_pointer']=C.addressof(self.normal_rows)+144*ordinal
            name=self.buffer(row['name'].encode('utf-16-le'))
            C.memmove(row['row_pointer'],struct.pack('<4I',row['holder'],row['slot'],row['mods'],0),16)
            self.put64_at(row['row_pointer'],40,C.addressof(name))
            self.put32_at(row['row_pointer'],48,len(row['name']))
            self.put32_at(row['row_pointer'],52,row['result'])
            if row['kind']:
                C.memmove(C.addressof(self.virtual_rows)+32*row['uid'],
                          struct.pack('<4Iq2I',row['uid'],row['holder'],row['slot'],row['flags'],row['index'],1,0),32)
            if row['kind']==5:
                C.memmove(C.addressof(self.virtual_selectors)+16*row['index'],
                          struct.pack('<4I',row['uid'],row['holder'],row['slot'],ordinal),16)
        self.put32(self.nmth,12,len(self.methods))
        self.put64(self.nmth,40,C.addressof(self.normal_rows))
        # NMTH Range16 supports Root's lookup fixture without changing original rows.
        self.normal_ranges=self.buffer(bytes(self.cap*16))
        self.put32_at(C.addressof(self.normal_ranges)+2*16,0,0)
        self.put32_at(C.addressof(self.normal_ranges)+2*16,4,6)
        self.put32_at(C.addressof(self.normal_ranges)+2*16,8,1)
        self.put32_at(C.addressof(self.normal_ranges)+3*16,0,6)
        self.put32_at(C.addressof(self.normal_ranges)+3*16,4,1)
        self.put32_at(C.addressof(self.normal_ranges)+3*16,8,1)
        self.put64(self.nmth,32,C.addressof(self.normal_ranges))
        for off,value in [(0,0x43505342),(4,1),(8,128),(12,self.cap)]:self.put32(self.bspc,off,value)
        self.put64(self.bspc,16,self.epoch);self.put64(self.bspc,24,self.namespace_token)
        for off,value in [(0,0x5256484d),(4,1),(8,128),(12,256),(64,32),(68,3),(72,16),
                          (76,self.cap),(80,6),(84,3),(88,3),(92,1)]:self.put32(self.virtual_pool,off,value)
        for off,value in [(16,C.addressof(self.pool)),(24,C.addressof(self.nmth)),
                          (32,C.addressof(self.virtual_rows)),(40,C.addressof(self.virtual_selectors)),
                          (48,self.epoch),(56,self.namespace_token)]:self.put64(self.virtual_pool,off,value)

    @staticmethod
    def put64_at(pointer,offset,value):Q.from_address(pointer+offset).value=value

    def enter(self):return fn(self.dll,'boom_mhn_method_owner_enter',U,P)(C.addressof(self.owner))
    def leave(self):return fn(self.dll,'boom_mhn_method_owner_leave',U,P)(C.addressof(self.owner))

    def new_rmn(self,ctx=None):
        ctx=ctx or self.ctx
        check(fn(self.rt,'boom_class_ensure32',U,P,P)(C.addressof(self.rmn_desc),C.byref(ctx))==0,'actual RMN class ensure')
        value=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.rmn_layout),C.byref(ctx))
        check(value and not ctx.kind,'actual normal zero-field RMN')
        return value

    def mirror(self,type_id):
        value=fn(self.rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),type_id)
        check(value and not self.ctx.kind,'actual canonical Class mirror')
        return value

    def commit(self,uid=101,*,rmn=None,holder=None):
        row=self.method_by_uid[uid]
        body=struct.pack('<4I6Q',uid,row['holder'],row['slot'],row['flags'],row['row_pointer'],0,
                         self.mirror(row['holder'])if holder is None else holder,
                         self.new_rmn()if rmn is None else rmn,self.epoch,0)
        return self.buffer(body)

    def intern(self,commit,pool=None):
        return fn(self.dll,'boom_mhn_virtual_owner_intern',U,P,P,P)(C.addressof(self.owner),
             C.addressof(commit),C.addressof(self.virtual_pool)if pool is None else pool)

    def query(self,uid=101,row=None,pool=None):
        return fn(self.dll,'boom_mhn_virtual_source_query',P,P,U,P)(
            C.addressof(self.virtual_pool)if pool is None else pool,uid,
            self.method_by_uid[uid]['row_pointer']if row is None else row)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def save(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
    return artifact(path)


def run_cases(rt, make_fixture):
    """Run the eleven verified cases against caller-supplied original ASM fixture."""
    results = []
    def case(name, body):
        f = make_fixture()
        try:
            extra = body(f)
            results.append(dict(case=name, passed=True, **(extra or {})))
        finally:
            f.close()
    def admitted(f,body):
        check(f.enter()==0,'old owner admission')
        try:return body()
        finally:check(f.leave()==0,'old owner finally leave')
    def publish(f,uid=101):
        commit=f.commit(uid)
        check(f.intern(commit)==0,'actual virtual native publication')
        return Q.from_address(C.addressof(commit)+56).value,commit

    def abstract(f):
        def work():
            row=f.query()
            check(row==C.addressof(f.virtual_rows)+101*32,'abstract source row lookup')
            f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=42,77,9,0x987654321
            before=bytes(f.ctx)
            rmn,c=publish(f)
            record=fn(f.dll,'boom_mhn_method_owner_find',P,P,P)(C.addressof(f.owner),rmn)
            check(record and U.from_address(record+16).value==101 and U.from_address(record+28).value==0x05010400,
                  'abstract canonical original UID/flags')
            check(Q.from_address(record+40).value==f.method_by_uid[101]['row_pointer'],'real NMTH row identity')
            check(Q.from_address(record+48).value==Q.from_address(record+56).value==0,'reserved fields used for vmindex')
            check(Q.from_address(row+16).value==0,'source logical selector identity')
            check(bytes(f.ctx)==before and U.in_dll(f.dll,'fixture_holder_initializations').value==0,
                  'Context or represented Class initialized')
            check(U.from_address(record+4).value==1 and U.from_address(record).value==2,'old Record128 kind/state')
            return dict(canonical_flags='0x05010400',abstract_Code0_metadata=True,callable_entry_claimed=False)
        return admitted(f,work)
    case('abstract_Code0_original_method_identity_normal_RMN_and_no_holder_init',abstract)

    def canonical(f):
        def work():
            a,_=publish(f);b,_=publish(f)
            check(a==b and U.from_address(C.addressof(f.owner)+76).value==1,'duplicate virtual RMN')
            for uid in (103,104,200):
                row=f.query(uid)
                check(row and Q.from_address(row+16).value==0xfffffffffffffffe,'direct source vmindex')
                rmn,c=publish(f,uid)
                record=fn(f.dll,'boom_mhn_method_owner_find',P,P,P)(C.addressof(f.owner),rmn)
                check(U.from_address(record+28).value==f.method_by_uid[uid]['flags'],'source direct normalization lost')
                forged=f.commit(uid)
                f.put32(forged,12,0x05010000|f.method_by_uid[uid]['mods'])
                check(f.intern(forged)==4,'input REF5 blindly retained for a direct source row')
            cs,_=publish(f,106)
            record=fn(f.dll,'boom_mhn_method_owner_find',P,P,P)(C.addressof(f.owner),cs)
            check(U.from_address(record+28).value==0x05110001,'real source CallerSensitive bit')
            return dict(source_proven_direct_methods=[103,104,200],canonical_RMN_reused=True,CallerSensitive_fact_checked=True)
        return admitted(f,work)
    case('canonical_reuse_private_final_class_direct7_and_true_CS',canonical)

    def coexist(f):
        mn=f.new_member();f.init(mn,f.new_ctor())
        ctor_rmn=f.fields(mn)['method']
        def work():
            vrmn,_=publish(f)
            static=f.commit(105)
            f.put32(static,12,0x06010008)
            check(f.intern(static)==4,'new virtual interner admitted static')
            check(fn(f.dll,'boom_mhn_method_owner_intern',U,P,P)(C.addressof(f.owner),C.addressof(static))==0,
                  'old REF6 interner changed')
            invalid=f.commit()
            check(fn(f.dll,'boom_mhn_method_owner_intern',U,P,P)(C.addressof(f.owner),C.addressof(invalid))==4,
                  'old REF6 interner now admits virtual')
            values=[ctor_rmn,vrmn,Q.from_address(C.addressof(static)+56).value]
            check(len(set(values))==3 and all(fn(f.dll,'boom_mhn_method_owner_find',P,P,P)(C.addressof(f.owner),x)for x in values),
                  'independent families do not coexist in old root bank')
            return dict(shared_original_bank_live_records=3,old_REF6_and_ctor_semantics_unchanged=True)
        return admitted(f,work)
    case('old_REF6_ctor_and_new_virtual_same_bank_find_close',coexist)

    def invalid_commit(f):
        def work():
            for off,value in [(0,256),(4,3),(8,0),(12,0x07010400),(16,f.method_by_uid[101]['row_pointer']+1),
                (16,f.method_by_uid[103]['row_pointer']),(24,1),(56,1)]:
                c=f.commit()
                (f.put32 if off<16 else f.put64)(c,off,value)
                before=bytes(f.owner_records),bytes(f.owner_roots)
                check(f.intern(c)==4 and before==(bytes(f.owner_records),bytes(f.owner_roots)),'invalid commit partially published')
            c=f.commit();f.put64(c,48,f.epoch^1)
            check(f.intern(c)==5,'stale epoch not rejected')
            for candidate in (f.other,0):check(f.intern(f.commit(rmn=candidate))==4,'wrong normal RMN accepted')
            check(f.intern(f.commit(holder=f.mirror(3)))==4,'wrong represented holder accepted')
            check(f.intern(f.commit(),pool=C.addressof(f.pool))==4,'wrong virtual pool accepted')
            return dict(no_output_or_root_publication_on_failure=True)
        return admitted(f,work)
    case('invalid_commit_NMTH_pointer_flags_objects_pool_and_epoch',invalid_commit)

    def source_guards(f):
        def work():
            original=bytes(f.virtual_pool)
            for off,value in [(0,0),(4,2),(8,127),(12,255),(16,0),(24,0),(32,0),(40,0),(48,f.epoch^1),
                              (56,f.namespace_token^1),(64,31),(68,4),(72,15),(76,f.cap-1),(80,7),(84,4),
                              (88,4),(92,0),(96,1),(120,1)]:
                (f.put32 if off in (0,4,8,12,64,68,72,76,80,84,88,92)else f.put64)(f.virtual_pool,off,value)
                check(f.query()is None,'forged source header accepted '+str(off))
                C.memmove(C.addressof(f.virtual_pool),original,128)
            p=C.addressof(f.virtual_rows)+101*32
            raw=C.string_at(p,32)
            for off,value in [(0,102),(4,3),(8,0),(12,0x05010401),(16,-2),(16,3),(24,0),(28,1)]:
                if off==16:Q.from_address(p+off).value=value
                else:U.from_address(p+off).value=value
                check(f.query()is None,'forged source Row32 accepted')
                C.memmove(p,raw,32)
            selector=bytes(f.virtual_selectors)
            for off in (0,4,8,12):
                f.put32(f.virtual_selectors,off,0xffffffff)
                check(f.query()is None,'wrong inverse logical selector accepted')
                C.memmove(C.addressof(f.virtual_selectors),selector,len(selector))
            f.method_facts[101]=1
            check(f.query()is None,'forged CS fact did not invalidate cached source flags')
            f.method_facts[101]=0
            check(f.query()is not None,'restored source not valid')
        return admitted(f,work)
    case('MHVR_header_Row32_selector_inverse_and_real_modifier_CS_guards',source_guards)

    def class_guards(f):
        def work():
            before=bytes(f.owner_roots)
            address=C.addressof(f.class_records)+2*64
            U.from_address(address+44).value=0
            check(f.query()is None and f.intern(f.commit())==4,'source status0 class admitted')
            U.from_address(address+44).value=1
            module=f.modules[0]
            f.modules[0]=0
            check(f.intern(f.commit())==4,'unbound actual module root admitted')
            f.modules[0]=module
            f.put32_at(C.addressof(f.records)+2*48,16,1)
            check(f.intern(f.commit())==4,'actual Class loader differs from source')
            f.put32_at(C.addressof(f.records)+2*48,16,0)
            check(before==bytes(f.owner_roots),'invalid source Class published roots')
        return admitted(f,work)
    case('canonical_Class_loader_module_and_original_source_status_guards',class_guards)

    def context(f):
        c=f.commit()
        f.ctx.kind,f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.pending,f.ctx.opaque=32,33,44,55,f.holder,0xaabbccdd
        before=bytes(f.ctx)
        def work():
            check(f.intern(c)==0 and bytes(f.ctx)==before,'native publication touched unrelated outer Context')
        admitted(f,work)
        f.ctx.kind=f.ctx.pending=0
        return dict(no_Context_argument=True,private_validation_Context_only=True)
    case('outer_pending32_and_VMplan_not_read_or_changed',context)

    def concurrent(f):
        candidates=[f.commit()for _ in range(16)]
        barrier=threading.Barrier(4);errors=[];ids=[]
        getid=C.WinDLL('kernel32').GetCurrentThreadId;getid.restype=U
        def worker(i):
            entered=False
            try:
                check(f.enter()==0,'OS worker admission');entered=True
                ids.append(int(getid()));barrier.wait(5)
                for c in candidates[i*4:i*4+4]:check(f.intern(c)==0,'concurrent virtual intern')
            except BaseException:errors.append(traceback.format_exc())
            finally:
                if entered:
                    try:check(f.leave()==0,'OS worker leave')
                    except BaseException:errors.append(traceback.format_exc())
        threads=[threading.Thread(target=worker,args=(i,))for i in range(4)]
        for t in threads:t.start()
        for t in threads:t.join(10)
        check(not any(t.is_alive()for t in threads)and not errors,repr(errors))
        check(len(set(ids))==4 and len({Q.from_address(C.addressof(c)+56).value for c in candidates})==1,
              'OS workers did not share canonical RMN')
        check(U.from_address(C.addressof(f.owner)+76).value==1,'duplicate live records')
        return dict(OS_threads=ids,fresh_candidates=16,canonical_RMNs=1)
    case('four_OS_threads_single_original_UID_canonical_identity',concurrent)

    def full(f):
        tokens=[]
        def work():
            c=f.commit()
            try:
                for _ in range(4096):
                    token=(Q*4)()
                    check(fn(f.dll,'boom_mhn_method_scratch_acquire',U,P,P)(C.addressof(f.owner),C.addressof(token))==0,
                          'actual shared-bank scratch fill')
                    tokens.append(token)
                before=bytes(f.owner_roots),U.from_address(C.addressof(f.owner)+76).value
                check(f.intern(c)==3 and Q.from_address(C.addressof(c)+56).value==0,'full actual bank accepted candidate')
                check(before==(bytes(f.owner_roots),U.from_address(C.addressof(f.owner)+76).value),'full publication mutated roots')
            finally:
                for token in tokens:
                    check(fn(f.dll,'boom_mhn_method_scratch_release',U,P,P)(C.addressof(f.owner),C.addressof(token))==0,
                          'actual scratch fill cleanup')
            check(f.intern(c)==0,'shared bank not reusable after real capacity failure')
            return dict(actual_shared_Record128_slots_occupied=4096,partial_publication=False,retry_succeeded=True)
        return admitted(f,work)
    case('real4096_slot_capacity_shared_with_original_scratch_bank',full)

    def busy(f):
        check(f.enter()==0,'admit before close')
        rmn,_=publish(f)
        roots=bytes(f.owner_roots)
        check(fn(f.dll,'boom_mhn_method_owner_close',U,P)(C.addressof(f.owner))==2,'old close not busy')
        check(f.enter()==2 and bytes(f.owner_roots)==roots,'closing did not preserve roots/block new admission')
        c=f.commit()
        check(f.intern(c)==0 and Q.from_address(C.addressof(c)+56).value==rmn,'existing admission cannot finish')
        check(f.leave()==0,'close admitted leave')
        check(fn(f.dll,'boom_mhn_method_owner_close',U,P)(C.addressof(f.owner))==0,'original close rejects virtual flags')
        check(not any(f.owner_roots),'old close did not clear exact8192 root cells')
        check(f.intern(f.commit())==2,'closed owner accepted publication')
        return dict(old_close_algorithm_unmodified=True,canonical_REF5_records_accepted_by_original_close=True)
    case('original_busy_close_existing_completion_and_terminal_state',busy)

    def gc(f):
        rmn,_=admitted(f,lambda:publish(f))
        holder=f.holder
        contains=fn(rt,'boom_heap_contains',U,P,P)
        collect=fn(rt,'boom_heap_collect',Q,P,P,U)
        rounds=[]
        for _ in range(2):
            count=collect(f.heap,C.addressof(f.owner_roots),8192)
            check(count!=0xffffffffffffffff and contains(f.heap,rmn)==contains(f.heap,holder)==1,'original roots failed GC')
            rounds.append(count)
        check(sum(bool(x)for x in f.owner_roots)==2,'unexpected alternative managed roots')
        check(fn(f.dll,'boom_mhn_method_owner_close',U,P)(C.addressof(f.owner))==0,'close after GC')
        removed=collect(f.heap,0,0)
        check(removed!=0xffffffffffffffff and contains(f.heap,rmn)==contains(f.heap,holder)==0,
              'RMN/holder not reclaimed after original root withdrawal')
        return dict(original_only_root_cells=2,two_rounds=rounds,withdrawal_freed=removed,
                    no_freed_address_dereference=True,automatic_or_concurrent_GC=False)
    case('original8192_roots_sole_RMN_holder_GC_and_reclaim',gc)

    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-dll', type=Path, required=True)
    parser.add_argument('--fixture-dll', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    check((out.is_relative_to(ROOT/'.boom') or out.is_relative_to(ROOT/'dist')) and not out.exists(),
          'Fresh project ignored output required')
    out.mkdir(parents=True)
    results = []
    inputs = [artifact(path) for path in (Path(__file__), args.runtime_dll, args.fixture_dll)]
    save(out/'inputs-before.json', inputs)
    try:
        with os.add_dll_directory(str(args.runtime_dll.resolve().parent)):
            runtime = C.WinDLL(str(args.runtime_dll.resolve()))
            ordinal = 0
            def make_fixture():
                nonlocal ordinal
                target = out/('case-' + str(ordinal) + '.dll')
                ordinal += 1
                shutil.copyfile(args.fixture_dll, target)
                return Fixture(runtime, C.WinDLL(str(target)))
            results = run_cases(runtime, make_fixture)
        check(inputs == [artifact(ref['path']) for ref in inputs], 'Native test inputs changed')
        save(out/'verification.json', dict(verified=True, groups=results, groups_passed=len(results),
             inputs=inputs, old_Record128_and_registered8192_root_span_unchanged=True,
             VMindex_not_stored_in_Record128_reserved_fields=True,
             explicit_quiescent_nonmoving_GC_only=True, synthetic_source_profile=True,
             actual_virtual_target_or_whole_Java_execution=False))
    except BaseException as error:
        save(out/'first-failure.json', dict(error=repr(error), traceback=traceback.format_exc(),
             completed_cases=results, inputs=inputs))
        raise


if __name__ == '__main__':
    main()
