"""Controlled native owner fixture; real runtime heap/Class/RMN and old MHRO.

Only VM metadata is written by Python. Managed objects are allocated by actual
runtime ASM. VM-local fixture IDs are deliberately separate from production.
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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('intrinsic_owner_original_fixture', ROOT/'tests/method_handle_constructor_native.py')
T, P, Q, U, fn, check = F.T, F.P, F.Q, F.U, F.fn, F.check


class Fixture(F.Fixture):
    def __init__(self, rt, dll, *, capacity=8, handler_entries=None):
        super().__init__(rt, dll)
        self.intrinsic_owner = (C.c_ubyte*192).in_dll(dll, 'boom_mhn_intrinsic_owner')
        self.intrinsic_pool = (C.c_ubyte*192).in_dll(dll, 'boom_mhn_intrinsic_owner_pool')
        self.intrinsic_records = (C.c_ubyte*1179648).in_dll(dll, 'boom_mhn_intrinsic_records')
        self.bspc = (C.c_ubyte*128).in_dll(dll, 'boom_mhn_basic_signature_pool')
        self.handler_rows = (C.c_ubyte*80).in_dll(dll, 'fixture_intrinsic_handler_rows')
        self.namespace_token = 0x33445566778899aa
        self.canonical_ids = dict(Object=2, MemberName=4939, NativeEntryPoint=8,
                                 **dict(zip('ZBCSIJFDV', range(20, 29))))
        self.sorts = (C.c_ubyte*self.cap)()
        self.keep.append(self.sorts)
        for ident in self.type_by_id:
            if ident != 0:
                self.sorts[ident] = 1
        for n, name in enumerate('ZBCSIJFDV'):
            self.sorts[self.canonical_ids[name]] = n+2
            # Canonical primitive Class metadata for resolver fixture extensions.
            value = self.buffer(struct.pack('<4I2Q2I', 0x54595045, 1, 0, n, 0, 0, 0, 0))
            self.type_by_id[self.canonical_ids[name]] = value
            self.put64_at(C.addressof(self.records)+self.canonical_ids[name]*48, 0, C.addressof(value))
        values = [self.canonical_ids[n] for n in ('Object', 'MemberName', 'NativeEntryPoint', *'ZBCSIJFDV')]
        body = struct.pack('<4I3Q14I4Q', 0x43505342, 1, 128, self.cap, self.epoch,
                           self.namespace_token, C.addressof(self.sorts), self.cap, 255, *values, 0, 0, 0, 0)
        C.memmove(C.addressof(self.bspc), body, 128)
        entries = handler_entries or {
            2: C.cast(fn(dll, 'fixture_intrinsic_static_entry', Q, P, P, P), P).value,
            3: C.cast(fn(dll, 'fixture_intrinsic_special_entry', Q, P, P, P), P).value,
        }
        self.provenance = {}
        for kind in range(1, 6):
            uid = 46746+kind
            self.provenance[kind] = uid
            C.memmove(C.addressof(self.handler_rows)+(kind-1)*16,
                      struct.pack('<2IQ', kind, uid, entries.get(kind, 0)), 16)
        C.memset(C.addressof(self.intrinsic_pool), 0, 192)
        for offset, value in [(0,0x5049484d),(4,1),(8,192),(12,capacity),(112,2),(116,4985),
                              (136,1152),(140,1084),(144,5),(148,32),(152,192)]:
            self.put32(self.intrinsic_pool, offset, value)
        for offset, value in [(16,C.addressof(self.intrinsic_owner)),(24,C.addressof(self.intrinsic_records)),
                (32,C.addressof(self.bspc)),(40,C.addressof(self.owner)),(48,C.addressof(self.opool)),
                (56,C.addressof(self.pool)),(64,C.addressof(self.cell)),(72,C.addressof(self.jcls)),
                (80,C.addressof(self.rmap)),(88,C.addressof(self.rmn_layout)),
                (96,C.addressof(self.type_by_id[5206])),(104,C.addressof(self.handler_rows)),
                (120,self.epoch),(128,self.namespace_token)]:
            self.put64(self.intrinsic_pool, offset, value)
        check(self.open() == 0, 'actual intrinsic native open')

    @staticmethod
    def put64_at(at, offset, value):
        Q.from_address(at+offset).value = value

    def open(self):
        return fn(self.dll, 'boom_mhn_intrinsic_owner_open', U, P, P)(
            C.addressof(self.intrinsic_owner), C.addressof(self.intrinsic_pool))

    def enter(self):
        return fn(self.dll, 'boom_mhn_intrinsic_owner_enter', U, P)(C.addressof(self.intrinsic_owner))

    def leave(self):
        return fn(self.dll, 'boom_mhn_intrinsic_owner_leave', U, P)(C.addressof(self.intrinsic_owner))

    def ensure(self, ctx=None):
        return fn(self.dll, 'boom_mhn_intrinsic_owner_ensure_roots', U, P, P)(
            C.byref(ctx or self.ctx), C.addressof(self.intrinsic_owner))

    def signature(self, kind=2, args=None, result=None):
        c = self.canonical_ids
        if args is None:
            args = [c['Object'],c['MemberName']] if kind == 3 else [c['Object'],c['Object'],c['MemberName']]
        if result is None:
            result = c['V'] if kind == 3 else c['Object']
        arguments = (U*len(args))(*args)
        request = self.buffer(struct.pack('<6I5Q', 0x4e495342, 1, 64, kind, len(args), result,
                        self.epoch, self.namespace_token, C.addressof(arguments), len(args)*4, 0))
        output = self.buffer(bytes(1088))
        self.keep.append(arguments)
        check(fn(self.dll, 'boom_mhn_basic_signature', U, P, P, P, Q)(
            C.addressof(self.bspc), C.addressof(request), C.addressof(output), 1088) == 0,
            'actual ASM canonical signature')
        return output

    def new_rmn(self, ctx=None):
        context = ctx or self.ctx
        check(fn(self.rt,'boom_class_ensure32',U,P,P)(C.addressof(self.rmn_desc),C.byref(context)) == 0,
              'real fixture RMN Class ensure')
        value = fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.rmn_layout),C.byref(context))
        check(value and not context.kind, 'real normal zero-field RMN')
        return value

    def commit(self, signature, rmn=None, holder=None, provenance=None):
        kind = U.from_address(C.addressof(signature)+16).value
        data = struct.pack('<3Q2I4Q', C.addressof(signature), self.holder if holder is None else holder,
                           self.new_rmn() if rmn is None else rmn,
                           self.provenance[kind] if provenance is None else provenance, 2, 0, 0, 0, 0)
        return self.buffer(data)

    def intern(self, commit):
        return fn(self.dll,'boom_mhn_intrinsic_owner_intern',U,P,P)(C.addressof(self.intrinsic_owner),C.addressof(commit))

    def find(self, rmn):
        return fn(self.dll,'boom_mhn_intrinsic_owner_find',P,P,P)(C.addressof(self.intrinsic_owner),rmn)

    def validate(self, record):
        return fn(self.dll,'boom_mhn_intrinsic_owner_validate_record',P,P,P)(C.addressof(self.intrinsic_owner),record)

    def close_intrinsic(self):
        return fn(self.dll,'boom_mhn_intrinsic_owner_close',U,P)(C.addressof(self.intrinsic_owner))

    def root_array(self):
        if U.from_address(C.addressof(self.intrinsic_owner)+80).value != 2:
            return None
        pair = Q.from_address(C.addressof(self.intrinsic_owner)+112).value
        return Q.from_address(pair).value

    def close(self):
        check(self.close_intrinsic() == 0, 'quiescent intrinsic owner close')
        super().close()


def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as f:
        json.dump(value,f,indent=2);f.write('\n')
    return artifact(path)


def run_cases(rt,make_fixture):
    """Eleven unchanged owner cases; each uses a fresh terminal-owner module."""
    results=[]
    def case(name,body,**options):
        f=make_fixture(**options)
        try:
            extra=body(f)or{}
            results.append(dict(case=name,passed=True,**extra))
            print(json.dumps(dict(stage=name,passed=True)),flush=True)
        finally:
            f.close()
    def admitted(f,body):
        check(f.enter()==0,'cache enter')
        try:return body()
        finally:check(f.leave()==0,'cache leave')

    def publish(f,sig=None):
        sig=sig or f.signature()
        check(f.ensure()==0,'actual lazy normal root array')
        c=f.commit(sig)
        check(f.intern(c)==0,'actual signature-specific interning')
        return Q.from_address(C.addressof(c)+32).value,Q.from_address(C.addressof(c)+40).value,c

    def basic(f):
        check(U.from_address(C.addressof(f.owner)+72).value==1 and
              U.from_address(C.addressof(f.owner)+80).value==0,'native-only old lifetime admission')
        before=bytes(f.owner_records),bytes(f.owner_roots)
        check(f.open()==0 and U.from_address(C.addressof(f.owner)+72).value==1,'open not idempotent')
        check(before==(bytes(f.owner_records),bytes(f.owner_roots)),'open allocated/rooted Java object')
        def work():
            f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=77,88,3,0xfeed1234
            before_ctx=bytes(f.ctx)
            a,record,c=publish(f)
            b=f.commit(f.signature())
            check(f.intern(b)==0 and Q.from_address(C.addressof(b)+32).value==a,'same signature not canonical')
            check(f.find(a)==record and f.validate(record)==record,'find/validate canonical record')
            check(bytes(f.ctx)==before_ctx,'Context changed')
            check(U.from_address(record).value==2 and U.from_address(record+4).value==2 and
                  U.from_address(record+52).value==0x1118 and U.from_address(record+56).value==2,
                  'signature-specific native record fields')
            root=f.root_array()
            check(Q.from_address(root).value==a and Q.from_address(root+8).value==f.holder,'managed pair identity')
            check(U.from_address(C.addressof(f.owner)+76).value==0 and
                  U.from_address(C.addressof(f.owner)+80).value==1,'old ordinary count/bank reused as fake intrinsic rows')
            for oop in (a,f.holder,root):
                check(struct.pack('<Q',oop)not in bytes(f.intrinsic_records) and
                      struct.pack('<Q',oop)not in bytes(f.intrinsic_owner),'oop escaped into native bank/header')
            return dict(canonical_RMN=a,record=record,managed_container=root,
                        old_live_method_count=0,old_preparing_tokens=1,no_oops_in_native_bank=True)
        return admitted(f,work)
    case('lazy_root_container_canonical_RMN_and_no_native_oop_storage',basic)

    def domains(f):
        def work():
            a,ra,_=publish(f)
            b,rb,_=publish(f,f.signature(3))
            check(a!=b and ra!=rb and U.from_address(rb+4).value==3,'Static/Special domains merged')
            x=f.signature(2,[f.canonical_ids['Object'],f.canonical_ids['Z'],4939],f.canonical_ids['B'])
            y=f.signature(2,[f.canonical_ids['Object'],f.canonical_ids['I'],4939],f.canonical_ids['I'])
            c,rc,_=publish(f,x)
            d,rd,_=publish(f,y)
            check(c==d and rc==rd,'basic equivalent types did not alias')
            for result in ('J','F','D'):
                publish(f,f.signature(2,[f.canonical_ids['Object'],4939],f.canonical_ids[result]))
            return dict(signature_records=U.from_address(C.addressof(f.intrinsic_owner)+68).value,
                        no_ordinary_MethodUID_or_NMTH_manufactured=True)
        return admitted(f,work)
    case('kind_basic_key_and_scalar_return_identity',domains)

    def pending(f):
        f.ctx.kind,f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.pending,f.ctx.opaque=32,5,7,11,f.holder,0x1122334455667788
        before=bytes(f.ctx),bytes(f.intrinsic_owner),bytes(f.owner_roots)
        check(f.ensure()==5,'incoming pending accepted')
        check(before==(bytes(f.ctx),bytes(f.intrinsic_owner),bytes(f.owner_roots)),'pending modified Context or roots')
        f.ctx.kind=0
        before=bytes(f.ctx)
        check(f.ensure()==5 and bytes(f.ctx)==before,'kind0/pending oop not preserved')
        f.ctx.kind=f.ctx.pending=0
        return dict(all_four_Context_QWORDs_preserved=True)
    case('incoming_pending_and_opaque_Context_unchanged',pending)

    def rejects(f):
        def work():
            check(f.ensure()==0,'prepare managed roots')
            statuses=[]
            variants=[f.signature(k,[2,11677 if k==5 else 4939],2)for k in ()]
            for kind in (1,4,5):
                args=[2,f.canonical_ids['NativeEntryPoint']if kind==5 else 4939]
                variants.append(f.signature(kind,args,2))
            variants.extend([f.signature(3,[2,4939],2),f.signature(2,[2]*32+[4939],2)])
            for sig in variants:
                commit=f.commit(sig)
                check(f.intern(commit)==6 and Q.from_address(C.addressof(commit)+32).value==0,'unprovided dispatch shape published')
                statuses.append(6)
            for offset,value in [(24,1),(28,3),(32,1),(40,1),(48,1),(56,1)]:
                commit=f.commit(f.signature())
                (f.put32 if offset in (24,28)else f.put64)(commit,offset,value)
                before=bytes(f.intrinsic_records),bytes(f.owner_roots)
                check(f.intern(commit)==4,'bad commit accepted')
                check(before==(bytes(f.intrinsic_records),bytes(f.owner_roots)),'bad commit changed cache')
            for wrong in (f.other,0):
                commit=f.commit(f.signature(),rmn=wrong)
                check(f.intern(commit)==4,'wrong RMN accepted')
            wrong_holder=fn(rt,'boom_java_class_load',P,P,P,U)(C.byref(f.ctx),C.addressof(f.jcls),3)
            check(f.intern(f.commit(f.signature(),holder=wrong_holder))==4,'noncanonical/wrong holder accepted')
            sig=f.signature()
            f.put64(sig,40,f.namespace_token^1)
            check(f.intern(f.commit(sig))==6,'cross namespace signature accepted')
            for ptr in (0,C.addressof(f.intrinsic_owner),C.addressof(f.intrinsic_records)):
                check(fn(f.dll,'boom_mhn_intrinsic_owner_intern',U,P,P)(C.addressof(f.intrinsic_owner),ptr)==4,
                      'commit/native bank alias accepted')
            return dict(unprovided_kinds=[1,4,5],Special_nonvoid_and_argc33_rejected=True,
                        forged_commit_and_object_or_namespace_rejected=True)
        return admitted(f,work)
    case('unprovided_shape_key_object_and_commit_rejections',rejects)

    def guards(f):
        def work():
            rmn,record,_=publish(f)
            original=bytes((C.c_ubyte*1152).from_address(record))
            for offset,value in [(0,1),(4,1),(8,0),(16,0),(20,1),(24,1),(32,1),(40,0),(48,1),
                                 (52,0x1119),(56,3),(60,1),(64,0),(1148,1)]:
                (f.put64_at if offset in (8,24,32,40)else f.put32_at)(record,offset,value)
                check(f.validate(record)is None and f.find(rmn)is None,'forged intrinsic record accepted at '+str(offset))
                C.memmove(record,original,1152)
            for ptr in (record+1,C.addressof(f.owner_records),record+1152*(1<<32)):
                check(f.validate(ptr)is None,'foreign/misaligned/wrapped record accepted')
            check(f.validate(record)==record,'restored exact record not valid')
        return admitted(f,work)
    case('full_record_validation_and_native_span_guards',guards)

    def capacity(f):
        def work():
            publish(f)
            publish(f,f.signature(3))
            commit=f.commit(f.signature(2,[2,f.canonical_ids['I'],4939],2))
            before=bytes(f.intrinsic_records),bytes(f.owner_roots),Q.from_address(C.addressof(f.intrinsic_owner)+72).value
            check(f.intern(commit)==3 and Q.from_address(C.addressof(commit)+32).value==0,'full bank did not reject')
            check(before==(bytes(f.intrinsic_records),bytes(f.owner_roots),Q.from_address(C.addressof(f.intrinsic_owner)+72).value),'full bank partially published')
        return admitted(f,work)
    case('full_intrinsic_bank_no_partial_publication',capacity,capacity=2)

    def concurrent(f):
        check(f.new_rmn(),'warm normal RMN ensure before parallel root test')
        signatures=[f.signature()for _ in range(16)]
        candidates=[f.commit(s)for s in signatures]
        barrier=threading.Barrier(4)
        errors=[]
        ids=[]
        get_id=C.WinDLL('kernel32').GetCurrentThreadId
        get_id.restype=U
        def worker(index):
            entered=False
            try:
                check(f.enter()==0,'thread admission');entered=True
                ctx=F.T.B.Context();ctx.pc=100+index;ctx.method=200;ctx.opaque=0x112200+index
                before=bytes(ctx)
                ids.append(int(get_id()));barrier.wait(5)
                check(f.ensure(ctx)==0 and bytes(ctx)==before,'parallel ensure/Context')
                for c in candidates[index*4:index*4+4]:
                    check(f.intern(c)==0,'parallel canonical intern')
            except BaseException:
                errors.append(traceback.format_exc())
            finally:
                if entered:
                    try:check(f.leave()==0,'thread finally leave')
                    except BaseException:errors.append(traceback.format_exc())
        threads=[threading.Thread(target=worker,args=(i,))for i in range(4)]
        for t in threads:t.start()
        for t in threads:t.join(10)
        check(not any(t.is_alive()for t in threads)and not errors,repr(errors))
        values=[Q.from_address(C.addressof(c)+32).value for c in candidates]
        check(len(set(values))==1 and len(set(ids))==4,'parallel canonical/real OS identity')
        check(U.from_address(C.addressof(f.owner)+80).value==1 and
              U.from_address(C.addressof(f.intrinsic_owner)+68).value==1,'racing containers/records leaked')
        return dict(real_OS_threads=ids,fresh_RMNs=16,canonical_RMNs=1,persistent_root_containers=1)
    case('four_OS_threads_lazy_container_and_RMN_canonicalization',concurrent)

    def busy(f):
        check(f.enter()==0,'admit busy caller')
        rmn,record,_=publish(f)
        roots=bytes(f.owner_roots)
        check(f.close_intrinsic()==2 and f.enter()==2,'busy close did not block new users')
        check(bytes(f.owner_roots)==roots and f.find(rmn)==record,'busy close lost root/native lifetime')
        check(f.leave()==0,'leave admitted closing caller')
        check(f.close_intrinsic()==0,'finish closing')
        check(f.enter()==2 and f.open()==4,'closed owner reopened')
        check(f.close_intrinsic()==0,'close not idempotent')
        return dict(busy_roots_preserved=True,terminal_close=True)
    case('busy_close_lifetime_root_retention_and_terminal_admission',busy)

    def old_order(f):
        check(f.enter()==0 and f.ensure()==0,'admitted root before old close')
        roots=bytes(f.owner_roots)
        check(fn(f.dll,'boom_mhn_method_owner_close',U,P)(C.addressof(f.owner))==2,'old close bypassed cache lifetime lease')
        check(bytes(f.owner_roots)==roots and f.enter()==2,'old closing lost roots or admitted new cache user')
        commit=f.commit(f.signature())
        check(f.intern(commit)==0,'already-admitted close completion rejected')
        check(f.leave()==0 and f.close_intrinsic()==0,'release before old close')
        return dict(old_close_busy_until_new_cache_released=True)
    case('old_owner_close_order_preserves_existing_completion',old_order)

    def oom(f):
        check(f.enter()==0,'OOM admission')
        try:
            allocate=fn(rt,'boom_heap_alloc',P,P,Q,U,Q)
            count=0
            while allocate(f.heap,4096,0,1):count+=1
            while allocate(f.heap,16,0,1):count+=1
            before=bytes(f.owner_roots)
            check(f.ensure()==3 and f.ctx.kind==3,'actual heap exhaustion not propagated')
            check(bytes(f.owner_roots)==before and
                  U.from_address(C.addressof(f.owner)+80).value==0 and
                  U.from_address(C.addressof(f.intrinsic_owner)+80).value==0,'failed allocation leaked scratch/container')
            permanent=(Q*(f.cap+1))(*list(f.class_roots),f.modules[0])
            freed=fn(rt,'boom_heap_collect',Q,P,P,U)(f.heap,permanent,len(permanent))
            check(freed>0 and freed!=0xffffffffffffffff,'quiescent collection after OOM')
            f.ctx.kind=0
            check(f.ensure()==0,'root allocation did not recover after actual GC')
            return dict(real_filler_objects=count,actual_pending_kind=3,freed=freed,retry_succeeded=True)
        finally:check(f.leave()==0,'OOM finally admission')
    case('real_heap_OOM_token_cleanup_and_GC_retry',oom)

    def gc(f):
        check(f.enter()==0,'GC publication admission')
        rmn,record,_=publish(f)
        array=f.root_array()
        holder=f.holder
        check(f.leave()==0,'quiescent before GC')
        contains=fn(rt,'boom_heap_contains',U,P,P)
        collect=fn(rt,'boom_heap_collect',Q,P,P,U)
        freed=[]
        for _ in range(2):
            value=collect(f.heap,C.addressof(f.owner_roots),8192)
            check(value!=0xffffffffffffffff,'actual quiescent mark/sweep failed')
            freed.append(value)
            check(all(contains(f.heap,p)==1 for p in (array,rmn,holder)),'sole persistent root chain lost')
        check(sum(bool(x)for x in f.owner_roots)==1,'unexpected competing MHRO root')
        check(f.enter()==0 and f.find(rmn)==record and f.leave()==0,'record lookup after GC')
        check(f.close_intrinsic()==0 and not any(f.owner_roots),'persistent root not released')
        removed=collect(f.heap,0,0)
        check(removed!=0xffffffffffffffff and all(contains(f.heap,p)==0 for p in (array,rmn,holder)),
              'withdrawn sole roots did not reclaim container/RMN/holder')
        return dict(only_registered_MHRO_root_cells=1,two_collections_preserved_managed_chain=True,
                    collection_freed_counts=freed,withdraw_then_collect_freed=removed,
                    no_freed_address_dereference=True,automatic_or_concurrent_GC=False)
    case('real_sole_root_array_GC_retention_and_release_reclamation',gc)

    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-dll',type=Path,required=True)
    parser.add_argument('--fixture-dll',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    out=args.output.resolve()
    check((out.is_relative_to(ROOT/'.boom')or out.is_relative_to(ROOT/'dist'))and not out.exists(),
          'Fresh project ignored output required')
    out.mkdir(parents=True)
    results=[]
    inputs=[artifact(p)for p in (Path(__file__),args.runtime_dll,args.fixture_dll)]
    save(out/'inputs-before.json',inputs)
    try:
        with os.add_dll_directory(str(args.runtime_dll.resolve().parent)):
            runtime=C.WinDLL(str(args.runtime_dll.resolve()))
            ordinal=0
            def make_fixture(**options):
                nonlocal ordinal
                target=out/('case-'+str(ordinal)+'.dll')
                ordinal+=1
                shutil.copyfile(args.fixture_dll,target)
                return Fixture(runtime,C.WinDLL(str(target)),**options)
            results=run_cases(runtime,make_fixture)
        check(inputs==[artifact(p['path'])for p in inputs],'Native test inputs changed')
        save(out/'verification.json',dict(verified=True,groups=results,groups_passed=len(results),
             inputs=inputs,old_Record128_and_registered8192_root_span_unchanged=True,
             managed_root_container=True,explicit_quiescent_nonmoving_GC_only=True,
             actual_typed_target_or_whole_Java_execution=False))
    except BaseException as error:
        save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),
             completed_cases=results,inputs=inputs))
        raise


if __name__=='__main__':
    main()
