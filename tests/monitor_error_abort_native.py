"""Controlled fatal-boundary monitor cleanup; no original Java execution claim."""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
import traceback
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
P,Q,U=C.c_void_p,C.c_uint64,C.c_uint32


class Context(C.Structure):
    _fields_=[('kind',U),('pc',U),('method',U),('depth',U),('pending',Q),('opaque',Q)]


def check(value,message):
    if not value:raise AssertionError(message)


def artifact(path):
    path=Path(path).resolve();data=path.read_bytes()
    return dict(path=str(path),digest=dict(size=len(data),sha256=hashlib.sha256(data).hexdigest()))


def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as stream:
        if isinstance(value,str):stream.write(value)
        else:json.dump(value,stream,indent=2);stream.write('\n')
    return artifact(path)


def function(dll,name,result,*arguments):
    call=getattr(dll,name);call.restype=result;call.argtypes=arguments;return call


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


class Fixture:
    def __init__(self,rt,dll):
        self.rt,self.dll=rt,dll
        self.heap=function(rt,'boom_heap_create',P,Q)(1<<20);check(self.heap,'real bounded heap')
        self.ctx=Context(20,23,123456,0,0,0x1122334455667788)
        self.enter=function(rt,'boom_monitor_enter',U,P,P,P)
        self.exit=function(rt,'boom_monitor_exit',U,P,P,P)
        self.abort=function(dll,'boom_monitor_abort_error_owned',U,P,P,P,U)
        self.contains=function(rt,'boom_heap_contains',U,P,P)
        self.alloc=function(rt,'boom_heap_alloc',P,P,Q,U,Q)
        self.collect=function(rt,'boom_heap_collect',Q,P,P,Q)
        self.destroy=function(rt,'boom_heap_destroy',U,P)
        self.requests=0

    def object(self):
        value=self.alloc(self.heap,8,0,0x1234);check(value,'real managed block');return value

    def acquire(self,value,ctx=None):
        context=ctx or Context();check(self.enter(self.heap,value,C.byref(context))==0,'original monitor_enter')
        return context

    def release(self,value,ctx=None):
        context=ctx or Context();check(self.exit(self.heap,value,C.byref(context))==0,'original monitor_exit')

    def call(self,*,ctx=None,authorized=1,out=None,address=None):
        self.requests+=1;output=out if out is not None else Q(0x8877665544332211)
        pointer=C.byref(output)if address is None else address
        result=self.abort(self.heap,C.byref(ctx or self.ctx),pointer,authorized)
        return result,output

    def total(self):return Q.from_address(self.heap+112).value
    def head(self):return Q.from_address(self.heap+96).value

    def snapshot(self):
        nodes=[];pointer=self.head();seen=set()
        while pointer and pointer not in seen and len(nodes)<32:
            seen.add(pointer);nodes.append((pointer,C.string_at(pointer,32)));pointer=Q.from_address(pointer+8).value
        return C.string_at(self.heap,128),nodes

    def close(self):
        check(self.total()==0 and U.from_address(self.heap+104).value==0,'real monitor count/lock quiescent')
        check(self.destroy(self.heap)==1,'real heap_destroy');self.heap=0


def native_cases(rt,dll):
    results=[];requests=0
    def case(name,body):
        nonlocal requests
        f=Fixture(rt,dll)
        try:
            extra=body(f)or{};requests+=f.requests;f.close()
            result=dict(case=name,verified=True,**extra);results.append(result);print(json.dumps(result),flush=True)
        finally:
            # Failure leaves the real VM allocation for owned process teardown;
            # never counterfeit a successful fixture cleanup by editing counts.
            if f.heap:check(f.total()==0,'failed test retained real monitor ownership');f.close()

    def released(f):
        obj=f.object();f.acquire(obj);before=bytes(f.ctx);node=f.head()
        check(f.destroy(f.heap)==0,'old heap guard must reject active ownership')
        status,out=f.call();check(status==0 and out.value==1 and bytes(f.ctx)==before,'one owned acquisition/Context32')
        check(f.total()==0 and f.head()==0 and Q.from_address(node).value==0 and U.from_address(node+16).value==0
              and U.from_address(node+20).value==0,'actual node retired, root and ownership cleared')
        check(Q.from_address(f.heap+120).value==node,'same native node goes to existing idle list')
        return dict(released=1,old_heap_guard_preserved=True,original_error_kind=20)
    case('owned_acquisition_retires_real_node_and_preserves_fatal_Context',released)

    def recursive(f):
        one,two=f.object(),f.object()
        for _ in range(3):f.acquire(one)
        f.acquire(two);before=bytes(f.ctx)
        status,out=f.call();check(status==0 and out.value==4 and f.total()==0 and f.head()==0 and bytes(f.ctx)==before,
            'all real reentrant levels, not merely the counter')
        return dict(distinct_nodes=2,released_acquisitions=4)
    case('two_nodes_and_recursive_depth_are_released_exactly',recursive)

    def empty(f):
        before=bytes(f.ctx)
        for _ in range(2):
            status,out=f.call();check(status==0 and out.value==0 and bytes(f.ctx)==before,'empty repeat is harmless')
    case('empty_repeat_preserves_Context',empty)

    def preconditions(f):
        obj=f.object();f.acquire(obj);baseline=f.snapshot()
        contexts=[Context(k,3,4,0,0,5)for k in(0,16,0xB001,0xB002)]
        contexts.extend([Context(20,3,4,1,0,5),Context(20,3,4,0,obj,5)])
        for context in contexts:
            before=bytes(context);output=Q(0xABCDEF)
            status,_=f.call(ctx=context,out=output)
            check(status==87 and output.value==0xABCDEF and bytes(context)==before and f.snapshot()==baseline,
                'nonfatal/active-frame/pending input is not a shutdown permission')
        for permission in(0,2):
            before=bytes(f.ctx);output=Q(0xABCDEF);status,_=f.call(authorized=permission,out=output)
            check(status==87 and output.value==0xABCDEF and bytes(f.ctx)==before and f.snapshot()==baseline,'explicit stopped-owner authorization')
        f.release(obj)
        return dict(rejected=8,active_Java_depth_boundary=True,real_Java_frame_execution_claimed=False)
    case('fatal_only_authorization_depth_and_pending_boundaries',preconditions)

    def aliases(f):
        obj=f.object();f.acquire(obj);baseline=f.snapshot();before=bytes(f.ctx)
        for pointer in(C.addressof(f.ctx),C.addressof(f.ctx)+8,f.heap+112):
            status,_=f.call(address=pointer)
            check(status==87 and bytes(f.ctx)==before and f.snapshot()==baseline,'output cannot overwrite Context/heap metadata')
        f.release(obj)
    case('native_output_aliases_cannot_change_Context_or_heap',aliases)

    def corrupt(f,kind):
        one,two=f.object(),f.object();f.acquire(one);f.acquire(two)
        head=f.head();tail=Q.from_address(head+8).value
        if kind=='reserved':address=tail+28;cell=U.from_address(address);replacement=1;status_expected=50
        elif kind=='cycle':address=tail+8;cell=Q.from_address(address);replacement=head;status_expected=87
        else:address=f.heap+112;cell=Q.from_address(address);replacement=3;status_expected=87
        original=cell.value;cell.value=replacement;baseline=f.snapshot();before=bytes(f.ctx);output=Q(0xABCDEF)
        try:
            status,_=f.call(out=output)
            check(status==status_expected and output.value==0xABCDEF and bytes(f.ctx)==before and f.snapshot()==baseline,
                'validation must finish before any node/counter/output mutation')
        finally:cell.value=original
        f.release(two);f.release(one)
    for kind in('reserved','cycle','accounting'):case('whole_list_'+kind+'_rejects_without_partial_release',lambda f,k=kind:corrupt(f,k))

    def foreign(f):
        own,other=f.object(),f.object();f.acquire(own)
        entered=threading.Event();leave=threading.Event();errors=[]
        def worker():
            ctx=Context()
            try:f.acquire(other,ctx);entered.set();check(leave.wait(5),'foreign-owner fixture timeout');f.release(other,ctx)
            except BaseException as error:errors.append(repr(error));entered.set()
        thread=threading.Thread(target=worker);thread.start()
        try:
            check(entered.wait(5)and not errors,'real foreign OS owner entered')
            before=bytes(f.ctx);baseline=f.snapshot();output=Q(0xABCDEF);status,_=f.call(out=output)
            check(status==170 and output.value==0xABCDEF and bytes(f.ctx)==before and f.snapshot()==baseline,
                'one current-owned node cannot be released before discovering foreign ownership')
        finally:leave.set();thread.join(5);f.release(own)
        check(not thread.is_alive()and not errors,'foreign native exit/OS thread joined')
    case('foreign_OS_owner_rejects_entire_transaction',foreign)

    def waiter(f):
        obj=f.object();f.acquire(obj);node=f.head();begun=threading.Event();errors=[]
        def worker():
            ctx=Context()
            try:begun.set();f.acquire(obj,ctx);f.release(obj,ctx)
            except BaseException as error:errors.append(repr(error))
        thread=threading.Thread(target=worker);thread.start()
        try:
            check(begun.wait(2),'native contender started');deadline=time.monotonic()+3
            while U.from_address(node+24).value==0 and time.monotonic()<deadline:time.sleep(.001)
            check(U.from_address(node+24).value==1 and f.total()==2,'original monitor registered a real waiter')
            before=bytes(f.ctx);baseline=f.snapshot();output=Q(0xABCDEF);status,_=f.call(out=output)
            check(status==170 and output.value==0xABCDEF and bytes(f.ctx)==before and f.snapshot()==baseline,'live waiter is not a stopped VM')
        finally:f.release(obj);thread.join(5)
        check(not thread.is_alive()and not errors and f.total()==0,'original release/reacquire/exit protocol completed')
    case('live_waiter_rejects_until_original_OS_wait_finishes',waiter)

    def roots(f):
        obj=f.object();f.acquire(obj);check(f.collect(f.heap,None,0)==0xFFFFFFFFFFFFFFFF,'existing active-monitor GC guard')
        check(f.contains(f.heap,obj)==1,'monitor keeps the live object while collection refuses')
        status,out=f.call();check(status==0 and out.value==1,'abort before quiescent collection')
        registered=(Q*1)(obj);check(f.collect(f.heap,registered,1)!=0xFFFFFFFFFFFFFFFF,'real explicit-root mark/sweep')
        check(registered[0]==obj and f.contains(f.heap,obj)==1,'independent registered root unchanged and retained')
        check(f.collect(f.heap,None,0)>=1 and f.contains(f.heap,obj)==0,'withdrawn fixture root permits actual reclamation')
        return dict(real_GC=True,registered_root_not_cleared=True,withdrawal_reclamation=True)
    case('real_GC_keeps_explicit_roots_and_reclaims_after_withdrawal',roots)

    errors=[];counts=[];barrier=threading.Barrier(4)
    def independent():
        f=Fixture(rt,dll)
        try:
            obj=f.object();f.acquire(obj);f.acquire(obj);before=bytes(f.ctx);barrier.wait(5)
            status,out=f.call();check(status==0 and out.value==2 and bytes(f.ctx)==before,'independent real owner')
            counts.append(out.value);f.close()
        except BaseException as error:errors.append(repr(error))
    threads=[threading.Thread(target=independent)for _ in range(4)]
    for thread in threads:thread.start()
    for thread in threads:thread.join(8)
    check(not errors and all(not thread.is_alive()for thread in threads)and counts==[2]*4,'four real OS owners independently retired')
    results.append(dict(case='four_OS_threads_independent_contexts_heaps_and_ownership',verified=True,released=counts))
    requests+=4;print(json.dumps(results[-1]),flush=True)
    return results,requests


def build(args):
    out=args.output.resolve()
    check(any(out.is_relative_to(ROOT/name)for name in('.boom','dist'))and not out.exists(),'fresh ignored output required')
    check(args.runtime is not None and args.import_library is not None,'explicit runtime and import library required')
    out.mkdir(parents=True);start=time.monotonic();refs=[]
    try:
        save(out/'owned-job.json',dict(pid=os.getpid(),tool_timeout_seconds=45,native_child_timeout_seconds=45,no_whole_Guest=True))
        inputs=[Path(__file__),args.kernel,args.runtime,args.import_library,args.ml64,args.link,SDK/'kernel32.lib',SDK/'Synchronization.lib',ROOT/'native/runtime/monitor_abort.asm']
        refs=[artifact(path)for path in inputs]
        reader=module('monitor_abort_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')
        code=args.kernel.read_bytes();units=[];images=[];normalized=[]
        for label in('actual','canonical'):
            directory=out/label;directory.mkdir();asm=directory/'kernel.asm';obj=directory/'kernel.obj';dll=directory/'monitor-error-abort.dll'
            asm.write_bytes(code)
            commands=[[str(args.ml64),'/nologo','/c','/Fo'+str(obj),str(asm)],
                [str(args.link),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO',
                 '/OUT:'+str(dll),str(obj),str(args.import_library),str(SDK/'kernel32.lib'),str(SDK/'Synchronization.lib'),'/EXPORT:boom_monitor_abort_error_owned']]
            for index,command in enumerate(commands):
                save(directory/('command-'+str(index)+'.json'),command)
                with(directory/('tool-'+str(index)+'.log')).open('xb')as log:
                    process=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
                check(process.returncode==0,f'{label} tool{index}')
            normalized.append(reader.normalized_coff(obj));images.append(artifact(dll))
            units.append(dict(assembly=artifact(asm),object=artifact(obj)))
        check(normalized[0]==normalized[1],'complete production COFF equality')
        check(Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),'complete fixture PE equality')
        check(set(normalized[0]['exports'])=={'boom_monitor_abort_error_owned'},'one new explicit API')
        shutil.copyfile(args.runtime,out/'boom-runtime.dll')
        check(all(artifact(row['path'])==row for row in refs),'build inputs unchanged')
        save(out/'machine-verification.json',dict(verified=True,complete_COFF_equal=True,complete_PE_byte_equal=True,
            units=units,images=images,runtime=artifact(out/'boom-runtime.dll'),exports=normalized[0]['exports'],imports=normalized[0]['imports'],inputs=refs))
        command=[sys.executable,str(Path(__file__).resolve()),'--native-worker','--output',str(out)]
        save(out/'native-command.json',dict(command=command,owned_timeout_seconds=45))
        with(out/'native-stdout.log').open('xb')as log:
            process=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        check(process.returncode==0,'bounded native worker')
        native=json.loads((out/'native-verification.json').read_bytes());check(native['verified'],'native component proof')
        check(all(artifact(row['path'])==row for row in refs),'all inputs unchanged after native')
        print(json.dumps(save(out/'verification.json',dict(verified=True,machine=artifact(out/'machine-verification.json'),
            native=artifact(out/'native-verification.json'),source_kernel=artifact(args.kernel),old_abort_source=artifact(ROOT/'native/runtime/monitor_abort.asm'),
            complete_COFF_equal=True,complete_PE_byte_equal=True,case_count=native['case_count'],requests=native['requests'],
            all_heaps_and_OS_threads_closed=True,inputs_before_after_equal=True,whole_Guest_or_original_Java_execution=False,
            elapsed_seconds=time.monotonic()-start,inputs=refs))),flush=True)
    except BaseException as error:
        save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),inputs=refs));raise


def worker(args):
    out=args.output.resolve();machine=json.loads((out/'machine-verification.json').read_bytes());check(machine['verified'],'actual production pair required')
    save(out/'native-owned-job.json',dict(pid=os.getpid(),source_only_fixture=False,owned_external_timeout_seconds=45))
    with os.add_dll_directory(str(out)):
        rt=C.WinDLL(machine['runtime']['path']);dll=C.WinDLL(machine['images'][0]['path'])
        cases,requests=native_cases(rt,dll)
    print(json.dumps(save(out/'native-verification.json',dict(verified=True,production_object=machine['units'][0]['object'],
        cases=cases,case_count=len(cases),requests=requests,all_heaps_and_OS_threads_closed=True,
        no_original_Java_or_shutdown_entry_execution_claim=True))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,default=ROOT/'native/runtime/monitor_error_abort.asm')
    parser.add_argument('--runtime',type=Path);parser.add_argument('--import-library',type=Path)
    parser.add_argument('--ml64',type=Path,default=TOOLS/'ml64.exe');parser.add_argument('--link',type=Path,default=TOOLS/'link.exe')
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--native-worker',action='store_true')
    arguments=parser.parse_args();worker(arguments)if arguments.native_worker else build(arguments)
