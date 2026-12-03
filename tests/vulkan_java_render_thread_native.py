"""CPU identity kernel fixture: actual ASM heap/registry/FLS, no Java fields written."""
import argparse
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import sys
import threading

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sp=importlib.util.spec_from_file_location('render_thread_native_Source',ROOT/'scripts/vulkan_java_render_thread_source.py')
S=importlib.util.module_from_spec(sp);sys.modules[sp.name]=S;sp.loader.exec_module(S)
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64


def context(kind=0,pending=0):return (Q*4)((0x11223344<<32)|kind,(2<<32)|555522,pending,0x1234567801020304)


def run(machine_file,receipt):
    ref=S.artifact(machine_file);machine=json.loads(S.checked(ref).read_bytes())
    S.need(machine['schema']=='vulkan_java_render_thread_machine_verification_v1' and machine['verified']
        and machine['complete_actual_canonical_COFF'] and machine['actual_complete_object_materialized']
        and machine['exports']==list(S.EXPORTS) and machine['imports']==list(S.IMPORTS) and machine['FRAME_count']==1
        and machine['inputs_before_after_equal'],'Exact real identity component machine receipt')
    proof,contract=S.validate(machine['source_verification'])
    pair=json.loads(S.checked(machine['object_pair']).read_bytes());physical=json.loads(S.checked(machine['physical_checkpoint']).read_bytes())
    S.need(pair['pair']['actual_object']==machine['actual_object'] and physical['physical']['DLL']==machine['DLL']
        and physical['physical']['materialization']['verified'],'Complete actual paired object/DLL ownership')
    inputs=[ref,S.artifact(__file__),machine['DLL'],machine['runtime_DLL'],machine['object_pair'],machine['physical_checkpoint'],*machine['inputs'].values()]
    for item in inputs:S.checked(item)
    search=os.add_dll_directory(str(Path(machine['runtime_DLL']['path']).parent)) if os.name=='nt' else None
    runtime=C.WinDLL(str(S.checked(machine['runtime_DLL'])));lib=C.WinDLL(str(S.checked(machine['DLL'])))
    def fn(name,args,result):
        f=getattr(runtime,name);f.argtypes=args;f.restype=result;return f
    create=fn('boom_heap_create',[Q],P);destroy=fn('boom_heap_destroy',[P],U)
    new=fn('boom_object_new',[P,P,P],P);contains=fn('boom_heap_contains',[P,P],U)
    registry_create=fn('boom_threads_create',[P,U],P);registry_destroy=fn('boom_threads_destroy',[P],U)
    attach=fn('boom_threads_attach',[P,P,Q],P);detach=fn('boom_threads_detach',[P],U)
    current=fn('boom_threads_current',[P],P);next_id=fn('boom_threads_next_id',[P],Q)
    query=getattr(lib,S.EXPORTS[0]);query.argtypes=[P];query.restype=U
    heap_cell=Q.in_dll(lib,S.PREFIX+'heap_cell_v1');registry_cell=Q.in_dll(lib,S.PREFIX+'registry_cell_v1')
    static_address=Q.in_dll(lib,S.PREFIX+'static_cell_address_v1')
    S.need(heap_cell.value==registry_cell.value==static_address.value==0,'Actual component bindings start unbound')
    layouts={cid:C.addressof((C.c_ubyte*24).in_dll(lib,S.label('layout',cid))) for cid in (4708,4591)}
    # Native fixture-owned cell only. Never the original Java static/root bank.
    native_cell=Q(0);heap=int(create(65536) or 0);foreign=registry=0;attached=False;calls=0;groups=[];payloads={}
    S.need(heap,'Actual ASM fixture heap')
    def make(cid=4708,owner=None):
        ctx=context();before=tuple(ctx);oop=int(new(owner or heap,layouts[cid],ctx) or 0)
        size=contract['layouts'][cid]['payload_bytes']
        S.need(oop and tuple(ctx)==before and contains(owner or heap,oop),'Real object_new of complete original layout')
        payloads[oop]=(size,C.string_at(oop,size));return oop
    def invoke(ctx):
        nonlocal calls
        calls+=1;value=int(query(ctx))
        for oop,(size,original) in payloads.items():S.need(C.string_at(oop,size)==original,'No host or reader writes to any Java payload')
        return value
    def expect(value,kind=0):
        ctx=context();before=list(ctx);before[0]=(before[0]&0xffffffff00000000)|kind
        bindings=(heap_cell.value,registry_cell.value,static_address.value,native_cell.value)
        S.need(invoke(ctx)==value and tuple(ctx)==tuple(before),'Actual identity result/whole first Context')
        S.need(bindings==(heap_cell.value,registry_cell.value,static_address.value,native_cell.value),'Query never writes bindings or comparison cell')
    try:
        expect(0,20);heap_cell.value=heap;expect(0,20)
        main=make();other=make();wrong=make(4591)
        foreign=int(create(65536) or 0);S.need(foreign,'Real foreign heap');foreign_thread=make(owner=foreign)
        registry=int(registry_create(heap,8) or 0);S.need(registry,'Actual registry tied to same heap')
        registry_cell.value=registry;expect(0,20)
        static_address.value=C.addressof(native_cell);expect(0,20)
        groups.append('zero-bindings-and-real-unattached-registry-fail20-even-with-null-cell')
        S.need(bool(attach(registry,main,1)) and int(current(registry) or 0)==main,'Real FLS attachment returns the actual managed Java Thread oop')
        attached=True;native_cell.value=0;expect(0)
        native_cell.value=main;expect(1)
        native_cell.value=other;expect(0)
        native_cell.value=main;expect(1)
        groups.append('actual-platform-Thread-FLS-null-different-and-identical-reference-comparison')
        host=C.create_string_buffer(64)
        for value in (C.addressof(host),1,foreign_thread,wrong):
            native_cell.value=value;expect(0,7)
        native_cell.value=main
        groups.append('same-heap-and-complete-Thread-layout-reject-host-foreign-and-wrong-real-oop')
        heap_cell.value=foreign;expect(0,7);heap_cell.value=heap
        for cell in (heap_cell,registry_cell,static_address):
            saved=cell.value;cell.value=0;expect(0,20);cell.value=saved
        expect(1);groups.append('registry-heap-join-and-each-missing-binding')
        for kind,pending in ((7,0),(16,0),(0,1),(0,1<<63),(45057,0x1234567800000000)):
            ctx=context(kind,pending);before=tuple(ctx);saved=heap_cell.value;heap_cell.value=0
            S.need(invoke(ctx)==0 and tuple(ctx)==before,'Incoming kind/full high pending precede binding work');heap_cell.value=saved
        S.need(invoke(None)==0,'Null Context no write');groups.append('whole-first-Context-kind16-high-pending-and-null-Context')
        worker_thread=make();errors=[];worker_results=[]
        def worker():
            live=False
            try:
                expect(0,20)
                identity=int(next_id(registry));S.need(identity>1,'Actual unique registry Java ID')
                S.need(bool(attach(registry,worker_thread,identity)),'Actual second OS thread FLS attachment');live=True
                S.need(int(current(registry) or 0)==worker_thread,'Second FLS returns its own Java oop')
                expect(0);native_cell.value=worker_thread;expect(1)
                worker_results.append(dict(own_Java_oop=worker_thread,different_from_main=worker_thread!=main,healthy_mismatch=True,healthy_match=True))
            except BaseException as error:errors.append(repr(error))
            finally:
                native_cell.value=main
                if live and detach(registry)!=0:errors.append('worker detach failed')
        thread=threading.Thread(target=worker);thread.start();thread.join(15)
        S.need(not thread.is_alive() and not errors and len(worker_results)==1,'Bounded real cross-thread FLS fixture: '+repr(errors))
        expect(1);groups.append('real-second-thread-unattached-then-attached-own-Java-identity-not-OS-ID-equality')
        S.need(detach(registry)==0,'Actual main external detach');attached=False;expect(0,20)
        identity=int(next_id(registry));S.need(bool(attach(registry,wrong,identity)),'Registry primitive itself permits a real managed non-Thread root');attached=True
        expect(0,7);S.need(detach(registry)==0,'Wrong-kind fixture detached');attached=False
        groups.append('detached-current-is-unprovided-and-mistyped-attached-managed-root-is-rejected')
    finally:
        heap_cell.value=registry_cell.value=static_address.value=0
        if registry:
            if attached:S.need(detach(registry)==0,'Cleanup current registry attachment')
            S.need(registry_destroy(registry)==0,'Actual empty registry destroyed')
        S.need(bool(destroy(heap)),'Actual fixture heap destroyed')
        if foreign:S.need(bool(destroy(foreign)),'Actual foreign heap destroyed')
        if search:search.close()
    for item in inputs:S.checked(item)
    return S.save(receipt,dict(schema='vulkan_java_render_thread_CPU_native_v1',verified=True,
        scope='exact-platform-Thread-identity-kernel-real-ASM-heap-registry-FLS-with-controlled-native-cell-only',
        machine_verification=ref,source_verification=machine['source_verification'],groups=groups,group_count=len(groups),actual_query_calls=calls,
        actual_cross_thread_results=worker_results,real_ASM_heap_objects=True,real_registry_attach_current_detach=True,complete_Context_preserved=True,
        Java_payload_writes=0,comparison_cell='controlled-native-QWORD-not-original-Java-static',Java_Thread_constructor_executed=False,
        RenderSystem_clinit_initRenderThread_assert_getter_executed=False,production_original_static_root_or_client_binding_admitted=False,
        GC_or_safepoint_executed=False,GUI_GPU_JVM_executed=False,Native_CPU_executed=True,full_game_ready=False,inputs=inputs,inputs_before_after_equal=True))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute-root-native',action='store_true')
    p.add_argument('--machine-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);a=p.parse_args()
    S.need(a.execute_root_native,'Explicit isolated CPU identity fixture mode required')
    print(json.dumps(run(a.machine_verification,a.receipt)),flush=True)
