"""Explicit CPU-only real ASM managed float[4] reader fixture, no Java/GPU."""
import argparse
import ctypes as C
import difflib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('color_Native_Source',ROOT/'scripts/vulkan_java_color_source.py')
S=importlib.util.module_from_spec(spec);sys.modules[spec.name]=S;spec.loader.exec_module(S)
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64


def context(kind=0,pending=0):return (Q*4)((0x11223344<<32)|kind,(2<<32)|555522,pending,0x1234567801020304)


def check_context(ctx,before,kind):
    expected=list(before);expected[0]=(expected[0]&0xFFFFFFFF00000000)|kind
    S.need(tuple(ctx)==tuple(expected),'Every retained Context byte except the new low32 kind is unchanged')


class Output:
    def __init__(self,extra=0):
        self.storage=C.create_string_buffer(80);self.start=C.addressof(self.storage);self.pointer=((self.start+31)&-16)+extra
        C.memset(self.start,0xA5,80)
    def all(self):return bytes(self.storage)
    def value(self):return C.string_at(self.pointer,16)


def run(machine_file,receipt,retained_machine_test=None):
    machine_ref=S.artifact(machine_file);machine=json.loads(S.checked(machine_ref).read_bytes())
    S.need(machine['schema']=='vulkan_java_color_machine_verification_v1' and machine['verified'] and machine['complete_actual_canonical_COFF'] and
        machine['actual_complete_object_materialized'] and machine['exports']==list(S.EXPORTS) and machine['imports']==list(S.IMPORTS) and
        machine['FRAME_count']==1 and not machine['Native_executed'] and machine['inputs_before_after_equal'],'Completed actual Source-bound paired/physical color component')
    proof,contract=S.validate(machine['source_verification'])
    pair=json.loads(S.checked(machine['object_pair']).read_bytes());physical=json.loads(S.checked(machine['physical_checkpoint']).read_bytes())
    S.need(pair['verified'] and pair['pair']['whole_nondebug_COFF_equal'] and pair['pair']['actual_object']==machine['actual_object'] and
        physical['verified'] and physical['physical']['DLL']==machine['DLL'] and physical['physical']['materialization']['verified'],'Exact actual COFF and DLL proof joins')
    current_test=S.artifact(__file__);test_revision=None;machine_inputs=dict(machine['inputs'])
    original_test=machine_inputs['Native_test']
    if original_test != current_test:
        S.need(retained_machine_test is not None and original_test['path']==current_test['path'], 'Changed Native-test Source needs exact retained machine-input bytes')
        retained=S.artifact(retained_machine_test)
        S.need(retained['digest']==original_test['digest'],'Retained Native-test Source exactly matches the frozen real machine plan')
        before=S.checked(retained).read_bytes();after=S.checked(current_test).read_bytes()
        old_lines,new_lines=before.splitlines(keepends=True),after.splitlines(keepends=True)
        changes=[dict(old_start=a0,old_end=a1,new_start=b0,new_end=b1,old=b''.join(old_lines[a0:a1]).decode(),new=b''.join(new_lines[b0:b1]).decode())
            for tag,a0,a1,b0,b1 in difflib.SequenceMatcher(None,old_lines,new_lines,autojunk=False).get_opcodes() if tag!='equal']
        restored=list(new_lines)
        for change in reversed(changes):restored[change['new_start']:change['new_end']]=change['old'].encode().splitlines(keepends=True)
        S.need(b''.join(restored)==before,'Complete Native-test Source inverse returns the exact old machine-input version')
        test_revision=dict(original_machine_input=original_test,retained_original=retained,current_test=current_test,
            complete_Source_inverse_equal=True,changes=changes,machine_and_Kernel_bytes_changed=False)
        machine_inputs['Native_test']=retained
    refs=[machine_ref,current_test,machine['DLL'],machine['runtime_DLL'],machine['object_pair'],machine['physical_checkpoint'],*machine_inputs.values()]
    for value in refs:S.checked(value)
    search=os.add_dll_directory(str(Path(machine['runtime_DLL']['path']).parent)) if os.name=='nt' else None
    runtime=C.WinDLL(str(S.checked(machine['runtime_DLL'])));lib=C.WinDLL(str(S.checked(machine['DLL'])))
    create=runtime.boom_heap_create;create.argtypes=[Q];create.restype=P
    destroy=runtime.boom_heap_destroy;destroy.argtypes=[P];destroy.restype=U
    new=runtime.boom_array_new;new.argtypes=[P,U,U,P];new.restype=P
    store=runtime.boom_array_store;store.argtypes=[P,U,Q,U,P];store.restype=U
    contains=runtime.boom_heap_contains;contains.argtypes=[P,P];contains.restype=U
    collect=runtime.boom_heap_collect;collect.argtypes=[P,P,U];collect.restype=Q
    read=lib.boom_vulkan_java_color_read_v1;read.argtypes=[P,P,P];read.restype=U
    heap_cell=Q.in_dll(lib,S.PREFIX+'heap_cell_v1')
    S.need(heap_cell.value==0,'Actual new component heap cell starts unbound')
    pool=C.addressof((C.c_ubyte*128).in_dll(lib,S.PREFIX+'pool_v1'))
    ro0,ro1=Q.from_address(pool+48).value,Q.from_address(pool+56).value
    rw0,rw1=Q.from_address(pool+64).value,Q.from_address(pool+72).value
    heap=int(create(65536) or 0);foreign=0;objects=[];groups=[];reads=0;gc=None
    S.need(heap,'Actual ASM managed heap created')
    def make(length=4,kind=6,owner=None,keep=True):
        ctx=context();prior=tuple(ctx);pointer=int(new(owner or heap,length,kind,ctx) or 0)
        S.need(pointer and tuple(ctx)==prior and contains(owner or heap,pointer)==1,'Real boom_array_new/heap allocation')
        if keep and owner is None:objects.append(pointer)
        return pointer
    def fill(pointer,bits):
        for index,value in enumerate(bits):
            ctx=context();prior=tuple(ctx)
            S.need(store(pointer,index,value,6,ctx)==0 and tuple(ctx)==prior,'Only actual ASM array_store initializes/updates Java payload')
    def invoke(ctx,pointer,destination):
        nonlocal reads
        reads+=1;return int(read(ctx,pointer,destination))
    def verify(pointer,bits,extra=0):
        output=Output(extra);before=output.all();ctx=context();prior=tuple(ctx);payload=C.string_at(pointer,16)
        S.need(invoke(ctx,pointer,output.pointer)==0 and tuple(ctx)==prior and output.value()==struct.pack('<4I',*bits) and
            C.string_at(pointer,16)==payload,'Actual four raw lanes preserved without Java mutation')
        offset=output.pointer-output.start;after=output.all()
        S.need(before[:offset]==after[:offset] and before[offset+16:]==after[offset+16:],'Native output guards untouched')
    def reject(pointer,kind):
        output=Output();before=output.all();ctx=context();prior=tuple(ctx)
        S.need(invoke(ctx,pointer,output.pointer)==1 and output.all()==before,'Failure leaves every destination/guard byte unchanged')
        check_context(ctx,prior,kind)
    try:
        foreign=int(create(65536) or 0);S.need(foreign,'Second real ASM heap exists')
        heap_cell.value=heap;array=make()
        patterns=[[0,0x80000000,0x7F800000,0xFF800000],[0x7FC01234,0x7F801234,1,0xFFFFFFFF],
            [0xFF801234,0x007FFFFF,0x00800000,0x7F7FFFFF],[0x11223344,0x55667788,0x99AABBCC,0xDDEEFF00]]
        for bits in patterns:fill(array,bits);verify(array,bits)
        verify(array,patterns[-1],4)
        groups.append('real-ASM-float4-all-lanes-raw-NaN-infinity-signedzero-subnormal-and-later-updates')
        groups.append('exclusive-native-destination-alignment4-including-not8-aligned')
        for length in (0,1,3,5,8):reject(make(length),7)
        for kind,length in ((10,4),(8,16),(7,2),(12,4)):reject(make(length,kind),7)
        groups.append('actual-float-array-length-exact4-and-genuine-wrong-kind-arrays')
        other=make(owner=foreign);fill(other,patterns[0]);host=C.create_string_buffer(struct.pack('<4I',*patterns[0]))
        reject(other,7);reject(C.addressof(host),7);reject(0,4)
        heap_cell.value=0;reject(array,20);heap_cell.value=heap
        groups.append('real-heap-ownership-null-native-host-buffer-foreign-heap-and-unbound')
        for kind,pending in ((7,0),(16,0),(0,1),(0,1<<63),(45057,0x1234567800000000)):
            ctx=context(kind,pending);prior=tuple(ctx);output=Output();before=output.all()
            S.need(invoke(ctx,None,output.pointer)==1 and tuple(ctx)==prior and output.all()==before,'Whole first Context before input')
            S.need(invoke(ctx,None,None)==1 and tuple(ctx)==prior,'Whole first Context before native-output checks')
        output=Output();before=output.all();S.need(invoke(None,array,output.pointer)==1 and output.all()==before,'Null Context performs no writes')
        groups.append('complete-first-Context-kind16-and-high64-pending-unchanged')
        arena_end=Q.from_address(heap+32).value+8*Q.from_address(heap+40).value
        for destination in (0,0x800000000000,array,array+4,heap+128,heap-4,arena_end-8,pool,pool+120,ro0-4,ro1-8,rw0,rw1-8):
            ctx=context();prior=tuple(ctx);java=C.string_at(array,16);metadata_ro=C.string_at(ro0,ro1-ro0);metadata_rw=C.string_at(rw0,rw1-rw0)
            S.need(invoke(ctx,array,destination)==2 and tuple(ctx)==prior and C.string_at(array,16)==java and
                C.string_at(ro0,ro1-ro0)==metadata_ro and C.string_at(rw0,rw1-rw0)==metadata_rw,'Full and partial heap/metadata overlaps are refused without mutation')
        for offset in (-12,0,4,16,28):
            ctx=context();prior=tuple(ctx);S.need(invoke(ctx,array,C.addressof(ctx)+offset)==2 and tuple(ctx)==prior,'Partial/full Context output overlap is refused')
        output=Output();ctx=context();prior=tuple(ctx);before=output.all()
        S.need(invoke(ctx,array,output.pointer+1)==2 and tuple(ctx)==prior and output.all()==before,'Misaligned native destination is unchanged')
        groups.append('full-and-partial-Context-wholeheap-and-owned-metadata-alias-failure-atomicity')
        garbage=make(keep=False);fill(garbage,patterns[0]);roots=(Q*len(objects))(*objects)
        freed=int(collect(heap,roots,len(objects)))
        S.need(freed==1 and not contains(heap,garbage),'Actual quiescent GC frees only the unrooted genuine float4')
        verify(array,patterns[-1]);reject(garbage,7)
        gc=dict(actual_collect_calls=1,freed_objects=freed,rooted_array_address=array,rooted_nonmoving=True,reader_called_no_GC=True)
        groups.append('real-quiescent-GC-root-retention-and-freed-float-array-rejection')
    finally:
        heap_cell.value=0
        S.need(destroy(heap)==1,'Actual main ASM heap destroyed')
        if foreign:S.need(destroy(foreign)==1,'Actual foreign ASM heap destroyed')
        if search:search.close()
    for value in refs:S.checked(value)
    return S.save(receipt,dict(schema='vulkan_java_color_CPU_native_v1',verified=True,scope='explicit_actual_managed_float4_CPU_reader_only',
        machine_verification=machine_ref,source_verification=machine['source_verification'],Native_test_Source_revision=test_revision,groups=groups,group_count=len(groups),actual_reader_calls=reads,
        real_ASM_heap_array_new_and_array_store=True,Java_payload_host_writes=False,raw_binary32_preserved=True,complete_Context_preserved=True,
        failed_outputs_unchanged=True,real_heap_alloc_and_collect=gc,Native_CPU_executed=True,
        original_getter_static_root_or_render_thread_executed=False,Java_JVM_Vulkan_GPU_executed=False,full_game_ready=False,inputs=refs,inputs_before_after_equal=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute-root-native',action='store_true')
    parser.add_argument('--machine-verification',type=Path,required=True);parser.add_argument('--receipt',type=Path,required=True)
    parser.add_argument('--retained-machine-test',type=Path)
    args=parser.parse_args();S.need(args.execute_root_native,'Explicit isolated CPU Native test mode required')
    print(json.dumps(run(args.machine_verification,args.receipt,args.retained_machine_test)),flush=True)
