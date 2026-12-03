"""Isolated CPU fixture: real gfn/faz ASM heap objects and original FMAPPROCs."""
import argparse
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sp=importlib.util.spec_from_file_location('uniform_presence_Native_Source',ROOT/'scripts/vulkan_java_uniform_presence_source.py')
S=importlib.util.module_from_spec(sp);sys.modules[sp.name]=S;sp.loader.exec_module(S)
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64


def context(kind=0,pending=0):return (Q*4)((0x11223344<<32)|kind,(2<<32)|555522,pending,0x1234567801020304)


def run(machine_file,receipt,retained_machine_abi=None):
    machine_ref=S.artifact(machine_file);machine=json.loads(S.checked(machine_ref).read_bytes())
    S.need(machine['schema']=='vulkan_java_uniform_presence_machine_verification_v1' and machine['verified'] and
        machine['complete_actual_canonical_COFF'] and machine['actual_complete_object_materialized'] and
        machine['exports']==list(S.EXPORTS) and machine['imports']==list(S.IMPORTS) and machine['FRAME_count']==1 and machine['inputs_before_after_equal'],'Exact real presence machine admission')
    old_source=json.loads(S.checked(machine['source_verification']).read_bytes())
    old_abi=old_source['ABI'];current_abi=S.artifact(S.ABI);abi_revision=None
    if current_abi!=old_abi:
        S.need(retained_machine_abi is not None and current_abi['path']==old_abi['path'],'An ABI documentation repair needs exact retained original machine-input bytes')
        retained=S.artifact(retained_machine_abi);S.need(retained['digest']==old_abi['digest'],'Exact historical ABI version')
        old_json=json.loads(S.checked(retained).read_bytes());new_json=json.loads(S.checked(current_abi).read_bytes())
        old_text=old_json['context']['contract'];old_json['context']['contract']=new_json['context']['contract']
        S.need(old_json==new_json,'Only the diagnostic contract wording changed; all ABI fields/layouts remain identical')
        abi_revision=dict(original_machine_input=old_abi,retained_original=retained,current_ABI=current_abi,
            changed_field='context.contract',before=old_text,after=new_json['context']['contract'],
            runtime_primary_Source='native/runtime/objects.asm:object_wrong_type',actual_kind=7,reader_COFF_and_DLL_changed=False)
    original_checked=S.checked
    def historical_checked(value):
        return original_checked(abi_revision['retained_original']) if abi_revision and value==old_abi else original_checked(value)
    try:
        S.checked=historical_checked
        proof,contract=S.validate(machine['source_verification'])
    finally:S.checked=original_checked
    pair=json.loads(S.checked(machine['object_pair']).read_bytes());physical=json.loads(S.checked(machine['physical_checkpoint']).read_bytes())
    S.need(pair['pair']['actual_object']==machine['actual_object'] and physical['physical']['DLL']==machine['DLL'] and
        physical['physical']['materialization']['verified'],'Actual complete pair and DLL provenance')
    inputs=[machine_ref,S.artifact(__file__),current_abi,machine['DLL'],machine['runtime_DLL'],machine['object_pair'],machine['physical_checkpoint'],
        *[abi_revision['retained_original'] if abi_revision and item==old_abi else item for item in machine['inputs'].values()]]
    for item in inputs:S.checked(item)
    search=os.add_dll_directory(str(Path(machine['runtime_DLL']['path']).parent)) if os.name=='nt' else None
    runtime=C.WinDLL(str(S.checked(machine['runtime_DLL'])));lib=C.WinDLL(str(S.checked(machine['DLL'])))
    create=runtime.boom_heap_create;create.argtypes=[Q];create.restype=P
    destroy=runtime.boom_heap_destroy;destroy.argtypes=[P];destroy.restype=U
    new=runtime.boom_object_new;new.argtypes=[P,P,P];new.restype=P
    contains=runtime.boom_heap_contains;contains.argtypes=[P,P];contains.restype=U
    collect=runtime.boom_heap_collect;collect.argtypes=[P,P,U];collect.restype=Q
    read=lib.boom_vulkan_java_uniform_presence_read_v1;read.argtypes=[P,P];read.restype=U
    cell=Q.in_dll(lib,S.PREFIX+'heap_cell_v1');S.need(cell.value==0,'New heap cell is genuinely unbound')
    pool=C.addressof((C.c_ubyte*128).in_dll(lib,S.PREFIX+'pool_v1'))
    functions=(Q*3).from_address(Q.from_address(pool+48).value)
    fmap=[C.WINFUNCTYPE(P,P,P)(address) for address in functions]
    layouts={cid:C.addressof((C.c_ubyte*24).in_dll(lib,S.label('layout',cid))) for cid in (36567,35094)}
    heap=int(create(65536) or 0);foreign=0;calls=0;groups=[];gc=None
    S.need(heap,'Real ASM heap created')
    def make(cid=35094,owner=None):
        ctx=context();prior=tuple(ctx);oop=int(new(owner or heap,layouts[cid],ctx) or 0)
        S.need(oop and tuple(ctx)==prior and contains(owner or heap,oop),'Real object_new with complete Source layout')
        return oop
    def invoke(ctx,oop):
        nonlocal calls
        calls+=1;return int(read(ctx,oop))
    def address(oop,index):
        ctx=context();prior=tuple(ctx);pointer=int(fmap[index](oop,ctx) or 0)
        S.need(pointer and tuple(ctx)==prior and pointer-oop in (80,88,112),'Actual original receiver-specific reference field address')
        return pointer
    def setup(oop,values):
        # Controlled fixture setup, not Java constructor or runtime reader code.
        # All addresses come from actual ASM FMAPPROCs, never guessed offsets.
        for index,value in enumerate(values):Q.from_address(address(oop,index)).value=value
    def verify(oop,mask):
        ctx=context();prior=tuple(ctx);payload=C.string_at(oop,205)
        S.need(invoke(ctx,oop)==mask and tuple(ctx)==prior and C.string_at(oop,205)==payload,'Actual presence mask and whole Java payload unchanged')
    def reject(oop,kind):
        ctx=context();prior=list(ctx);prior[0]=(prior[0]&0xFFFFFFFF00000000)|kind
        S.need(invoke(ctx,oop)==0 and tuple(ctx)==tuple(prior),'Failure returns no partial mask and preserves every other Context byte')
    try:
        foreign=int(create(65536) or 0);S.need(foreign,'Actual foreign ASM heap created')
        cell.value=heap;gfn=make(36567);uniforms=[make() for _ in range(3)]
        verify(gfn,0)
        for mask in range(8):setup(gfn,[uniforms[i] if mask&(1<<i) else 0 for i in range(3)]);verify(gfn,mask)
        groups.append('complete-real-gfn-and-faz-layouts-all8-null-presence-combinations')
        S.need([address(gfn,i)-gfn for i in range(3)]==[80,88,112],'Exact actual client FMAP receiver offsets')
        setup(gfn,[uniforms[0]]*3);verify(gfn,7);setup(gfn,uniforms)
        groups.append('actual-reference-FMAPPROCs-and-valid-alias-of-one-real-uniform')
        host=C.create_string_buffer(128);foreign_uniform=make(owner=foreign)
        for value,kind in ((C.addressof(host),7),(foreign_uniform,7),(gfn,7),(1,7)):
            for slot in range(3):
                values=list(uniforms);values[slot]=value;setup(gfn,values);snapshot=C.string_at(gfn,205)
                reject(gfn,kind);S.need(C.string_at(gfn,205)==snapshot,'Invalid reference failure modifies no Java field')
        setup(gfn,uniforms);verify(gfn,7)
        groups.append('arbitrary-host-foreign-and-unrelated-real-oop-rejected-in-each-required-field')
        reject(0,4);reject(C.addressof(host),7);reject(uniforms[0],7);reject(make(36567,foreign),7)
        cell.value=0;reject(gfn,20);cell.value=heap
        groups.append('receiver-null-wrongtype-host-foreignheap-and-unbound-rejection')
        for kind,pending in ((7,0),(16,0),(0,1),(0,1<<63),(45057,0x1234567800000000)):
            ctx=context(kind,pending);prior=tuple(ctx)
            S.need(invoke(ctx,None)==0 and tuple(ctx)==prior,'Whole first Context before null receiver/metadata work')
        S.need(invoke(None,gfn)==0,'Null Context never writes')
        groups.append('first-Context-kind16-full-high-pending-and-null-Context')
        garbage=make();roots=(Q*1)(gfn);freed=int(collect(heap,roots,1))
        S.need(freed==1 and not contains(heap,garbage) and all(contains(heap,pointer) for pointer in uniforms),'Real GC traces the three uniforms from actual gfn reference prefix alone')
        verify(gfn,7);setup(gfn,[uniforms[0],uniforms[1],garbage]);reject(gfn,7);setup(gfn,uniforms)
        gc=dict(actual_collect_calls=1,freed_objects=freed,only_direct_root=gfn,three_uniforms_retained_transitively=True,nonmoving=True,reader_invoked_no_GC=True)
        groups.append('real-quiescent-GC-transitive-reference-retention-and-freed-uniform-rejection')
    finally:
        cell.value=0;S.need(bool(destroy(heap)),'Main actual heap destroyed')
        if foreign:S.need(bool(destroy(foreign)),'Foreign actual heap destroyed')
        if search:search.close()
    for item in inputs:S.checked(item)
    return S.save(receipt,dict(schema='vulkan_java_uniform_presence_CPU_native_v1',verified=True,scope='explicit-real-gfn-required-field-presence-type-reader-CPU-only',
        machine_verification=machine_ref,source_verification=machine['source_verification'],ABI_documentation_Source_revision=abi_revision,groups=groups,group_count=len(groups),actual_reader_calls=calls,
        real_ASM_heap_object_new=True,setup_addresses_from_actual_FMAPPROC=True,controlled_fixture_reference_writes=True,
        Java_constructor_or_original_setter_executed=False,complete_Context_preserved=True,failed_reads_return_no_partial_mask=True,
        real_heap_alloc_and_collect=gc,Native_CPU_executed=True,registry_thread_root_scope_GUI_or_GPU_admitted=False,full_game_ready=False,
        inputs=inputs,inputs_before_after_equal=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute-root-native',action='store_true')
    parser.add_argument('--machine-verification',type=Path,required=True);parser.add_argument('--receipt',type=Path,required=True)
    parser.add_argument('--retained-machine-abi',type=Path)
    args=parser.parse_args();S.need(args.execute_root_native,'Explicit CPU native fixture mode required')
    print(json.dumps(run(args.machine_verification,args.receipt,args.retained_machine_abi)),flush=True)
