"""Finite native checkStackWalkModes protocol tests; no stack traversal or heap.

The fixture links the immutable production code object with an ASM-controlled
SWMC32 data provider. The readonly production data object is verified separately
and is not duplicated or made writable in this DLL. Root owns build and run.
"""
import argparse
import concurrent.futures
import ctypes as C
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import threading
import time
import traceback

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
ASM=ROOT/'tests/fixtures/stack_walk_mode_check.asm'
SERVICE='boom_stack_walk_mode_check_service'
POOL='boom_stack_walk_mode_check_pool'
P,Q,U=C.c_void_p,C.c_uint64,C.c_uint32
WORDS=(0x434d5753,1,32,0,2,32,256,0)


class Context(C.Structure):
    _fields_=[('kind',U),('pc',U),('method',U),('depth',U),('pending',Q),('opaque',Q)]


def check(value,message):
    if not value:raise ValueError(message)


def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def checked(value):
    check(artifact(value['path'])==value,'Immutable input changed: '+value['path'])
    return Path(value['path'])


def read(path):return json.loads(Path(path).read_bytes())


def save(path,value):
    with Path(path).open('x',encoding='utf8',newline='\n')as stream:
        stream.write(value if isinstance(value,str)else json.dumps(value,indent=2)+'\n')
    return artifact(path)


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


def function(dll,name,result,*args):
    f=getattr(dll,name);f.restype=result;f.argtypes=args
    return f


def production(candidate,verification):
    c,v=read(candidate),read(verification)
    check(v['verified']and v['candidate']==artifact(candidate),'Exact production candidate/verification required')
    check(v['complete_COFF_equal'],'Production actual/canonical full COFF proof required')
    unit,=[u for u in c['units']if SERVICE in u['exports']]
    check(unit['exports']==[SERVICE]and unit['imports']==[POOL],'Independent exact service ABI required')
    for row in c['units']:
        for key in('assembly','object','canonical_assembly','canonical_object'):checked(row[key])
    for value in c.get('inputs',[]):
        if isinstance(value,dict)and 'path'in value and 'digest'in value:checked(value)
    return c,unit


def tool(command,log):
    save(log.with_suffix('.command.json'),list(map(str,command)))
    with log.open('xb')as stream:
        result=subprocess.run(list(map(str,command)),stdout=stream,stderr=subprocess.STDOUT,
                              timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
    check(result.returncode==0,'Build failed: '+str(log))


def build_fixture(out,code):
    out.mkdir()
    reader_path=ROOT/'scripts/provider-native-artifacts.py'
    reader=load('swmc_complete_COFF',reader_path)
    source=ASM.read_bytes();inputs=[artifact(__file__),artifact(ASM),artifact(reader_path),artifact(TOOLS/'ml64.exe'),artifact(TOOLS/'link.exe')]
    variants=[]
    exports=[SERVICE,POOL,'fixture_swmc_reset','fixture_swmc_word','fixture_swmc_check_abi']
    for variant in('actual','canonical'):
        folder=out/variant;folder.mkdir()
        asm,obj,image=folder/'controlled.asm',folder/'controlled.obj',folder/'stack-walk-mode-check.dll'
        asm.write_bytes(source)
        tool([TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(obj),asm],folder/'ml64.log')
        prod=checked(code['object'if variant=='actual'else'canonical_object'])
        tool([TOOLS/'link.exe','/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/INCREMENTAL:NO',
              '/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),prod,obj,*('/EXPORT:'+name for name in exports)],folder/'link.log')
        variants.append(dict(assembly=artifact(asm),object=artifact(obj),image=artifact(image),
            full_COFF=reader.normalized_coff(obj),production_object=artifact(prod)))
    check(variants[0]['full_COFF']==variants[1]['full_COFF'],'Complete fixture COFF differs')
    check(checked(variants[0]['image']).read_bytes()==checked(variants[1]['image']).read_bytes(),'Whole fixture PE differs')
    for value in inputs:checked(value)
    return save(out/'verification.json',dict(verified=True,production_code_object=code['object'],
        production_canonical_code_object=code['canonical_object'],actual=variants[0],canonical=variants[1],
        inputs=inputs,complete_COFF_equal=True,complete_PE_byte_equal=True,
        exact_production_code_reused=True,controlled_native_pool_replaces_production_ROM=True,
        readonly_production_pool_object_not_linked=True,old_SWCP_or_StackWalker_component_linked=False,
        runtime_or_Windows_import_library_required=False,native_executed=False))


def fixture(path,code):
    f=read(path)
    check(f['verified']and f['complete_COFF_equal']and f['complete_PE_byte_equal'],'Exact fixture pair required')
    check(f['production_code_object']==code['object']and f['production_canonical_code_object']==code['canonical_object'],
          'Fixture production code identity differs')
    check(f['controlled_native_pool_replaces_production_ROM']and f['readonly_production_pool_object_not_linked'],
          'Controlled native ROM scope required')
    for value in f['inputs']:checked(value)
    for variant in('actual','canonical'):
        for key in('assembly','object','image','production_object'):checked(f[variant][key])
    return f


def cases(image):
    dll=C.WinDLL(str(checked(image)))
    reset=function(dll,'fixture_swmc_reset',P)
    word=function(dll,'fixture_swmc_word',U,U,U)
    call=function(dll,SERVICE,U,P,P,P,U)
    abi=function(dll,'fixture_swmc_check_abi',Q,P,P,P,U,P)
    pool=reset();check(pool,'ASM fixture pool')
    request_count=0;request_lock=threading.Lock();results=[]
    def ctx(**changes):
        value=Context(0,0x12345678,43005,0x87654321,0,0xfedcba9876543210)
        for key,item in changes.items():setattr(value,key,item)
        return value
    def invoke(value=None,pointer=None,op=0,argv=0,via_abi=False):
        nonlocal request_count
        with request_lock:request_count+=1
        flags=U(0xdeadbeef)
        address=0 if value is None else C.addressof(value)
        args=(address,argv,pool if pointer is None else pointer,op)
        result=abi(*args,C.byref(flags))if via_abi else call(*args)
        if via_abi:check(flags.value==0,'Win64 nonvolatile or stack ABI corruption')
        return result
    def unchanged(value,result,**kwargs):
        before=bytes(value)
        check(invoke(value,**kwargs)==result and bytes(value)==before,'Return value or full Context32 preservation')
    def bad(value,**kwargs):
        before=bytes(value);expected=bytearray(before);struct.pack_into('<I',expected,0,7)
        check(invoke(value,**kwargs)==0 and bytes(value)==bytes(expected),'Malformed entry must only set kind7')
    def group(name,action):
        before=request_count;reset()
        try:action()
        finally:reset()
        results.append(dict(name=name,passed=True,requests=request_count-before))
    group('three_actual_constants_return_true',lambda:unchanged(ctx(),1))
    def false_constants():
        for index,value in((4,3),(5,33),(6,257)):
            reset();check(word(index,value)==1,'ASM metadata setter')
            unchanged(ctx(),0)
    group('each_original_constant_mismatch_returns_false',false_constants)
    def headers():
        for index,value in((0,0),(1,2),(2,31),(2,16),(3,1),(7,1)):
            reset();word(index,value);bad(ctx())
    group('malformed_unique_pool_header',headers)
    def guards():
        short=(U*1)(WORDS[0])
        for pointer in(0,1,C.addressof(short),pool+4):bad(ctx(),pointer=pointer)
        for op in(1,2,0xffffffff):bad(ctx(),op=op)
    group('NULL_short_foreign_pool_and_unsupported_op',guards)
    def protected():
        for value in(ctx(kind=7),ctx(kind=20),ctx(kind=0xb001),ctx(pending=0x123456789abcdef0),
                     ctx(kind=7,pending=0x123456789abcdef0)):
            unchanged(value,0,pointer=1,op=0xffffffff)
    group('existing_kind_and_pending_only_precede_dangerous_inputs',protected)
    def null_argv():
        check(invoke(None,pointer=1,op=0xffffffff)==0,'NULL Context must not inspect other pointers')
        unchanged(ctx(),1,argv=1)
    group('NULL_Context_and_ignored_static_rawargv',null_argv)
    def canaries():
        arena=(C.c_ubyte*64)(*([0xa5]*64))
        value=Context.from_buffer(arena,16);C.memmove(C.addressof(value),bytes(ctx()),32)
        before=bytes(arena);check(invoke(value)==1,'Context within canaries')
        check(bytes(arena)==before,'Context or neighboring bytes changed')
        bad(value,op=1)
        check(bytes(arena)[:16]==before[:16]and bytes(arena)[48:]==before[48:],'Context error overflow')
    group('Context32_neighbor_canaries',canaries)
    def win64():
        unchanged(ctx(),1,via_abi=True)
        bad(ctx(),op=1,via_abi=True)
        unchanged(ctx(pending=0x1234),0,pointer=1,via_abi=True)
        word(4,0);unchanged(ctx(),0,via_abi=True)
    group('Win64_GPR_XMM_and_call_alignment',win64)
    def inaccessible():
        k=C.WinDLL('kernel32.dll',use_last_error=True)
        allocate=function(k,'VirtualAlloc',P,P,Q,U,U);protect=function(k,'VirtualProtect',U,P,Q,U,P)
        free=function(k,'VirtualFree',U,P,Q,U)
        block=allocate(0,8192,0x3000,4);check(block,'Guard allocation')
        try:
            previous=U();check(protect(block+4096,4096,1,C.byref(previous)),'No-access guard')
            C.memmove(block+4092,struct.pack('<I',WORDS[0]),4)
            bad(ctx(),pointer=block+4092)
            bad(ctx(),pointer=block+4096)
            unchanged(ctx(pending=1),0,pointer=block+4096)
        finally:check(free(block,0,0x8000),'Guard allocation release')
    group('four_byte_pool_before_noaccess_and_inaccessible_pool',inaccessible)
    def concurrent_reads():
        getid=function(C.WinDLL('kernel32.dll'),'GetCurrentThreadId',U)
        barrier=threading.Barrier(4)
        def worker(index):
            tid=getid();barrier.wait(timeout=10)
            for n in range(16):unchanged(ctx(pc=index*100+n),1)
            return tid
        with concurrent.futures.ThreadPoolExecutor(max_workers=4)as workers:
            ids=list(workers.map(worker,range(4)))
        check(len(set(ids))==4,'Four actual OS threads required')
    group('four_OS_threads_share_readonly_constants',concurrent_reads)
    check(tuple((U*8).from_address(pool))==WORDS,'Fixture metadata not reset to original constants')
    check(sum(row['requests']for row in results)==request_count,'Request accounting')
    return results,request_count


def main(args):
    check(args.output.resolve().is_relative_to(ROOT/'.boom'),'Output must be project-isolated')
    check(not args.output.exists(),'Fresh output required')
    candidate,code=production(args.candidate,args.verification)
    if args.build_fixture:
        check(not args.fixture_verification and not args.validate_inputs,'Fixture build is a separate Root-owned action')
        print(json.dumps(build_fixture(args.output,code)),flush=True);return
    check(args.fixture_verification,'Explicit fixture verification required')
    f=fixture(args.fixture_verification,code)
    inputs=[artifact(__file__),artifact(ASM),artifact(args.candidate),artifact(args.verification),artifact(args.fixture_verification),
            f['actual']['image'],f['canonical']['image'],code['object'],code['canonical_object']]
    args.output.mkdir(parents=True)
    if args.validate_inputs:
        cases_result,count=[],0
    else:cases_result,count=cases(f['actual']['image'])
    for value in inputs:checked(value)
    proof=save(args.output/'verification.json',dict(verified=True,validation_only=args.validate_inputs,
        production_candidate=artifact(args.candidate),production_verification=artifact(args.verification),
        production_object=code['object'],fixture_verification=artifact(args.fixture_verification),actual_fixture_PE=f['actual']['image'],
        groups=len(cases_result),requests=count,cases=cases_result,all_native_contexts_and_guard_allocations_closed=True,
        all_owners_heaps_closed=True,heap_created=False,managed_Java_fields_written=False,
        controlled_ASM_native_metadata_pool=True,production_readonly_pool_linked=False,
        native_facade_executed=False,StackWalker_traversal_or_registration_available=False,original_game_started=False,
        inputs_before_after_equal=True,inputs=inputs))
    print(json.dumps(proof),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('candidate','verification','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--fixture-verification',type=Path)
    parser.add_argument('--build-fixture',action='store_true',help='Root only: one actual/canonical fixture ML and LINK pair')
    parser.add_argument('--validate-inputs',action='store_true',help='No DLL load or native calls')
    args=parser.parse_args()
    try:main(args)
    except BaseException as error:
        if args.output.is_dir()and not(args.output/'first-failure.json').exists():
            save(args.output/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc()))
        raise
