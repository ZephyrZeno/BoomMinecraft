"""Execute public-instance compiler COFF with explicitly controlled ASM callees.

Original dispatch and Java entries, heap/type/trace helpers are peers here.
Source tests separately require complete original tables and non-overridability.
This test establishes emitted-machine control flow, not game/GC acceptance.
"""
from pathlib import Path
import argparse,ctypes,importlib.util,json,subprocess

ROOT=Path(__file__).resolve().parents[1]
TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
I=load('public_instance_native_peers',ROOT/'tests/normal_lambda_private_interface_native.py')
H=load('public_instance_native_inverse',ROOT/'scripts/normal-lambda-initializer-source.py')
U64=I.U64
artifact=I.artifact


def fixture(imports,records,bindings):
    targets={g['contract']['implementation_member']['method']:len(g['contract']['implementation_arguments'])for g in records}
    labels={bindings[g['contract']['binding_label']]['label']:g['contract']['implementation_member']['method']for g in records}
    ctors={g['object_constructor']['method']for g in records};assert len(ctors)==1;object_ctor=next(iter(ctors))
    producer,inverse=H.project(I.fixture,[
        ("target=record['contract']['implementation_member']['method'];object_ctor=record['object_constructor']['method']",'# Explicit complete instance cohort bindings.'),
        ("match=re.fullmatch(r'boom_m(\\d+)',name)","match=re.fullmatch(r'boom_m(\\d+)',name) or ({1:labels[name]}if name in labels else None)"),
        ("assert uid in(target,object_ctor)","assert uid in targets or uid==object_ctor"),
        ('if uid==target:','if uid in targets:'),
        ("range(len(record['contract']['implementation_arguments']))","range(targets[uid])"),
        ("code+=' mov rax,QWORD PTR [test_result]\\n'", "code+=f' cmp QWORD PTR [rdx],0\\n jne test_target_live_{uid}\\n mov DWORD PTR [r10],4\\n xor eax,eax\\n jmp test_target_record_{uid}\\ntest_target_live_{uid}:\\n mov rax,QWORD PTR [test_result]\\ntest_target_record_{uid}:\\n'"),
        ("'count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result'","'count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result','heap_reject'"),
        ("mov eax,1\\n'","mov eax,1\\n sub rax,QWORD PTR [test_heap_reject]\\n'"),
    ],dict(targets=targets,labels=labels,object_ctor=object_ctor))
    return producer(imports,None),inverse


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions'];bindings=json.loads(pin(source['instance_bindings']).read_bytes())
    machine=json.loads(pin(artifact(args.compiled)).read_bytes());assert machine['namespace']==source['namespace']and machine['complete_COFF_equal']
    code,=[u for u in machine['units']if u['role'].endswith('Lambda-Code')];bank,=[u for u in machine['units']if u['role'].endswith('Lambda-failure-roots')]
    for unit in(code,bank):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for g in records:pin(g['class_file'])
    for path in(__file__,I.__file__,H.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    text,inverse=fixture(code['imports'],records,bindings);asm=out/'controlled-fixture.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled-fixture.obj';dllpath=out/'controlled-fixture.dll'
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:result=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode==0,(name,(out/(name+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    globals_names=('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result','heap_reject')
    exports=['test_'+n for n in(*globals_names,'events','allocations','target_argv')]+['boom_m'+str(m['id'])for g in records for m in g['methods']]
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(bank['object']))]+['/EXPORT:'+n for n in exports],'link')
    dll=ctypes.WinDLL(str(dllpath));globals_={n:U64.in_dll(dll,'test_'+n)for n in globals_names};event_array=(U64*1024).in_dll(dll,'test_events');target_argv=(U64*16).in_dll(dll,'test_target_argv');allocations=(U64*512).in_dll(dll,'test_allocations');cases=[];cohorts=[]
    def reset():
        for name in globals_names:globals_[name].value=0
        globals_['result'].value=0x123456789ABCDEF0
        for i in range(16):target_argv[i]=0
    def context():return I.Context(0,0x1122,0x3344,3,0,0x5566778899)
    def invoke(uid,ctx,argv):
        fn=getattr(dll,'boom_m'+str(uid));fn.restype=U64;fn.argtypes=[ctypes.POINTER(I.Context),ctypes.POINTER(U64)]
        return fn(ctypes.byref(ctx)if ctx is not None else None,argv)
    def events():
        n=globals_['count'].value;assert n<=256
        return[tuple(event_array[4*i+j]for j in range(4))for i in range(n)]
    for g in records:
        p=g['contract'];cp=p['constant'];n=len(p['captures']);ctor,factory,sam=[m['id']for m in g['methods']];target=p['implementation_member']['method'];route=bindings[p['binding_label']]
        def good(name,condition):assert condition,(cp,name,events());cases.append(dict(CP=cp,case=name))
        refs=[U64(0xA000+i)for i in range(n)];dynamic_objects=[U64(0xB000+i)for i in range(len(p['sam_arguments']))];captured=[ctypes.addressof(v)for v in refs];dynamic=[ctypes.addressof(v)for v in dynamic_objects];argv=(U64*n)(*captured)if n else None
        def expected_result():return globals_['result'].value&1 if p['sam_result']=='Z'else globals_['result'].value
        reset();ctypes.memset(ctypes.addressof(allocations),0xCC,ctypes.sizeof(allocations));ctx=context();closure=invoke(factory,ctx,argv);factory_events=events()
        good('reference_capture_prefix',closure and list((U64*n).from_address(closure))==captured and ctx.kind==ctx.pending==0 and ctx.depth==3)
        good('payload_tail_canary',ctypes.string_at(closure+8*n,64-8*n)==bytes([0xCC])*(64-8*n))
        second=invoke(factory,ctx,argv);good('fresh_factory_identity',second and second!=closure)
        sam_args=(U64*(1+len(dynamic)))(closure,*dynamic);reset();ctx=context();result=invoke(sam,ctx,sam_args);sam_events=events()
        good('exact_bound_callee_arguments',result==expected_result()and list(target_argv)[:n+len(dynamic)]==captured+dynamic and sum(e[0]==target for e in sam_events)==1 and ctx.kind==ctx.pending==0 and ctx.depth==3)
        good('no_target_owner_initialization',not any(e[0]==I.HELPERS['class_ensure32']for e in sam_events))
        if p['sam_result']=='Z':
            for bits in(0,1,2,3,0xFFFFFFFF,1<<40,0xDEADBEEF00000001):
                reset();globals_['result'].value=bits;ctx=context();good('boolean_low_bit_'+hex(bits),invoke(sam,ctx,sam_args)==bits&1 and ctx.kind==ctx.pending==0)
        # The first effective argument is the original instance receiver.
        if n:
            reset();ctx=context();null_closure=invoke(factory,ctx,(U64*n)(0,*captured[1:]));null_args=(U64*(1+len(dynamic)))(null_closure,*dynamic)
        else:null_args=(U64*(1+len(dynamic)))(closure,0,*dynamic[1:])
        reset();ctx=context();good('null_original_receiver',invoke(sam,ctx,null_args)==0 and ctx.kind==4 and ctx.depth==3)
        if route['kind']=='source-final-normal-entry':
            # A heap rejection must occur before the original normal entry peer.
            reset();ctx=context();globals_['heap_reject'].value=1
            good('invalid_heap_receiver',invoke(sam,ctx,sam_args)==0 and ctx.kind and not any(e[0]==target for e in events())and ctx.depth==3)
        for uid,args_ in((factory,argv),(sam,sam_args),(ctor,(U64*(n+1))(closure,*captured))):
            for kind,pending in((7,0),(0,1),(0,1<<40),(9,1<<40)):
                reset();ctx=context();ctx.kind=kind;ctx.pending=pending;before=bytes(ctx)
                good('incoming_Context_'+str((uid,kind,pending)),invoke(uid,ctx,args_)==0 and bytes(ctx)==before and not events())
            reset();good('null_Context_'+str(uid),invoke(uid,None,args_)==0 and not events())
            reset();ctx=context();ctx.depth=128
            good('depth_limit_'+str(uid),invoke(uid,ctx,args_)==0 and ctx.kind==10 and ctx.depth==128 and not events())
        for name,uid,args_,want in(('SAM_argv',sam,None,7),('SAM_receiver',sam,(U64*1)(0),4)):
            reset();ctx=context();good(name,invoke(uid,ctx,args_)==0 and ctx.kind==want and ctx.depth==3)
        if n:
            reset();ctx=context();good('factory_argv',invoke(factory,ctx,None)==0 and ctx.kind==7 and ctx.depth==3)
        for role,uid,args_,sample in(('factory',factory,argv,factory_events),('SAM',sam,sam_args,sam_events)):
            for index in[i+1 for i,e in enumerate(sample)if e[0]not in(I.HELPERS['heap_contains'],I.HELPERS['trace_leave'])]:
                for kind,pending in((17,0),(0,1<<40),(17,1<<40)):
                    for cleanup_error in(0,1):
                        reset();ctx=context();globals_['fail_event'].value=index;globals_['fail_kind'].value=kind;globals_['fail_pending'].value=pending;globals_['cleanup_failure'].value=cleanup_error
                        value=invoke(uid,ctx,args_);tail=events()[index:]
                        good('first_Context32_'+str((role,index,kind,pending,cleanup_error)),value==0 and ctx.kind==kind and ctx.pending==pending and ctx.pc==0xABCDEF and ctx.method==0x12345678 and ctx.depth==3 and ctx.aux==0x5566778899 and all(e[0]==I.HELPERS['trace_leave']for e in tail))
            reset();ctx=context();globals_['cleanup_failure'].value=1
            good('cleanup_first_failure_'+role,invoke(uid,ctx,args_)==0 and ctx.kind==77 and ctx.pending==99 and ctx.depth==3)
        cohorts.append(dict(CP=cp,target=target,recipe=route['kind'],factory_events=factory_events,SAM_events=sam_events))
    for ref in inputs:pin(ref)
    proof=dict(verified=True,cases=cases,cohorts=cohorts,actual_compiler_object=code['object'],actual_root_object=bank['object'],fixture=artifact(asm),DLL=artifact(dllpath),fixture_Source_inverse=inverse,inputs=inputs,inputs_before_after_equal=True,ordinary_dispatch_executed_by_controlled_peer=True,original_Java_callees_executed=False,real_heap_or_GC_executed=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,native_cases=len(cases),sites=len(cohorts),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
