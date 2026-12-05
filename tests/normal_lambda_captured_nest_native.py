"""Exercise actual captured-nest ASM objects with explicit controlled peers.

Only the new private REF5 programs are invoked here. Original Java methods,
heap/type and trace services are test doubles; no game or GC claim is made.
"""
import argparse
import ctypes
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


I=load('captured_nest_native_checked_peers',ROOT/'tests/normal_lambda_private_interface_native.py')
F=load('captured_nest_native_profile',ROOT/'scripts/normal-lambda-captured-nest-source.py')
U64=I.U64
artifact=I.artifact


def fixture(imports,records):
    targets={g['contract']['implementation_member']['method']:len(g['contract']['implementation_arguments'])for g in records}
    ctors={g['object_constructor']['method']for g in records};assert len(ctors)==1;object_ctor=next(iter(ctors))
    producer,inverse=F.H.project(I.fixture,[
        ("target=record['contract']['implementation_member']['method'];object_ctor=record['object_constructor']['method']",'# Targets and Object constructor come from the checked mixed batch.'),
        ("assert uid in(target,object_ctor)","assert uid in targets or uid==object_ctor"),
        ('if uid==target:','if uid in targets:'),
        ("range(len(record['contract']['implementation_arguments']))","range(targets[uid])")],dict(targets=targets,object_ctor=object_ctor))
    return producer(imports,None),inverse


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions']
    selected=[g for g in records if g['contract']['rule']==F.H.PRIVATE_NEST_RULE];assert selected
    machine=json.loads(pin(artifact(args.compiled)).read_bytes());assert machine['namespace']==source['namespace']and machine['complete_COFF_equal']
    code=next(u for u in machine['units']if u['role']=='record-codec-instance-Lambda-Code');bank=next(u for u in machine['units']if u['role']=='record-codec-instance-Lambda-failure-roots')
    for unit in(code,bank):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for g in records:pin(g['class_file'])
    for path in(__file__,I.__file__,F.__file__,F.H.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    text,inverse=fixture(code['imports'],records);asm=out/'controlled-fixture.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled-fixture.obj';dllpath=out/'controlled-fixture.dll'
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:
            result=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        assert result.returncode==0,(name,(out/(name+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    exports=['test_'+n for n in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result','events','allocations','target_argv')]
    exports+=['boom_m'+str(m['id'])for g in selected for m in g['methods']]
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(bank['object']))]+['/EXPORT:'+n for n in exports],'link')
    dll=ctypes.WinDLL(str(dllpath));globals_={n:U64.in_dll(dll,'test_'+n)for n in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result')}
    event_array=(U64*1024).in_dll(dll,'test_events');target_argv=(U64*16).in_dll(dll,'test_target_argv');cases=[];cohorts=[]
    def reset():
        for n in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure'):globals_[n].value=0
        globals_['result'].value=0x123456789ABCDEF0
        for i in range(16):target_argv[i]=0
    def context():return I.Context(0,0x1122,0x3344,3,0,0x5566778899)
    def invoke(uid,ctx,argv):
        fn=getattr(dll,'boom_m'+str(uid));fn.restype=U64;fn.argtypes=[ctypes.POINTER(I.Context),ctypes.POINTER(U64)]
        return fn(ctypes.byref(ctx)if ctx is not None else None,argv)
    def events():
        n=globals_['count'].value;assert n<=256
        return[tuple(event_array[4*i+j]for j in range(4))for i in range(n)]
    for g in selected:
        cp=g['contract']['constant'];n=len(g['contract']['captures']);ctor,factory,sam=[m['id']for m in g['methods']];target=g['contract']['implementation_member']['method']
        def good(name,condition):assert condition,(cp,name);cases.append(dict(CP=cp,case=name))
        values=[U64(0xA000+i)for i in range(n)];captured=[ctypes.addressof(v)for v in values];dynamic_objects=[U64(0xB000+i)for i in range(len(g['contract']['sam_arguments']))]
        # SAM parameter contents are opaque references to these distinct cells.
        dynamic=[ctypes.addressof(v)for v in dynamic_objects];argv=(U64*n)(*captured)
        reset();ctx=context();closure=invoke(factory,ctx,argv);factory_events=events()
        good('capture_order_and_reference_prefix',closure!=0 and list((U64*n).from_address(closure))==captured and ctx.kind==ctx.pending==0 and ctx.depth==3)
        second=invoke(factory,ctx,argv);good('fresh_factory_allocation',second and second!=closure)
        sam_args=(U64*(1+len(dynamic)))(closure,*dynamic);reset();ctx=context();result=invoke(sam,ctx,sam_args);sam_events=events()
        good('private_original_entry_and_all_arguments',result==globals_['result'].value and list(target_argv)[:n+len(dynamic)]==captured+dynamic and sum(e[0]==target for e in sam_events)==1 and ctx.kind==ctx.pending==0 and ctx.depth==3)
        good('no_owner_initialization_on_private_SAM',not any(e[0]==I.HELPERS['class_ensure32']for e in sam_events))
        for index in range(n):
            changed=captured.copy();changed[index]=0;reset();ctx=context();value=invoke(factory,ctx,(U64*n)(*changed))
            good('nullable_capture_'+str(index),value and list((U64*n).from_address(value))==changed and ctx.kind==ctx.pending==0)
            reset();ctx=context();result=invoke(sam,ctx,(U64*(1+len(dynamic)))(value,*dynamic));actual=events()
            good('null_receiver_or_forwarded_argument_'+str(index),(result==0 and ctx.kind==4 and not any(e[0]==target for e in actual))if index==0 else(result==globals_['result'].value and list(target_argv)[:n+len(dynamic)]==changed+dynamic and ctx.kind==ctx.pending==0))
        reset();ctx=context();closure=invoke(factory,ctx,argv);sam_args=(U64*(1+len(dynamic)))(closure,*dynamic)
        for uid,args_ in((factory,argv),(sam,sam_args),(ctor,(U64*(n+1))(closure,*captured))):
            for kind,pending in((7,0),(0,1),(0,1<<40),(9,1<<40)):
                reset();ctx=context();ctx.kind=kind;ctx.pending=pending;before=bytes(ctx)
                good('incoming_Context_'+str((uid,kind,pending)),invoke(uid,ctx,args_)==0 and bytes(ctx)==before and not events())
            reset();good('null_Context_'+str(uid),invoke(uid,None,args_)==0 and not events())
            reset();ctx=context();ctx.depth=128;value=invoke(uid,ctx,args_)
            good('depth_limit_'+str(uid),value==0 and ctx.kind==10 and ctx.depth==128 and not events())
        for name,uid,args_,want in(('factory_argv',factory,None,7),('SAM_argv',sam,None,7),('SAM_receiver',sam,(U64*1)(0),4)):
            reset();ctx=context();good(name,invoke(uid,ctx,args_)==0 and ctx.kind==want and ctx.depth==3)
        for role,uid,args_,sample in(('factory',factory,argv,factory_events),('SAM',sam,sam_args,sam_events)):
            for index in[i+1 for i,e in enumerate(sample)if e[0]not in(I.HELPERS['heap_contains'],I.HELPERS['trace_leave'])]:
                for kind,pending in((17,0),(0,1<<40),(17,1<<40)):
                    for cleanup_error in(0,1):
                        reset();ctx=context();globals_['fail_event'].value=index;globals_['fail_kind'].value=kind;globals_['fail_pending'].value=pending;globals_['cleanup_failure'].value=cleanup_error
                        result=invoke(uid,ctx,args_);tail=events()[index:]
                        good('first_failure_'+str((role,index,kind,pending,cleanup_error)),result==0 and ctx.kind==kind and ctx.pending==pending and ctx.pc==0xABCDEF and ctx.method==0x12345678 and ctx.depth==3 and ctx.aux==0x5566778899 and all(e[0]==I.HELPERS['trace_leave']for e in tail))
            reset();ctx=context();globals_['cleanup_failure'].value=1
            good('clean_call_cleanup_failure_'+role,invoke(uid,ctx,args_)==0 and ctx.kind==77 and ctx.pending==99 and ctx.depth==3)
        cohorts.append(dict(CP=cp,reference_captures=n,target=target,factory_events=factory_events,SAM_events=sam_events))
    for ref in inputs:pin(ref)
    receipt=dict(verified=True,cases=cases,cohorts=cohorts,actual_compiler_object=code['object'],actual_root_object=bank['object'],fixture=artifact(asm),DLL=artifact(dllpath),fixture_source_inverse=inverse,
        inputs=inputs,inputs_before_after_equal=True,original_Java_callees_executed=False,real_heap_or_GC_executed=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,native_cases=len(cases),private_sites=len(cohorts),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
