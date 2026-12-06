"""Actual static reference/int/float ASM with controlled execution peers."""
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


N=load('static_cohort_native_peers',ROOT/'tests/normal_lambda_captured_nest_native.py')
I=N.I
F=load('static_cohort_native_source',ROOT/'scripts/normal-lambda-static-cohort-source.py')
U64=I.U64
artifact=I.artifact


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions']
    include_all=getattr(args,'all_sites',False)
    selected=records if include_all else[g for g in records if g['contract']['rule']in(F.SHARED_RULE,F.E.RULE)]
    assert selected if include_all else len(selected)==6
    machine=json.loads(pin(artifact(args.compiled)).read_bytes());assert machine['namespace']==source['namespace']and machine['complete_COFF_equal']
    code,=[u for u in machine['units']if u['role'].endswith('Lambda-Code')]
    bank,=[u for u in machine['units']if u['role'].endswith('Lambda-failure-roots')]
    for unit in(code,bank):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for g in records:pin(g['class_file'])
    for path in(__file__,N.__file__,I.__file__,N.F.__file__,N.F.H.__file__,F.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    text,inverse=N.fixture(code['imports'],records);asm=out/'controlled-fixture.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled-fixture.obj';dllpath=out/'controlled-fixture.dll'
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:result=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        assert result.returncode==0,(name,(out/(name+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    names=['test_'+n for n in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result','events','allocations','target_argv')]
    names+=['boom_m'+str(m['id'])for g in selected for m in g['methods']]
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(bank['object']))]+['/EXPORT:'+n for n in names],'link')
    dll=ctypes.WinDLL(str(dllpath));globals_={n:U64.in_dll(dll,'test_'+n)for n in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result')}
    event_array=(U64*1024).in_dll(dll,'test_events');target_argv=(U64*16).in_dll(dll,'test_target_argv');allocations=(U64*512).in_dll(dll,'test_allocations');cases=[];cohorts=[]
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
        p=g['contract'];cp=p['constant'];n=len(p['captures']);ctor,factory,sam=[m['id']for m in g['methods']];target=p['implementation_member']['method'];fields=g['layout']['fields']
        def good(name,condition):assert condition,(cp,name);cases.append(dict(CP=cp,case=name))
        refs=[U64(0xA000+i)for i in range(n)];dynamic_objects=[U64(0xB000+i)for i in range(len(p['sam_arguments']))];dynamic=[ctypes.addressof(v)for v in dynamic_objects]
        float_bits=(0,0x80000000,0x3F800000,0xBF800000,0x7F800000,0xFF800000,0x7FC01234,0x7FA00001,1,0x007FFFFF,0x00800000,0x7F7FFFFF)
        patterns=float_bits if 'F'in p['captures']else(0,0xFFFFFFFF,0x7FFFFFFF,0x80000000,1,0x12345678)
        assert all(F.C.reference(t)or t in('I','F')for t in p['captures'])
        def arguments(bits):
            return[(0xDEADBEEF00000000|bits)if t=='I'else
                (0xBAADF00D00000000|float_bits[(float_bits.index(bits)+i)%len(float_bits)])if t=='F'else ctypes.addressof(refs[i])
                for i,t in enumerate(p['captures'])]
        for bits in patterns:
            captured=arguments(bits);argv=(U64*n)(*captured)if n else None;reset();ctypes.memset(ctypes.addressof(allocations),0xCC,ctypes.sizeof(allocations));ctx=context();closure=invoke(factory,ctx,argv);factory_events=events()
            expected=[v&0xFFFFFFFF if t in('I','F')else v for t,v in zip(p['captures'],captured)]
            good('factory_'+hex(bits),closure and ctx.kind==ctx.pending==0 and ctx.depth==3)
            for f,value in zip(fields,expected):good('field_'+str((bits,f['index'])),int.from_bytes(ctypes.string_at(closure+f['offset'],f['storage_bytes']),'little')==value)
            good('payload_tail_canary_'+hex(bits),ctypes.string_at(closure+g['layout']['payload_bytes'],64-g['layout']['payload_bytes'])==bytes([0xCC])*(64-g['layout']['payload_bytes']))
            sam_args=(U64*(1+len(dynamic)))(closure,*dynamic);reset();ctx=context();result=invoke(sam,ctx,sam_args);sam_events=events()
            good('target_arguments_'+hex(bits),result==globals_['result'].value and list(target_argv)[:n+len(dynamic)]==expected+dynamic and sum(e[0]==target for e in sam_events)==1 and ctx.kind==ctx.pending==0 and ctx.depth==3)
        # Keep a valid closure and samples for all following boundary injections.
        captured=arguments(patterns[-1]);argv=(U64*n)(*captured)if n else None;reset();ctx=context();closure=invoke(factory,ctx,argv);factory_events=events();sam_args=(U64*(1+len(dynamic)))(closure,*dynamic)
        reset();ctx=context();invoke(sam,ctx,sam_args);sam_events=events()
        if dynamic:
            reset();ctx=context();result=invoke(sam,ctx,(U64*(1+len(dynamic)))(closure,*([0]*len(dynamic))))
            good('nullable_reference_SAM',result==globals_['result'].value and list(target_argv)[n:n+len(dynamic)]==[0]*len(dynamic)and ctx.kind==ctx.pending==0)
        for uid,args_ in((factory,argv),(sam,sam_args),(ctor,(U64*(n+1))(closure,*captured))):
            for kind,pending in((7,0),(0,1),(0,1<<40),(9,1<<40)):
                reset();ctx=context();ctx.kind=kind;ctx.pending=pending;before=bytes(ctx)
                good('incoming_'+str((uid,kind,pending)),invoke(uid,ctx,args_)==0 and bytes(ctx)==before and not events())
            reset();good('null_Context_'+str(uid),invoke(uid,None,args_)==0 and not events())
            reset();ctx=context();ctx.depth=128;result=invoke(uid,ctx,args_)
            good('depth_limit_'+str(uid),result==0 and ctx.kind==10 and ctx.depth==128 and not events())
        for role,uid,args_,sample in(('factory',factory,argv,factory_events),('SAM',sam,sam_args,sam_events)):
            for index in[i+1 for i,e in enumerate(sample)if e[0]not in(I.HELPERS['heap_contains'],I.HELPERS['trace_leave'])]:
                for kind,pending in((17,0),(0,1<<40),(17,1<<40)):
                    for cleanup_error in(0,1):
                        reset();ctx=context();globals_['fail_event'].value=index;globals_['fail_kind'].value=kind;globals_['fail_pending'].value=pending;globals_['cleanup_failure'].value=cleanup_error
                        result=invoke(uid,ctx,args_);tail=events()[index:]
                        good('first_failure_'+str((role,index,kind,pending,cleanup_error)),result==0 and ctx.kind==kind and ctx.pending==pending and ctx.pc==0xABCDEF and ctx.method==0x12345678 and ctx.depth==3 and ctx.aux==0x5566778899 and all(e[0]==I.HELPERS['trace_leave']for e in tail))
        cohorts.append(dict(CP=cp,fields=fields,factory_events=factory_events,SAM_events=sam_events))
    for ref in inputs:pin(ref)
    value=dict(verified=True,cases=cases,cohorts=cohorts,actual_compiler_object=code['object'],actual_root_object=bank['object'],fixture=artifact(asm),DLL=artifact(dllpath),fixture_source_inverse=inverse,
        inputs=inputs,inputs_before_after_equal=True,original_Java_callees_executed=False,real_heap_or_GC_executed=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,native_cases=len(cases),feature_sites=len(cohorts),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--all-sites',action='store_true')
    run(parser.parse_args())
