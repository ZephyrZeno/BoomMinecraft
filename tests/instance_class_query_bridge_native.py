"""Run the new Class.isInstance ABI bridge with an explicit service peer."""
from pathlib import Path
import argparse,ctypes,importlib.util,json,subprocess
ROOT=Path(__file__).resolve().parents[1];TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
spec=importlib.util.spec_from_file_location('class_query_bridge_test_API',ROOT/'scripts/normal-lambda-instance-cohort-assembly.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
U64=ctypes.c_uint64
class Context(ctypes.Structure):_fields_=[('kind',ctypes.c_uint32),('pc',ctypes.c_uint32),('method',ctypes.c_uint32),('depth',ctypes.c_uint32),('pending',U64),('plan',U64)]


def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);bridge=out/'bridge.asm';bridge.write_text(F.native_bridge(),encoding='ascii')
    peer=out/'controlled-service.asm';peer.write_text('''option casemap:none
.data
PUBLIC boom_runtime_type_map
boom_runtime_type_map QWORD 0123456h
PUBLIC test_calls
test_calls QWORD 0
PUBLIC test_context
test_context QWORD 0
PUBLIC test_argv
test_argv QWORD 0
PUBLIC test_map
test_map QWORD 0
PUBLIC test_kind
test_kind QWORD 0
.code
PUBLIC boom_class_is_instance
boom_class_is_instance PROC
 inc QWORD PTR [test_calls]
 mov QWORD PTR [test_context],rcx
 mov QWORD PTR [test_argv],rdx
 mov QWORD PTR [test_map],r8
 mov r10,QWORD PTR [test_kind]
 mov DWORD PTR [rcx],r10d
 mov eax,1
 ret
boom_class_is_instance ENDP
END
''',encoding='ascii');commands=[]
    def command(argv,name):
        log=out/(name+'.log')
        with log.open('xb')as stream:result=subprocess.run(argv,cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=45)
        commands.append(dict(argv=argv,exit_code=result.returncode,log=F.A.artifact(log)));assert result.returncode==0,'Inspect '+str(log)
    for path in(bridge,peer):command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(path.with_suffix('.obj')),str(path)],'assemble-'+path.stem)
    dllpath=out/'bridge-test.dll';exports=[F.NATIVE_LABEL,'boom_runtime_type_map','test_calls','test_context','test_argv','test_map','test_kind']
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(bridge.with_suffix('.obj')),str(peer.with_suffix('.obj'))]+['/EXPORT:'+name for name in exports],'link')
    dll=ctypes.WinDLL(str(dllpath));fn=getattr(dll,F.NATIVE_LABEL);fn.restype=U64;fn.argtypes=[ctypes.POINTER(Context),ctypes.POINTER(U64)];state={n:U64.in_dll(dll,'test_'+n)for n in('calls','context','argv','map','kind')};argv=(U64*2)(0x1111,0x2222);cases=[]
    def reset():
        for value in state.values():value.value=0
    def context():return Context(0,123,456,7,0,0xAABBCCDD)
    reset();ctx=context();before=bytes(ctx);assert fn(ctypes.byref(ctx),argv)==1 and bytes(ctx)==before and state['calls'].value==1 and state['context'].value==ctypes.addressof(ctx)and state['argv'].value==ctypes.addressof(argv)and state['map'].value==ctypes.addressof(U64.in_dll(dll,'boom_runtime_type_map'));cases.append('exact Context argv and runtime map ABI')
    for kind in(4,7,13,14,15,20,45057):
        reset();ctx=context();ctx.kind=kind;before=bytes(ctx);assert fn(ctypes.byref(ctx),argv)==0 and bytes(ctx)==before and state['calls'].value==0;cases.append('incoming kind '+str(kind))
    for pending in(1,0x80000000,0x123456789abcdef0):
        reset();ctx=context();ctx.pending=pending;before=bytes(ctx);assert fn(ctypes.byref(ctx),argv)==0 and bytes(ctx)==before and state['calls'].value==0;cases.append('incoming pending '+str(pending))
    reset();assert fn(None,argv)==0 and state['calls'].value==0;cases.append('null Context')
    for kind in(4,7,20):
        reset();ctx=context();state['kind'].value=kind;assert fn(ctypes.byref(ctx),argv)==1 and ctx.kind==kind and(ctx.pc,ctx.method,ctx.depth,ctx.pending,ctx.plan)==(123,456,7,0,0xAABBCCDD);cases.append('service error '+str(kind))
    inputs=[F.A.artifact(p)for p in(__file__,F.__file__,ROOT/'native/runtime/runtime_types.asm',ROOT/'src/compiler/numeric.rs',bridge,peer,bridge.with_suffix('.obj'),peer.with_suffix('.obj'),dllpath,TOOL/'ml64.exe',TOOL/'link.exe')]
    for ref in inputs:F.A.checked(ref)
    proof=dict(verified=True,cases=cases,commands=commands,inputs=inputs,inputs_before_after_equal=True,actual_bridge_machine_executed=True,Class_query_service_controlled_peer=True,original_game_executed=False,full_game_ready=False);path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),receipt=F.A.artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
