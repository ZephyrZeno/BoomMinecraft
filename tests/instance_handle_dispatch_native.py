"""Run actual generated tables/envelopes and the assembly dispatch kernel.

Heap/type services and Java targets are explicit controlled peers. Every real
receiver row is exercised; this proves dispatch wiring, not game completion.
"""
from pathlib import Path
import argparse,ctypes,importlib.util,json,subprocess
ROOT=Path(__file__).resolve().parents[1];TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
spec=importlib.util.spec_from_file_location('handle_native_original_pins',ROOT/'scripts/original-source-delta.py');A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)
U64=ctypes.c_uint64
class Context(ctypes.Structure):_fields_=[('kind',ctypes.c_uint32),('pc',ctypes.c_uint32),('method',ctypes.c_uint32),('depth',ctypes.c_uint32),('pending',U64),('plan',U64)]


def fixture(tables):
    targets=sorted({r['target']for t in tables for r in t['rows']if r['target']is not None}|{t['array_target']for t in tables if t['array_target']is not None});owners=sorted({t['member']['class_id']for t in tables})
    text='option casemap:none\n.data\nALIGN 8\nboom_runtime_type_map QWORD 0\n'
    for name in('receiver','array_kind','allow','target','argv','context','runtime_error','target_error','assignments'):
        text+=f'PUBLIC test_{name}\ntest_{name} QWORD 0\n'
    for cid in owners:text+=f'PUBLIC boom_t{cid}\nboom_t{cid} QWORD 0\n'
    text+='test_row QWORD 0,0\n DWORD 0,0\n.code\n'
    text+='''PUBLIC boom_runtime_row
boom_runtime_row PROC
 test rcx,rcx
 jz test_row_null
 mov r10,QWORD PTR [test_runtime_error]
 test r10,r10
 jnz test_row_error
 mov eax,DWORD PTR [test_receiver]
 mov DWORD PTR [test_row+16],eax
 mov eax,DWORD PTR [test_array_kind]
 mov DWORD PTR [test_row+20],eax
 lea rax,test_row
 ret
test_row_null:
 mov r10d,4
test_row_error:
 mov DWORD PTR [r8],r10d
 xor eax,eax
 ret
boom_runtime_row ENDP
PUBLIC boom_type_assignable
boom_type_assignable PROC
 inc QWORD PTR [test_assignments]
 mov rax,QWORD PTR [test_allow]
 ret
boom_type_assignable ENDP
'''
    for uid in targets:
        text+=f'''PUBLIC boom_m{uid}
boom_m{uid} PROC
 mov QWORD PTR [test_context],rcx
 mov QWORD PTR [test_argv],rdx
 mov QWORD PTR [test_target],{uid}
 mov r10,QWORD PTR [test_target_error]
 mov DWORD PTR [rcx],r10d
 mov rax,0123456789ABCDEF0h
 ret
boom_m{uid} ENDP
'''
    kernel=(ROOT/'native/kernels/batch_virtual_dispatch.inc').read_text(encoding='utf8')
    return text+'PUBLIC boom_batch_virtual_invoke\n'+kernel+'\nEND\n'


def run(args):
    source_ref=A.artifact(args.source);source=json.loads(A.checked(source_ref).read_bytes());machine_ref=A.artifact(args.compiled);machine=json.loads(A.checked(machine_ref).read_bytes());assert source['verified']and machine['verified']and machine['complete_COFF_equal']
    unit,=machine['units'];assert A.checked(unit['assembly']).read_bytes()==A.checked(source['assembly']).read_bytes()
    tables=source['tables'];out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'controlled-peers.asm';asm.write_text(fixture(tables),encoding='ascii');obj=out/'controlled-peers.obj';dllpath=out/'dispatch-test.dll'
    commands=[]
    def command(argv,label):
        log=out/(label+'.log')
        with log.open('xb')as stream:result=subprocess.run(argv,cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=90)
        commands.append(dict(argv=argv,exit_code=result.returncode,log=A.artifact(log)));assert result.returncode==0,'Inspect '+str(log)
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    names=['receiver','array_kind','allow','target','argv','context','runtime_error','target_error','assignments'];lines=['/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:"'+str(dllpath)+'"','"'+str(obj)+'"','"'+str(A.checked(unit['object']))+'"']
    lines+=['/EXPORT:test_'+n for n in names]+['/EXPORT:'+t['invocation']for t in tables]
    rsp=out/'link.rsp';rsp.write_text('\n'.join(lines)+'\n',encoding='utf8');command([str(TOOL/'link.exe'),'@'+str(rsp)],'link')
    dll=ctypes.WinDLL(str(dllpath));state={n:U64.in_dll(dll,'test_'+n)for n in names};cases=[]
    def reset():
        for v in state.values():v.value=0
        state['allow'].value=1
    def context():return Context(0,11,22,3,0,0x11223344)
    argv=(U64*2)(0x1234,0x5678)
    for table in tables:
        fn=getattr(dll,table['invocation']);fn.restype=U64;fn.argtypes=[ctypes.POINTER(Context),ctypes.POINTER(U64)]
        def check(label,condition):assert condition,(table['member']['uid'],label);cases.append(dict(member=table['member']['uid'],case=label))
        for row in table['rows']:
            reset();state['receiver'].value=row['receiver'];ctx=context();value=fn(ctypes.byref(ctx),argv)
            if row['target']is None:check('row_error_'+str(row['receiver']),value==0 and ctx.kind==row['error']and state['target'].value==0)
            else:check('row_target_'+str(row['receiver']),value==0x123456789ABCDEF0 and ctx.kind==0 and state['target'].value==row['target']and state['argv'].value==ctypes.addressof(argv)and state['context'].value==ctypes.addressof(ctx))
            check('caller_Context_preserved_'+str(row['receiver']),(ctx.pc,ctx.method,ctx.depth,ctx.pending,ctx.plan)==(11,22,3,0,0x11223344))
        live=next((r for r in table['rows']if r['target']is not None),None)
        reset();ctx=context();state['receiver'].value=0x7fffffff;check('unknown_receiver',fn(ctypes.byref(ctx),argv)==0 and ctx.kind==13 and state['target'].value==0)
        reset();ctx=context();state['allow'].value=0;check('owner_constraint_rejected',fn(ctypes.byref(ctx),argv)==0 and ctx.kind==13 and state['target'].value==0)
        reset();ctx=context();null=(U64*2)(0,1);check('null_receiver',fn(ctypes.byref(ctx),null)==0 and ctx.kind==4 and state['target'].value==0)
        reset();ctx=context();state['runtime_error'].value=7;check('runtime_type_failure',fn(ctypes.byref(ctx),argv)==0 and ctx.kind==7 and state['target'].value==0)
        reset();ctx=context();state['array_kind'].value=1;value=fn(ctypes.byref(ctx),argv)
        if table['array_target']is None:check('array_error',value==0 and ctx.kind==table['array_error']and state['target'].value==0)
        else:check('array_target',value==0x123456789ABCDEF0 and ctx.kind==0 and state['target'].value==table['array_target'])
        reset();ctx=context();ctx.kind=20;before=bytes(ctx);check('incoming_kind_preserved',fn(ctypes.byref(ctx),argv)==0 and bytes(ctx)==before and state['target'].value==0)
        if live:
            reset();ctx=context();state['receiver'].value=live['receiver'];state['target_error'].value=20;check('target_error_preserved',fn(ctypes.byref(ctx),argv)==0x123456789ABCDEF0 and ctx.kind==20 and ctx.depth==3)
    inputs=[source_ref,machine_ref,A.artifact(__file__),A.artifact(ROOT/'native/kernels/batch_virtual_dispatch.inc'),A.artifact(asm),A.artifact(obj),A.artifact(rsp),A.artifact(dllpath),*[unit[k]for k in('assembly','canonical_assembly','object','canonical_object')],A.artifact(TOOL/'ml64.exe'),A.artifact(TOOL/'link.exe')]
    for ref in inputs:A.checked(ref)
    receipt=dict(verified=True,tables=len(tables),rows=sum(len(t['rows'])for t in tables),cases=cases,actual_generated_COFF_and_dispatch_kernel_executed=True,Java_targets_and_runtime_type_services_controlled_peers=True,original_game_executed=False,inputs=inputs,commands=commands,inputs_before_after_equal=True,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,tables=len(tables),rows=receipt['rows'],cases=len(cases),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
