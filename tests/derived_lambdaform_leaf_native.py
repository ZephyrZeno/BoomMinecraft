"""Execute source-emitted integer LF Code and ClassData support with ASM peers.

These controlled peers test boundaries, ordering and exact field width. They
do not claim original MethodHandles execution, managed allocation or real GC.
"""
import argparse
import ctypes as T
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
U64=T.c_uint64


class Context(T.Structure):
    _fields_=[('kind',T.c_uint32),('pc',T.c_uint32),('method',T.c_uint32),('depth',T.c_uint32),('pending',U64),('aux',U64)]


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def peers(imports,slots):
    functions=['boom_class_ensure32','boom_trace_enter','boom_trace_leave','boom_runtime_cast','boom_object_check','boom_m47111','boom_java_class_load','boom_exception_materialize']
    ids={name:i+1 for i,name in enumerate(functions)}
    controls=['count','fail_id','fail_kind','fail_pending','fail_status','cleanup_kind','cleanup_pending','classdata','mirror','bad_cast_type','unexpected']
    text='option casemap:none\n.data\n'+''.join(f'PUBLIC test_{n}\ntest_{n} QWORD 0\n'for n in controls)
    text+='PUBLIC test_events\ntest_events QWORD 4096 DUP(0)\n'
    for name in imports:
        if name in functions:continue
        if name=='boom_mhn_invoke_exact_external':continue
        if name=='boom_class4591':text+='PUBLIC boom_class4591\nboom_class4591 DWORD 0434C4153h,2,2,0\n QWORD 0\n DWORD 4591,0\n QWORD 0,0,0,0\n'
        elif name.startswith('boom_t')and name[6:].isdigit():text+=f'PUBLIC {name}\n{name} QWORD {name[6:]}\n'
        elif name.startswith('boom_trace_method'):text+=f'PUBLIC {name}\n{name} QWORD {name[len("boom_trace_method"):]}\n'
        else:text+=f'PUBLIC {name}\n{name} QWORD 16 DUP(0)\n'
    text+='''.code
test_event PROC
 mov r10,QWORD PTR [test_count]
 shl r10,5
 lea r11,test_events
 add r11,r10
 mov QWORD PTR [r11],r9
 mov QWORD PTR [r11+8],rdx
 mov QWORD PTR [r11+16],r8
 inc QWORD PTR [test_count]
 cmp r9,3
 jne test_event_primary
 cmp QWORD PTR [test_cleanup_kind],0
 jne test_event_cleanup
 cmp QWORD PTR [test_cleanup_pending],0
 jne test_event_cleanup
test_event_primary:
 cmp r9,QWORD PTR [test_fail_id]
 jne test_event_good
 test rcx,rcx
 jz test_event_status
 mov eax,DWORD PTR [test_fail_kind]
 mov DWORD PTR [rcx],eax
 mov DWORD PTR [rcx+4],123456h
 mov DWORD PTR [rcx+8],789ABCh
 mov rax,QWORD PTR [test_fail_pending]
 mov QWORD PTR [rcx+16],rax
 mov QWORD PTR [rcx+24],314159h
test_event_status:
 mov eax,DWORD PTR [test_fail_status]
 ret
test_event_cleanup:
 mov eax,DWORD PTR [test_cleanup_kind]
 mov DWORD PTR [rcx],eax
 mov DWORD PTR [rcx+4],98765h
 mov DWORD PTR [rcx+8],43210h
 mov rax,QWORD PTR [test_cleanup_pending]
 mov QWORD PTR [rcx+16],rax
 mov QWORD PTR [rcx+24],271828h
 mov eax,1
 ret
test_event_good:
 xor eax,eax
 ret
test_event ENDP
'''
    for name in functions:
        prefix={
            'boom_class_ensure32':' mov r8,rcx\n mov rcx,rdx\n mov edx,DWORD PTR [r8+24]\n',
            'boom_trace_enter':' mov rcx,r9\n mov rdx,QWORD PTR [r8]\n xor r8d,r8d\n',
            'boom_trace_leave':' mov rcx,r8\n xor edx,edx\n xor r8d,r8d\n',
            'boom_runtime_cast':' mov rdx,rcx\n mov rcx,r9\n mov r8,QWORD PTR [r8]\n',
            'boom_object_check':' mov rdx,rcx\n mov rcx,r8\n xor r8d,r8d\n',
            'boom_m47111':' mov rdx,QWORD PTR [rdx]\n xor r8d,r8d\n',
            'boom_java_class_load':' mov rdx,r8\n xor r8d,r8d\n',
            'boom_exception_materialize':' xor edx,edx\n xor r8d,r8d\n'}[name]
        result=''
        if name=='boom_class_ensure32':
            result=f''' mov r10,QWORD PTR [rsp+48]
 cmp DWORD PTR [r10+8],0
 jne {name}_zero
 mov DWORD PTR [r10+8],1
 mov rax,QWORD PTR [r10+16]
 test rax,rax
 jz {name}_initialized
 mov rcx,QWORD PTR [rsp+32]
 call rax
 test eax,eax
 jnz {name}_done
{name}_initialized:
 mov r10,QWORD PTR [rsp+48]
 mov DWORD PTR [r10+8],2
'''
        elif name=='boom_runtime_cast':
            result=f''' mov rax,QWORD PTR [rsp+40]
 mov r10,QWORD PTR [rsp+48]
 cmp r10,QWORD PTR [test_bad_cast_type]
 jne {name}_done
 mov r10,QWORD PTR [rsp+32]
 mov DWORD PTR [r10],11
 xor eax,eax
 jmp {name}_done
'''
        elif name=='boom_object_check':
            result=f''' mov rax,QWORD PTR [rsp+40]
 test rax,rax
 jnz {name}_done
 mov r10,QWORD PTR [rsp+32]
 mov DWORD PTR [r10],7
 jmp {name}_done
'''
        elif name=='boom_m47111':result=f' mov rax,QWORD PTR [test_classdata]\n jmp {name}_done\n'
        elif name=='boom_java_class_load':result=f' mov rax,QWORD PTR [test_mirror]\n jmp {name}_done\n'
        text+=f'''PUBLIC {name}
{name} PROC FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
'''+prefix+f''' mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov QWORD PTR [rsp+48],r8
 mov r9d,{ids[name]}
 call test_event
 test eax,eax
 jnz {name}_done
'''+result+f'''{name}_zero:
 xor eax,eax
{name}_done:
 add rsp,72
 ret
{name} ENDP
'''
    text+='PUBLIC boom_mhn_invoke_exact_external\nboom_mhn_invoke_exact_external PROC\n inc QWORD PTR [test_unexpected]\n xor eax,eax\n ret\nboom_mhn_invoke_exact_external ENDP\n'
    return text+'END\n',ids,controls


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref,ref['path']
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    nsref=artifact(args.namespace);ns=json.loads(pin(nsref).read_bytes());mref=artifact(args.compiled);machine=json.loads(pin(mref).read_bytes())
    assert machine['verified']and machine['namespace']==nsref and machine['complete_COFF_equal']
    code,support=machine['units'];assert code['role']=='derived-hidden-original-Code-template'+str(ns['slots'][0]['template_index'])
    for unit in(code,support):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for path in(__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    imports=sorted(set(code['imports']+support['imports'])-set(code['exports']+support['exports']))
    text,ids,names=peers(imports,ns['slots']);out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'controlled.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled.obj';dllpath=out/'controlled.dll'
    exports=code['exports']+support['exports']+['test_'+n for n in names]+['test_events']
    def command(argv,label):
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(support['object']))]+['/EXPORT:'+n for n in exports],'link')
    dll=T.WinDLL(str(dllpath));g={n:U64.in_dll(dll,'test_'+n)for n in names};events=(U64*4096).in_dll(dll,'test_events');cases=[]
    receiver=(T.c_ubyte*64)(*([0xA5]*64));data=(U64*8)(*range(8));mirror=(U64*8)(*range(8));argv=(U64*1)(T.addressof(receiver))
    def context():return Context(0,0x1234,0x5678,3,0,0xABCDEF0123456789)
    def reset(initialized=True):
        for n in names:g[n].value=0
        g['classdata'].value=T.addressof(data);g['mirror'].value=T.addressof(mirror)
        for s in ns['slots']:
            desc=(U64*8).in_dll(dll,'boom_class'+str(s['type_id']));T.c_uint32.from_address(T.addressof(desc)+8).value=2 if initialized else 0
            U64.in_dll(dll,'boom_s'+str(s['type_id'])+'_0').value=0
            U64.in_dll(dll,'boom_hidden_failure'+str(s['type_id'])).value=0
    def log():
        assert g['count'].value<1024
        return[tuple(events[4*i+j]for j in range(3))for i in range(g['count'].value)]
    def call(name,ctx,arguments=argv):
        f=getattr(dll,name);f.restype=U64;f.argtypes=[T.POINTER(Context),T.POINTER(U64)]
        return f(T.byref(ctx)if ctx is not None else None,arguments)
    def good(name,case,condition):assert condition and g['unexpected'].value==0,(name,case,log());cases.append(dict(method=name,case=case))
    for s in ns['slots']:
        cid=s['type_id'];get='boom_m'+str(s['methods'][0]['id']);init='boom_m'+str(s['methods'][1]['id']);root=U64.in_dll(dll,'boom_s'+str(cid)+'_0')
        for suffix in('','_body'):
            name=get+suffix
            for value in(0,1,-1,0x7fffffff,-0x80000000,0x12345678):
                reset();ctx=context();T.c_uint32.from_address(T.addressof(receiver)+32).value=value&0xffffffff;before=bytes(receiver);result=call(name,ctx)
                good(name,'four_byte_int_'+str(value),result==value&0xffffffff and bytes(receiver)==before and ctx.kind==ctx.pending==0 and ctx.depth==3)
            for field,value in(('kind',23),('pending',0x123456789ABC)):
                reset();ctx=context();setattr(ctx,field,value);before=bytes(ctx);result=call(name,ctx)
                good(name,'incoming_'+field,result==0 and bytes(ctx)==before and not log())
            reset();good(name,'null_Context',call(name,None)==0 and not log())
            reset();ctx=context();result=call(name,ctx,None);good(name,'null_argv',result==0 and ctx.kind==7 and ctx.depth==3 and not any(x[0]==ids['boom_trace_enter']for x in log()))
            reset();ctx=context();ctx.depth=128;result=call(name,ctx);good(name,'stack_limit',result==0 and ctx.kind==10 and ctx.depth==128 and not any(x[0]==ids['boom_trace_enter']for x in log()))
            reset();ctx=context();g['bad_cast_type'].value=4872;result=call(name,ctx);good(name,'failed_cast_original_PC',result==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(11,1,s['methods'][0]['id'],3))
            reset();ctx=context();result=call(name,ctx,(U64*1)(0));good(name,'null_receiver_original_PC',result==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(7,4,s['methods'][0]['id'],3))
            for helper in('boom_trace_enter','boom_runtime_cast','boom_object_check'):
                reset();ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x123456789ABC;g['cleanup_kind'].value=19;g['cleanup_pending'].value=0xEEEE;result=call(name,ctx)
                good(name,'pending_first_failure_'+helper,result==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth,ctx.pending,ctx.aux)==(0,0x123456,0x789ABC,3,0x123456789ABC,0x314159)and not any(x[0]==ids['boom_exception_materialize']for x in log()))
            reset();ctx=context();g['cleanup_kind'].value=19;result=call(name,ctx);good(name,'cleanup_failure',result==0 and ctx.kind==19 and ctx.depth==3)
        reset(False);ctx=context();result=call(get,ctx);good(get,'normal_entry_runs_actual_clinit',result==0x12345678 and root.value==T.addressof(data)and ctx.kind==ctx.pending==0 and ctx.depth==3)
        calls=log();good(get,'ClassData_real_argument_order',any(x[0]==ids['boom_java_class_load']and x[1]==cid for x in calls)and any(x[0]==ids['boom_m47111']and x[1]==T.addressof(mirror)for x in calls))
        for helper in('boom_java_class_load','boom_m47111'):
            reset(False);ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x12345678;result=call(get,ctx);good(get,'initializer_pending_'+helper,result==0 and root.value==0 and ctx.pending==0x12345678 and ctx.depth==3)
        reset(False);ctx=context();g['bad_cast_type'].value=4925;result=call(get,ctx);good(get,'ClassData_cast_failure_before_store',result==0 and root.value==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(11,5,s['methods'][1]['id'],3))
        for suffix in('','_body'):
            reset();ctx=context();result=call(init+suffix,ctx,None);good(init+suffix,'initializer_no_argv_required',result==0 and root.value==T.addressof(data)and ctx.kind==ctx.pending==0 and ctx.depth==3)
        desc=(U64*8).in_dll(dll,'boom_class'+str(cid));initialize=T.WINFUNCTYPE(T.c_uint32,T.POINTER(Context))(desc[2])
        reset(False);good(init,'private_initializer_null_Context',initialize(None)!=0 and root.value==0 and not log())
        for field,value in(('kind',23),('pending',0x123456789ABC)):
            reset(False);ctx=context();setattr(ctx,field,value);before=bytes(ctx);status=initialize(T.byref(ctx));good(init,'private_initializer_incoming_'+field,status!=0 and bytes(ctx)==before and root.value==0 and not log())
        reset(False);ctx=context();g['fail_id'].value=ids['boom_class_ensure32'];g['fail_status'].value=37;status=initialize(T.byref(ctx));good(init,'Object_initializer_nonzero_status',status==37 and ctx.kind==ctx.pending==0 and root.value==0 and len(log())==1)
    for ref in inputs:pin(ref)
    receipt=dict(verified=True,namespace=nsref,compiled=mref,cases=cases,case_count=len(cases),actual_generated_Code_and_support_executed=True,controlled_ASM_peers=True,original_MethodHandles_Java_executed=False,managed_heap_or_GC_executed=False,full_game_ready=False,inputs=inputs,fixture_assembly=artifact(asm),fixture_object=artifact(obj),fixture_DLL=artifact(dllpath))
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),verification=artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--namespace',type=Path,required=True);p.add_argument('--compiled',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
