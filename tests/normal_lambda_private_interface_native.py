"""Run the emitted private-interface compiler object with controlled ASM peers.

Heap/type/trace services and original Java callees are explicit test doubles.
These tests check actual native capture, marshal, return and first-failure
control flow. They do not establish original Java, real GC or game acceptance.
"""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT=Path(__file__).resolve().parents[1]
TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
U64=ctypes.c_uint64
HELPERS={name:0x10000001+i for i,name in enumerate(('trace_enter','trace_leave','class_ensure32','object_new','object_check','heap_contains','runtime_cast','field_address'))}


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def fixture(imports,record):
    target=record['contract']['implementation_member']['method'];object_ctor=record['object_constructor']['method']
    data=['option casemap:none','.data','ALIGN 16'];parts=[]
    for name in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result'):
        data+=['PUBLIC test_'+name,'test_'+name+' QWORD 0']
    data+=['PUBLIC test_events','test_events QWORD 1024 DUP(0)','PUBLIC test_allocations','test_allocations QWORD 512 DUP(0)',
        'PUBLIC test_target_argv','test_target_argv QWORD 16 DUP(0)']
    for name in imports:
        if name.startswith('boom_lambda_failure_root'):continue
        match=re.fullmatch(r'boom_m(\d+)',name)
        if match:
            uid=int(match[1]);assert uid in(target,object_ctor),('Unexpected original callee',name)
            code=' mov r10,rcx\n mov r8,QWORD PTR [rdx]\n mov r9,QWORD PTR [rdx+8]\n'
            if uid==target:
                for i in range(len(record['contract']['implementation_arguments'])):
                    code+=f' mov rax,QWORD PTR [rdx+{8*i}]\n mov QWORD PTR [test_target_argv+{8*i}],rax\n'
                code+=' mov rax,QWORD PTR [test_result]\n'
            else:code+=' xor eax,eax\n'
            code+=f' mov r11d,{uid}\n jmp test_record_return\n'
            parts.append('PUBLIC '+name+'\n'+name+' PROC\n'+code+name+' ENDP\n');continue
        key=name.removeprefix('boom_')
        if key in HELPERS:
            if key=='trace_enter':code=' mov r10,r9\n mov r8d,DWORD PTR [r8]\n xor r9d,r9d\n xor eax,eax\n'
            elif key=='trace_leave':code=' mov r10,r8\n mov r8d,DWORD PTR [r10+12]\n xor r9d,r9d\n xor eax,eax\n'
            elif key=='class_ensure32':code=' mov r10,rdx\n mov r8,rcx\n xor r9d,r9d\n xor eax,eax\n'
            elif key=='object_new':code=' mov r10,r8\n mov r8,rdx\n xor r9d,r9d\n mov rax,QWORD PTR [test_alloc_index]\n shl rax,6\n lea rdx,test_allocations\n add rax,rdx\n inc QWORD PTR [test_alloc_index]\n'
            elif key=='object_check':code=' mov r10,r8\n mov r8,rcx\n mov r9,rdx\n mov rax,rcx\n'
            elif key=='heap_contains':code=' xor r10d,r10d\n mov r8,rdx\n xor r9d,r9d\n mov eax,1\n'
            elif key=='runtime_cast':code=' mov r10,r9\n mov r9,r8\n mov r8,rcx\n mov rax,rcx\n'
            else:code=' mov r10,r9\n xor r8d,r8d\n xor r9d,r9d\n xor eax,eax\n'
            code+=f' mov r11d,{HELPERS[key]}\n jmp test_record_return\n'
            parts.append('PUBLIC '+name+'\n'+name+' PROC\n'+code+name+' ENDP\n');continue
        if name=='boom_heap_ptr':data+=['PUBLIC '+name,name+' QWORD OFFSET test_allocations'];continue
        match=re.fullmatch(r'boom_(?:trace_method|class|layout|t)(\d+)',name)
        if match:data+=['ALIGN 8','PUBLIC '+name,name+' QWORD '+match[1]+',0,0,0,0,0,0,0'];continue
        if name in('boom_trace_pool','boom_runtime_type_map'):data+=['ALIGN 8','PUBLIC '+name,name+' QWORD 8 DUP(0)'];continue
        raise ValueError('Unexpected fixture import '+name)
    recorder='''test_record_return PROC
 movq xmm0,rax
 mov rcx,QWORD PTR [test_count]
 mov rdx,rcx
 shl rdx,5
 lea rax,test_events
 add rdx,rax
 mov QWORD PTR [rdx],r11
 mov QWORD PTR [rdx+8],r8
 mov QWORD PTR [rdx+16],r9
 movq rax,xmm0
 mov QWORD PTR [rdx+24],rax
 inc rcx
 mov QWORD PTR [test_count],rcx
 test r10,r10
 jz test_record_done
 cmp rcx,QWORD PTR [test_fail_event]
 jne test_record_cleanup
 mov eax,DWORD PTR [test_fail_kind]
 mov DWORD PTR [r10],eax
 mov rax,QWORD PTR [test_fail_pending]
 mov QWORD PTR [r10+16],rax
 mov DWORD PTR [r10+4],00ABCDEFh
 mov DWORD PTR [r10+8],012345678h
test_record_cleanup:
 cmp r11d,'''+str(HELPERS['trace_leave'])+'''
 jne test_record_done
 cmp QWORD PTR [test_cleanup_failure],0
 je test_record_done
 mov DWORD PTR [r10],77
 mov QWORD PTR [r10+16],99
 mov DWORD PTR [r10+4],55
 mov DWORD PTR [r10+8],66
test_record_done:
 movq rax,xmm0
 ret
test_record_return ENDP
'''
    return '\n'.join(data)+'\n.code\n'+''.join(parts)+recorder+'END\n'


class Context(ctypes.Structure):
    _fields_=[('kind',ctypes.c_uint32),('pc',ctypes.c_uint32),('method',ctypes.c_uint32),('depth',ctypes.c_uint32),('pending',U64),('aux',U64)]


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions']
    assert len(records)==1 and records[0]['contract']['captures']==['Lcom/mojang/serialization/Codec;','Ljava/lang/String;']
    g=records[0];pin(g['class_file']);machine=json.loads(pin(artifact(args.compiled)).read_bytes());assert machine['namespace']==source['namespace']and machine['complete_COFF_equal']
    code=next(u for u in machine['units']if u['role']=='private-interface-Lambda-Code');bank=next(u for u in machine['units']if u['role']=='private-interface-Lambda-failure-roots')
    for unit in(code,bank):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for path in(__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'controlled-fixture.asm';asm.write_text(fixture(code['imports'],g),encoding='ascii');obj=out/'controlled-fixture.obj';dllpath=out/'controlled-fixture.dll'
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:result=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45)
        assert result.returncode==0,(name,(out/(name+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    exports=['test_'+name for name in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result','events','allocations','target_argv')]
    exports+=['boom_m'+str(m['id'])for m in g['methods']]
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(bank['object']))]+['/EXPORT:'+n for n in exports],'link')
    dll=ctypes.WinDLL(str(dllpath));globals_={n:U64.in_dll(dll,'test_'+n)for n in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure','result')}
    event_array=(U64*1024).in_dll(dll,'test_events');target_argv=(U64*16).in_dll(dll,'test_target_argv');cases=[]
    def reset():
        for name in('count','fail_event','fail_kind','fail_pending','alloc_index','cleanup_failure'):globals_[name].value=0
        globals_['result'].value=0x123456789ABCDEF0
        for i in range(16):target_argv[i]=0
    def context():return Context(0,0x1122,0x3344,3,0,0x5566778899)
    def invoke(uid,ctx,argv):
        function=getattr(dll,'boom_m'+str(uid));function.restype=U64;function.argtypes=[ctypes.POINTER(Context),ctypes.POINTER(U64)]
        return function(ctypes.byref(ctx)if ctx is not None else None,argv)
    def events():
        count=globals_['count'].value;assert count<=256
        return[tuple(event_array[4*i+j]for j in range(4))for i in range(count)]
    def good(name,condition):assert condition,name;cases.append(name)
    ctor,factory,sam=[m['id']for m in g['methods']];target=g['contract']['implementation_member']['method']
    left,right=U64(11),U64(22);args2=(U64*2)(ctypes.addressof(left),ctypes.addressof(right))
    reset();ctx=context();closure=invoke(factory,ctx,args2);factory_events=events()
    good('factory_native_reference_capture',closure!=0 and list((U64*2).from_address(closure))==list(args2)and ctx.kind==ctx.pending==0 and ctx.depth==3)
    second=invoke(factory,ctx,args2);good('fresh_per_factory_allocation',second!=0 and second!=closure and ctx.kind==ctx.pending==0)
    reset();ctx=context();result=invoke(sam,ctx,(U64*1)(closure));sam_events=events()
    good('SAM_private_normal_entry',result==globals_['result'].value and list(target_argv)[:2]==list(args2)and sum(e[0]==target for e in sam_events)==1 and ctx.kind==ctx.pending==0 and ctx.depth==3)
    good('SAM_does_not_initialize_owner',not any(e[0]==HELPERS['class_ensure32']for e in sam_events))
    for captured in((0,args2[1]),(args2[0],0),(0,0)):
        reset();ctx=context();value=invoke(factory,ctx,(U64*2)(*captured))
        good('nullable_capture_'+str(captured),value!=0 and list((U64*2).from_address(value))==list(captured)and ctx.kind==ctx.pending==0)
        reset();ctx=context();result=invoke(sam,ctx,(U64*1)(value))
        good('null_receiver_order_'+str(captured),result==0 and ctx.kind==4 and not any(e[0]==target for e in events())if captured[0]==0 else result==globals_['result'].value and list(target_argv)[:2]==list(captured)and ctx.kind==ctx.pending==0)
    # Restore a live closure for all following SAM error paths.
    reset();ctx=context();closure=invoke(factory,ctx,args2)
    for uid,argv in((factory,args2),(sam,(U64*1)(closure)),(ctor,(U64*3)(closure,*args2))):
        for kind,pending in((7,0),(0,1),(0,1<<40),(9,1<<40)):
            reset();ctx=context();ctx.kind=kind;ctx.pending=pending;before=bytes(ctx)
            good('incoming_Context_'+str((uid,kind,pending)),invoke(uid,ctx,argv)==0 and bytes(ctx)==before and not events())
        reset();good('null_Context_'+str(uid),invoke(uid,None,argv)==0 and not events())
        reset();ctx=context();ctx.depth=128;value=invoke(uid,ctx,argv)
        good('depth_limit_'+str(uid),value==0 and ctx.kind==10 and ctx.depth==128 and not events())
    for name,uid,argv,want in(('factory_argv',factory,None,7),('SAM_argv',sam,None,7),('SAM_receiver',sam,(U64*1)(0),4)):
        reset();ctx=context();good(name,invoke(uid,ctx,argv)==0 and ctx.kind==want and ctx.depth==3)
    for role,uid,argv,sample in(('factory',factory,args2,factory_events),('SAM',sam,(U64*1)(closure),sam_events)):
        eligible=[i+1 for i,e in enumerate(sample)if e[0]not in(HELPERS['heap_contains'],HELPERS['trace_leave'])]
        for index in eligible:
            for kind,pending in((17,0),(0,1<<40),(17,1<<40)):
                for cleanup_error in(0,1):
                    reset();ctx=context();globals_['fail_event'].value=index;globals_['fail_kind'].value=kind;globals_['fail_pending'].value=pending;globals_['cleanup_failure'].value=cleanup_error
                    result=invoke(uid,ctx,argv);actual=events();tail=actual[index:]
                    good('first_failure_'+str((role,index,kind,pending,cleanup_error)),result==0 and ctx.kind==kind and ctx.pending==pending and ctx.pc==0xABCDEF and ctx.method==0x12345678 and ctx.depth==3 and ctx.aux==0x5566778899 and all(e[0]==HELPERS['trace_leave']for e in tail))
        reset();ctx=context();globals_['cleanup_failure'].value=1
        good('clean_call_cleanup_failure_'+role,invoke(uid,ctx,argv)==0 and ctx.kind==77 and ctx.pending==99 and ctx.depth==3)
    for ref in inputs:pin(ref)
    receipt=dict(verified=True,cases=cases,controlled_original_target=target,actual_compiler_object=code['object'],actual_root_object=bank['object'],fixture=artifact(asm),DLL=artifact(dllpath),
        factory_events=factory_events,SAM_events=sam_events,inputs=inputs,inputs_before_after_equal=True,
        original_Java_callees_executed=False,real_heap_or_GC_executed=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,native_cases=len(cases),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
