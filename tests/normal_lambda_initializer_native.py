"""Execute emitted initializer methods against controlled ASM ABI fixtures.

The fixture deliberately supplies mock heap/type/trace services and mock Java
callees. It verifies native argument, operand-stack, return and Context control
flow; it does not execute original implementations or establish game/GC/type
compatibility. The actual compiler object and root-bank object are linked intact.
"""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import re
import subprocess
import traceback

ROOT=Path(__file__).resolve().parents[1]
TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
HELPERS=dict(trace_enter=0x10000001,trace_leave=0x10000002,class_ensure32=0x10000003,
    object_new=0x10000004,object_check=0x10000005,heap_contains=0x10000006,runtime_cast=0x10000007)
U64=ctypes.c_uint64


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def fixture(imports,records):
    scalar={m['method']:kind for g in records if 'scalar_adapter'in g['contract']for kind,m in
        [('unbox',g['contract']['scalar_adapter']['unbox']),('box',g['contract']['scalar_adapter']['box'])]if m is not None}
    unsigned=next((g['contract']['implementation_member']['method'] for g in records
                   if g['contract']['constant']==1489 and g['contract']['implementation']['reference_kind']==6), None)
    constructors={g['contract']['implementation_member']['method']for g in records if g['contract']['implementation']['reference_kind']==8}
    integers={g['contract']['implementation_member']['method']: g['contract'] for g in records
              if 'constructor_unbox' in g['contract']}
    scalar.update({p['constructor_unbox']['member']['method']: 'unbox' for p in integers.values()})
    data=['option casemap:none','.data','ALIGN 16']
    if integers:
        data+=['PUBLIC test_integer_args','test_integer_args QWORD 16 DUP(0)']
    for name in ('count','fail_event','fail_kind','fail_pending','alloc_index'):
        data +=['PUBLIC test_'+name,'test_'+name+' QWORD 0']
    data +=['PUBLIC test_ctor_rax','test_ctor_rax QWORD 0123456789ABCDEFh','PUBLIC test_box','test_box QWORD 0',
        'PUBLIC test_events','test_events QWORD 256 DUP(0)','PUBLIC test_allocations','test_allocations QWORD 512 DUP(0)']
    parts=[]
    for name in imports:
        if name.startswith('boom_lambda_failure_root'):continue
        if re.fullmatch(r'boom_m\d+',name):
            uid=int(name[6:]);code=' mov r10,rcx\n mov r8,QWORD PTR [rdx]\n mov r9,QWORD PTR [rdx+8]\n'
            if uid in integers:
                for i in range(1+len(integers[uid]['implementation_arguments'])):
                    code+=f' mov rax,QWORD PTR [rdx+{8*i}]\n mov QWORD PTR [test_integer_args+{8*i}],rax\n'
            if uid in constructors:code+=' mov rax,QWORD PTR [test_ctor_rax]\n'
            elif scalar.get(uid)=='unbox':code+=' mov rax,QWORD PTR [r8]\n'
            elif scalar.get(uid)=='box':code+=' mov QWORD PTR [test_box],r8\n lea rax,test_box\n'
            elif uid==unsigned:code+=' mov rax,r8\n and eax,255\n'
            else:code+=' mov rax,r8\n'
            code+=' mov r11d,'+str(uid)+'\n jmp test_record_return\n'
            parts.append('PUBLIC '+name+'\n'+name+' PROC\n'+code+name+' ENDP\n');continue
        key=name.removeprefix('boom_')
        if key in HELPERS:
            if key=='trace_enter':code=' mov r10,r9\n mov r8d,DWORD PTR [r8]\n xor r9d,r9d\n xor eax,eax\n'
            elif key=='trace_leave':code=' mov r10,r8\n mov r8d,DWORD PTR [r10+12]\n xor r9d,r9d\n xor eax,eax\n'
            elif key=='class_ensure32':code=' mov r10,rdx\n mov r8,rcx\n xor r9d,r9d\n xor eax,eax\n'
            elif key=='object_new':code=' mov r10,r8\n mov r8,rdx\n xor r9d,r9d\n mov rax,QWORD PTR [test_alloc_index]\n shl rax,4\n lea rdx,test_allocations\n add rax,rdx\n inc QWORD PTR [test_alloc_index]\n'
            elif key=='object_check':code=' mov r10,r8\n mov r8,rcx\n mov r9,rdx\n mov rax,rcx\n'
            elif key=='heap_contains':code=' xor r10d,r10d\n mov r8,rdx\n xor r9d,r9d\n mov eax,1\n'
            else:code=' mov r10,r9\n mov r9,r8\n mov r8,rcx\n mov rax,rcx\n'
            code+=' mov r11d,'+str(HELPERS[key])+'\n jmp test_record_return\n'
            parts.append('PUBLIC '+name+'\n'+name+' PROC\n'+code+name+' ENDP\n');continue
        if name=='boom_heap_ptr':data +=['PUBLIC '+name,name+' QWORD OFFSET test_allocations'];continue
        match=re.fullmatch(r'boom_(?:trace_method|class|layout|t)(\d+)',name)
        if match:data +=['ALIGN 8','PUBLIC '+name,name+' QWORD '+match[1]+',0,0,0,0,0,0,0'];continue
        if name in ('boom_trace_pool','boom_runtime_type_map'):data +=['ALIGN 8','PUBLIC '+name,name+' QWORD 8 DUP(0)'];continue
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
 cmp rcx,QWORD PTR [test_fail_event]
 jne test_record_done
 test r10,r10
 jz test_record_done
 mov eax,DWORD PTR [test_fail_kind]
 mov DWORD PTR [r10],eax
 mov rax,QWORD PTR [test_fail_pending]
 mov QWORD PTR [r10+16],rax
 mov DWORD PTR [r10+4],00ABCDEFh
 mov DWORD PTR [r10+8],012345678h
test_record_done:
 movq rax,xmm0
 ret
test_record_return ENDP
'''
    return '\n'.join(data)+'\n.code\n'+''.join(parts)+recorder+'END\n'


def run(args):
    inputs=[]
    def pin(ref):
        path=Path(ref['path']);actual=artifact(path)
        assert all(actual['digest'].get(k)==v for k,v in ref['digest'].items()if k in ('size','sha256'))
        if actual not in inputs:inputs.append(actual)
        return path
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions']
    machine=json.loads(pin(artifact(args.compiled)).read_bytes());assert machine['namespace']==source['namespace']and machine['complete_COFF_equal']
    code=next(u for u in machine['units']if u['role']=='initializer-Lambda-Code');bank=next(u for u in machine['units']if u['role']=='initializer-Lambda-failure-roots')
    for unit in (code,bank):
        for key in ('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for g in records:pin(g['class_file'])
    pin(artifact(__file__));pin(artifact(TOOL/'ml64.exe'));pin(artifact(TOOL/'link.exe'))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'controlled-fixture.asm';asm.write_text(fixture(code['imports'],records),encoding='ascii')
    obj=out/'controlled-fixture.obj';dllpath=out/'controlled-fixture.dll'
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:result=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45)
        assert result.returncode==0,(name,(out/(name+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    exports=['test_'+name for name in ('count','fail_event','fail_kind','fail_pending','alloc_index','ctor_rax','box','events','allocations')]
    exports +=['boom_m'+str(m['id'])for g in records for m in g['methods']]
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(bank['object']))]+['/EXPORT:'+n for n in exports],'link')
    dll=ctypes.WinDLL(str(dllpath));globals_={name:U64.in_dll(dll,'test_'+name)for name in ('count','fail_event','fail_kind','fail_pending','alloc_index','ctor_rax','box')}
    event_array=(U64*256).in_dll(dll,'test_events');cases=[];active_case=None
    def reset():
        for name in ('count','fail_event','fail_kind','fail_pending','alloc_index'):globals_[name].value=0
    class Context(ctypes.Structure):_fields_=[('kind',ctypes.c_uint32),('pc',ctypes.c_uint32),('method',ctypes.c_uint32),('depth',ctypes.c_uint32),('pending',U64),('aux',U64)]
    def context():return Context(0,0x1122,0x3344,3,0,0x5566778899)
    def invoke(uid,ctx,argv):
        function=getattr(dll,'boom_m'+str(uid));function.restype=U64;function.argtypes=[ctypes.POINTER(Context),ctypes.POINTER(U64)]
        return function(ctypes.byref(ctx),argv)
    def events():
        count=globals_['count'].value;assert count<=64
        return [tuple(event_array[4*i+j]for j in range(4))for i in range(count)]
    def good(name,condition):
        nonlocal active_case
        active_case=name;assert condition,name;cases.append(name)
    argument=U64(65);argument_ptr=ctypes.addressof(argument);closures={};samples={};factory_samples={}
    try:
        for g in records:
            cp=g['contract']['constant'];reset();ctx=context();factory=next(m['id']for m in g['methods']if m['name']=='$capture')
            result=invoke(factory,ctx,None);good('factory_'+str(cp),result!=0 and ctx.kind==ctx.pending==0 and ctx.depth==3);closures[cp]=result;factory_samples[cp]=events()
            second=invoke(factory,ctx,None)
            good('fresh_native_factory_allocation_'+str(cp),second!=0 and second!=result and ctx.kind==ctx.pending==0 and ctx.depth==3)
            reset();ctx=context();argv=(U64*2)(result,argument_ptr);mid=g['methods'][2]['id'];value=invoke(mid,ctx,argv);sample=events();samples[cp]=sample
            good('SAM_'+str(cp),value!=0 and ctx.kind==ctx.pending==0 and ctx.depth==3)
            target=g['contract']['implementation_member']['method'];calls=[row for row in sample if row[0]==target]
            good('original_target_argv_'+str(cp),len(calls)==1 and(calls[0][2]==argument_ptr if g['contract']['implementation']['reference_kind']==8 else
                calls[0][1]==65 if cp in (1489,1664)else calls[0][1]==argument_ptr))
            if cp in (1446,1453):good('allocated_reference_not_void_ctor_RAX_'+str(cp),value==calls[0][1]and value!=globals_['ctor_rax'].value)
        scalar=next(g for g in records if g['contract']['constant']==1489)
        for n in (-128,-1,0,1,127):
            reset();ctx=context();argument.value=n&((1<<64)-1);value=invoke(scalar['methods'][2]['id'],ctx,(U64*2)(closures[1489],argument_ptr))
            good('Byte_unbox_unsigned_Integer_box_'+str(n),value==ctypes.addressof(globals_['box'])and globals_['box'].value==(n&255)and ctx.kind==ctx.pending==0 and ctx.depth==3)
        argument.value=65
        integer=next(g for g in records if g['contract']['constant']==1664)
        for n in (0,-1,-(1<<31),(1<<31)-1,0x100000041):
            reset();ctx=context();argument.value=n&((1<<64)-1);invoke(integer['methods'][2]['id'],ctx,(U64*2)(closures[1664],argument_ptr))
            calls=[row for row in events()if row[0]==integer['contract']['implementation_member']['method']]
            expected=ctypes.c_int32(n&0xffffffff).value&((1<<64)-1)
            good('Integer_unbox_normal_int_width_'+str(n),len(calls)==1 and calls[0][1]==expected and ctx.kind==ctx.pending==0 and ctx.depth==3)
        argument.value=65
        for g in records:
            cp=g['contract']['constant'];mid=g['methods'][2]['id']
            for member in g['methods']:
                argv=None if member['name']=='$capture'else(U64*2)(closures[cp],argument_ptr)
                for pending in (1,1<<32):
                    reset();ctx=context();ctx.pending=pending;before=bytes(ctx);value=invoke(member['id'],ctx,argv)
                    good('unentered_pending_'+str(cp)+'_'+member['name']+'_'+str(pending),value==0 and bytes(ctx)==before and not events())
        for cp in (1446,1453,1489,1664,1582,1532,1407):
            g=next(g for g in records if g['contract']['constant']==cp);mid=g['methods'][2]['id']
            for number,row in enumerate(samples[cp],1):
                if row[0]in (HELPERS['trace_leave'],HELPERS['heap_contains']):continue
                for kind,pending in ((9,0),(0,1<<32)):
                    reset();ctx=context();globals_['fail_event'].value=number;globals_['fail_kind'].value=kind;globals_['fail_pending'].value=pending
                    value=invoke(mid,ctx,(U64*2)(closures[cp],argument_ptr));actual=events()
                    name='helper_Context_'+str(cp)+'_'+str(number)+'_'+str(kind)
                    good(name,value==0 and(ctx.kind,ctx.pending,ctx.pc,ctx.method,ctx.depth,ctx.aux)==(kind,pending,0xabcdef,0x12345678,3,0x5566778899)and
                        len(actual)==number+1 and actual[-1][0]==HELPERS['trace_leave'])
            if cp in (1489,1664,1582,1532):
                reset();ctx=context();value=invoke(mid,ctx,(U64*2)(closures[cp],0));actual=events()
                good('null_instance_receiver_'+str(cp),value==0 and ctx.kind==4 and ctx.pending==0 and ctx.depth==3 and
                    not any(row[0]==g['contract']['implementation_member']['method']for row in actual))
        g=records[0];factory=next(m['id']for m in g['methods']if m['name']=='$capture')
        for number,row in enumerate(factory_samples[g['contract']['constant']],1):
            if row[0]in (HELPERS['trace_leave'],HELPERS['heap_contains']):continue
            for kind,pending in ((9,0),(0,1<<32)):
                reset();ctx=context();globals_['fail_event'].value=number;globals_['fail_kind'].value=kind;globals_['fail_pending'].value=pending
                value=invoke(factory,ctx,None);actual=events()
                good('factory_helper_Context_'+str(number)+'_'+str(kind),value==0 and
                    (ctx.kind,ctx.pending,ctx.pc,ctx.method,ctx.depth,ctx.aux)==(kind,pending,0xabcdef,0x12345678,3,0x5566778899)and
                    actual[number:] and all(row[0]==HELPERS['trace_leave']for row in actual[number:]))
        for ref in inputs:assert artifact(ref['path'])==ref
        receipt=dict(verified=True,passed=len(cases),cases=cases,inputs=inputs,inputs_before_after_equal=True,
            fixture=artifact(asm),fixture_object=artifact(obj),DLL=artifact(dllpath),generated_methods_executed=True,
            controlled_ASM_helpers_and_Java_target_fixtures=True,original_Java_implementations_executed=False,
            real_heap_type_GC_or_game_validation=False,full_game_ready=False)
    except BaseException as error:
        receipt=dict(verified=False,passed=len(cases),cases=cases,failed_case=active_case,error=repr(error),traceback=traceback.format_exc(),
            inputs=inputs,fixture=artifact(asm),DLL=artifact(dllpath),actual_result=value,
            actual_Context=dict(kind=ctx.kind,pc=ctx.pc,method=ctx.method,depth=ctx.depth,pending=ctx.pending,aux=ctx.aux),actual_events=events(),
            controlled_ASM_helpers_and_Java_target_fixtures=True,full_game_ready=False)
        (out/'verification.json').write_text(json.dumps(receipt,indent=2),encoding='utf8');raise
    (out/'verification.json').write_text(json.dumps(receipt,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,passed=len(cases),controlled_fixture_only=True)),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--source',type=Path,required=True);parser.add_argument('--compiled',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
