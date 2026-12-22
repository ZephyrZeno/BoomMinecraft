"""Execute actual record adapters with controlled normal Java and heap peers."""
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


def peers(imports,plans):
    fields={f['field_id']:f['mapping']['rows'][0]['offset']for p in plans for f in p['components']}
    methods={p['reference_targets'][p['name']]['method']:p['name']for p in plans};ids={n:i+1 for i,n in enumerate(imports)}
    names=['count','fail_event','fail_kind','fail_pending','method_count','concat_result','instanceof','heap_ok','object_ok','concat_args']
    text='option casemap:none\n.data\n'+''.join(f'PUBLIC test_{n}\ntest_{n} QWORD 0\n'for n in names)
    text+='PUBLIC test_events\ntest_events QWORD 2048 DUP(0)\nPUBLIC test_results\ntest_results QWORD 64 DUP(0)\nPUBLIC test_captured\ntest_captured QWORD 64 DUP(0)\n'
    functions=[]
    for name in imports:
        if name=='boom_heap_ptr':text+='PUBLIC boom_heap_ptr\nboom_heap_ptr QWORD 1\n'
        elif name.startswith('boom_layout'):
            text+=f'PUBLIC {name}\n{name} DWORD 04F424A43h,2\n QWORD 16\n DWORD 2,2\n'
        elif name.startswith('boom_class')and name[len('boom_class'):].isdigit():text+=f'PUBLIC {name}\n{name} QWORD {name[len("boom_class"):]}\n'
        elif name in('boom_runtime_type_map',)or(name.startswith('boom_t')and name[len('boom_t'):].isdigit()):text+=f'PUBLIC {name}\n{name} QWORD 0\n'
        else:functions.append(name)
    text+='''.code
test_event PROC
 mov r10,QWORD PTR [test_count]
 mov r11,r10
 shl r11,5
 lea rax,test_events
 add r11,rax
 mov QWORD PTR [r11],r9
 mov QWORD PTR [r11+8],rdx
 mov QWORD PTR [r11+16],r8
 inc r10
 mov QWORD PTR [test_count],r10
 cmp r10,QWORD PTR [test_fail_event]
 jne test_event_ok
 test rcx,rcx
 jz test_event_failed
 mov eax,DWORD PTR [test_fail_kind]
 mov DWORD PTR [rcx],eax
 mov DWORD PTR [rcx+4],0ABCDEFh
 mov DWORD PTR [rcx+8],012345678h
 mov rax,QWORD PTR [test_fail_pending]
 mov QWORD PTR [rcx+16],rax
test_event_failed:
 mov eax,1
 ret
test_event_ok:
 xor eax,eax
 ret
test_event ENDP
'''
    for name in functions:
        prefix='';result='';ident=ids[name]
        if name=='boom_class_ensure32':prefix=' mov r10,rcx\n mov rcx,rdx\n mov rdx,QWORD PTR [r10]\n xor r8d,r8d\n';result=' xor eax,eax\n'
        elif name=='boom_heap_contains':prefix=' xor ecx,ecx\n xor r8d,r8d\n';result=' mov rax,QWORD PTR [test_heap_ok]\n'
        elif name=='boom_object_check':prefix=' mov rdx,rcx\n mov rcx,r8\n xor r8d,r8d\n';result=' mov rax,QWORD PTR [rsp+40]\n cmp QWORD PTR [test_object_ok],0\n jne '+name+'_done\n xor eax,eax\n'
        elif name=='boom_runtime_instanceof':prefix=' mov rdx,rcx\n mov rcx,r9\n xor r8d,r8d\n';result=' mov rax,QWORD PTR [test_instanceof]\n'
        elif name.startswith('boom_field_map'):
            fid=int(name[len('boom_field_map'):]);assert fid in fields
            prefix=' mov r10,rcx\n mov rcx,rdx\n mov rdx,r10\n xor r8d,r8d\n';result=f' mov rax,QWORD PTR [rsp+40]\n add rax,{fields[fid]}\n'
        elif name.startswith('boom_m')and name[6:].isdigit():
            mid=int(name[6:]);assert mid in methods
            prefix=' mov r10,rdx\n mov rdx,QWORD PTR [r10]\n'+(' mov r8,QWORD PTR [r10+8]\n'if methods[mid]=='equals'else' xor r8d,r8d\n')
            result=' mov r10,QWORD PTR [test_method_count]\n lea r11,test_results\n mov rax,QWORD PTR [r11+r10*8]\n inc r10\n mov QWORD PTR [test_method_count],r10\n'
        elif name=='boom_java_concat':
            prefix=' mov QWORD PTR [test_concat_args],rdx\n mov r10,rdx\n mov rdx,QWORD PTR [r10]\n mov r8,QWORD PTR [r10+8]\n mov QWORD PTR [test_captured],rdx\n mov QWORD PTR [test_captured+8],r8\n'
            result=' mov rax,QWORD PTR [test_concat_result]\n'
        else:raise AssertionError('Unimplemented controlled peer: '+name)
        text+=f'''PUBLIC {name}
{name} PROC FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
'''+prefix+f''' mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov QWORD PTR [rsp+48],r8
 mov r9d,{ident}
 call test_event
 test eax,eax
 jnz {name}_failed
'''+result+f''' jmp {name}_done
{name}_failed:
 xor eax,eax
{name}_done:
 add rsp,72
 ret
{name} ENDP
'''
    return text+'END\n',ids,names


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());plans=json.loads(pin(source['contracts']).read_bytes())['contracts']
    machine=json.loads(pin(artifact(args.compiled)).read_bytes());assert machine['verified']and machine['source']==artifact(args.source)
    labels={p['binding_label']for p in plans}
    assert len(labels)==len(plans) and labels==set(source['exports'])
    code,=[u for u in machine['units']if set(u['exports'])==labels]
    assert code['assembly']['digest']==source['assembly']['digest'] and code['complete_COFF_equal']
    for key in('assembly','object','canonical_assembly','canonical_object'):pin(code[key])
    for path in(__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    text,ids,names=peers(code['imports'],plans);asm=out/'controlled.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled.obj';dllpath=out/'controlled.dll'
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:result=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode==0,(name,(out/(name+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    exports=[p['binding_label']for p in plans]+['test_'+n for n in names]+['test_events','test_results','test_captured']
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object']))]+['/EXPORT:'+n for n in exports],'link')
    dll=T.WinDLL(str(dllpath));g={n:U64.in_dll(dll,'test_'+n)for n in names};events=(U64*2048).in_dll(dll,'test_events');results=(U64*64).in_dll(dll,'test_results');captured=(U64*64).in_dll(dll,'test_captured');cases=[];samples=[]
    def reset():
        for n in names:g[n].value=0
        for n in('heap_ok','object_ok','instanceof'):g[n].value=1
        g['concat_result'].value=0xABCDEF0123456789
        for i in range(64):results[i]=1;captured[i]=0
    def context():return Context(0,0x11223344,0x55667788,3,0,0x123456789ABCDEF0)
    def call(p,ctx,argv):
        f=getattr(dll,p['binding_label']);f.restype=U64;f.argtypes=[T.POINTER(Context),T.POINTER(U64)]
        return f(T.byref(ctx)if ctx is not None else None,argv)
    def log():
        assert g['count'].value<=512
        return[tuple(events[4*i+j]for j in range(3))for i in range(g['count'].value)]
    def good(p,name,condition):assert condition,(p['name'],name,log());cases.append(dict(operation=p['name'],case=name))
    # Two adjacent words with independent padding catch accidental 64-bit
    # comparisons of a 32-bit component. The high bit tests signed int data.
    mixed=plans[0]['components'][1]['descriptor']=='I'
    assert all(len(p['components'])==2 and p['components'][0]['mapping']['reference']
               and (p['components'][1]['descriptor']=='I' if mixed else p['components'][1]['mapping']['reference'])
               for p in plans)
    first=(U64*2)(0x1111,0xABCDEF0180000001 if mixed else 0x2222)
    second=(U64*2)(0x3333,0x7654321080000001 if mixed else 0x4444)
    for p in plans:
        name=p['name'];argv=(U64*2)(T.addressof(first),T.addressof(second));target='boom_m'+str(p['reference_targets'][name]['method']);reset();ctx=context()
        if name=='hashCode':results[0]=0xDEADBEEF7FFFFFFF;results[1]=0xDEADBEEF80000000
        if name=='toString':results[0]=0xAAAA;results[1]=0xBBBB
        result=call(p,ctx,argv);sample=log();calls=[e for e in sample if e[0]==ids[target]]
        good(p,'normal_Context',ctx.kind==ctx.pending==0 and ctx.depth==3 and ctx.aux==0x123456789ABCDEF0)
        if mixed and name=='equals':
            good(p,'int_ignores_padding_before_reference',result==1 and [(e[1],e[2])for e in calls]==[(0x1111,0x3333)])
            reset();ctx=context();second[1]^=1
            different=call(p,ctx,argv);second[1]^=1
            ref_map='boom_field_map'+str(p['components'][0]['field_id'])
            good(p,'int_mismatch_short_circuits',different==0 and ctx.kind==ctx.pending==0
                 and g['method_count'].value==0 and not any(e[0]==ids[ref_map] for e in log()))
        elif mixed and name=='hashCode':
            good(p,'int_hash_without_boxing',result==((0x7FFFFFFF*31+0x80000001)&0xFFFFFFFF)
                 and [e[1]for e in calls]==[0x1111])
        elif mixed and name=='toString':
            good(p,'int_passed_directly_to_concat',result==g['concat_result'].value
                 and [e[1]for e in calls]==[0x1111] and list(captured)[:2]==[0xAAAA,0x80000001])
        elif name=='equals':good(p,'reverse_components_and_preserved_other',result==1 and[(e[1],e[2])for e in calls]==[(0x2222,0x4444),(0x1111,0x3333)])
        elif name=='hashCode':good(p,'ordered_int32_overflow',result==((0x7FFFFFFF*31+0x80000000)&0xFFFFFFFF)and[e[1]for e in calls]==[0x1111,0x2222])
        else:good(p,'ordered_conversion_and_concat',result==g['concat_result'].value and[e[1]for e in calls]==[0x1111,0x2222]and list(captured)[:2]==[0xAAAA,0xBBBB])
        for kind,pending in((7,0),(0,1),(0,1<<40),(9,1<<40)):
            reset();ctx=context();ctx.kind=kind;ctx.pending=pending;before=bytes(ctx)
            good(p,'incoming_'+str((kind,pending)),call(p,ctx,argv)==0 and bytes(ctx)==before and not log())
        reset();good(p,'null_Context',call(p,None,argv)==0 and not log())
        reset();ctx=context();good(p,'null_argv',call(p,ctx,None)==0 and ctx.kind==7 and not log())
        for index,event in enumerate(sample,1):
            if event[0]==ids['boom_heap_contains']:continue
            for kind,pending in((17,0),(0,1<<40),(17,1<<40)):
                reset();ctx=context();g['fail_event'].value=index;g['fail_kind'].value=kind;g['fail_pending'].value=pending
                result=call(p,ctx,argv)
                good(p,'first_failure_'+str((index,kind,pending)),result==0 and len(log())==index and(ctx.kind,ctx.pending,ctx.pc,ctx.method,ctx.depth,ctx.aux)==(kind,pending,0xABCDEF,0x12345678,3,0x123456789ABCDEF0))
        if name=='equals':
            for a,b in((T.addressof(first),T.addressof(first)),(0,0)):
                reset();ctx=context();good(p,'same_reference_'+str(a==0),call(p,ctx,(U64*2)(a,b))==1 and ctx.kind==ctx.pending==0 and g['method_count'].value==0)
            reset();ctx=context();good(p,'other_null',call(p,ctx,(U64*2)(T.addressof(first),0))==0 and ctx.kind==0 and g['method_count'].value==0)
            reset();ctx=context();g['instanceof'].value=0;good(p,'other_wrong_type',call(p,ctx,argv)==0 and ctx.kind==0 and g['method_count'].value==0)
            reset();ctx=context();results[0]=0;good(p,'last_component_short_circuit',call(p,ctx,argv)==0 and g['method_count'].value==1)
            reset();ctx=context();good(p,'null_primary_matching_other',call(p,ctx,(U64*2)(0,T.addressof(second)))==0 and ctx.kind==4)
        else:
            reset();ctx=context();good(p,'null_primary',call(p,ctx,(U64*2)(0,0))==0 and ctx.kind==4 and g['method_count'].value==0)
        samples.append(dict(operation=name,success_events=sample))
    for ref in inputs:pin(ref)
    value=dict(verified=True,cases=cases,samples=samples,actual_object=code['object'],fixture=artifact(asm),DLL=artifact(dllpath),inputs=inputs,inputs_before_after_equal=True,
        original_Java_reference_methods_executed=False,real_heap_or_GC_executed=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
