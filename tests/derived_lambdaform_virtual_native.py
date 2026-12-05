"""Execute actual DMH virtual-entry ASM with controlled ASM callback peers.

This checks bytecode argument flow, int width, Context and initialization.
The peers do not execute original MethodHandles, allocate a managed heap or GC.
"""
import argparse
import ctypes as T
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
L=load('virtual_native_controlled_peers',ROOT/'tests/derived_lambdaform_leaf_native.py')
H=load('virtual_native_source_projection',ROOT/'scripts/normal-lambda-initializer-source.py')
F=load('virtual_native_original_program',ROOT/'scripts/derived-lambdaform-virtual-source.py')
U64,Context,artifact,TOOL=L.U64,L.Context,L.artifact,L.TOOL

def peers(imports,slots):
    count=F.entry_arity(slots[0]['methods'][0]['descriptor'])
    assert all(F.entry_arity(slot['methods'][0]['descriptor'])==count for slot in slots)
    controls=['member','virtual_result','key_kind','key_return']+['arg'+str(i)for i in range(count)]
    capture=' mov eax,DWORD PTR [r8+16]\n mov QWORD PTR [test_key_kind],rax\n mov eax,DWORD PTR [r8+28]\n mov QWORD PTR [test_key_return],rax\n'
    capture+=''.join(f' mov r10,QWORD PTR [rdx+{8*i}]\n mov QWORD PTR [test_arg{i}],r10\n'for i in range(count))+' xor r8d,r8d\n'
    projected,inverse=H.project(L.peers,[
    ("'boom_java_class_load','boom_exception_materialize']","'boom_java_class_load','boom_exception_materialize','boom_m45855','boom_mhn_intrinsic_signature_invoke']"),
    ("'bad_cast_type','unexpected']","'bad_cast_type','unexpected',"+','.join(repr(n)for n in controls)+']'),
    ("'boom_exception_materialize':' xor edx,edx\\n xor r8d,r8d\\n'}[name]",
     "'boom_m45855':' mov rdx,QWORD PTR [rdx]\\n xor r8d,r8d\\n',\n            'boom_mhn_intrinsic_signature_invoke':"+repr(capture)+",\n            'boom_exception_materialize':' xor edx,edx\\n xor r8d,r8d\\n'}[name]"),
    ("elif name=='boom_java_class_load':result=f' mov rax,QWORD PTR [test_mirror]\\n jmp {name}_done\\n'",
     "elif name=='boom_m45855':result=f' mov rax,QWORD PTR [test_member]\\n jmp {name}_done\\n'\n        elif name=='boom_mhn_intrinsic_signature_invoke':result=f' mov rax,QWORD PTR [test_virtual_result]\\n jmp {name}_done\\n'\n        elif name=='boom_java_class_load':result=f' mov rax,QWORD PTR [test_mirror]\\n jmp {name}_done\\n'")],{})
    text,ids,names=projected(imports,slots)
    return text,ids,names,inverse


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref,ref['path']
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    nsref=artifact(args.namespace);ns=json.loads(pin(nsref).read_bytes());mref=artifact(args.compiled);machine=json.loads(pin(mref).read_bytes());assert machine['verified']and machine['namespace']==nsref and machine['complete_COFF_equal']
    code,support=machine['units']
    for unit in(code,support):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for path in(__file__,L.__file__,H.__file__,F.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    raw=F.C.I.Source(pin(ns['class_file']).read_bytes());shape=F.entry_shape(raw.methods[0]['descriptor'],list(F.C.I.stream(raw.code(raw.methods[0])['bytes'])));count=shape['argument_count']
    imports=sorted(set(code['imports']+support['imports'])-set(code['exports']+support['exports']));text,ids,names,peer_inverse=peers(imports,ns['slots']);out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'controlled.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled.obj';dllpath=out/'controlled.dll';commands=[]
    exports=code['exports']+support['exports']+['test_'+n for n in names]+['test_events']
    for label,argv in [('assemble',[str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)]),('link',[str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(support['object']))]+['/EXPORT:'+n for n in exports])]:
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0))
    dll=T.WinDLL(str(dllpath));g={n:U64.in_dll(dll,'test_'+n)for n in names};events=(U64*4096).in_dll(dll,'test_events');cases=[]
    values=[(U64*8)(*range(i,i+8))for i in range(1,count+4)];member,data,mirror=values[-3:];argv=(U64*count)(*(T.addressof(v)for v in values[:count]))
    def ctx():return Context(0,0x1234,0x5678,3,0,0xABCDEF0123456789)
    def reset(cold=False):
        for n in names:g[n].value=0
        for n,value in(('classdata',data),('mirror',mirror),('member',member)):g[n].value=T.addressof(value)
        for slot in ns['slots']:
            desc=(U64*8).in_dll(dll,'boom_class'+str(slot['type_id']));T.c_uint32.from_address(T.addressof(desc)+8).value=0 if cold else 2;U64.in_dll(dll,'boom_s'+str(slot['type_id'])+'_0').value=0
    def log():return[tuple(events[4*i+j]for j in range(3))for i in range(g['count'].value)]
    def call(name,context,arguments=argv):
        f=getattr(dll,name);f.restype=U64;f.argtypes=[T.POINTER(Context),T.POINTER(U64)];return f(T.byref(context)if context is not None else None,arguments)
    def good(name,case,value):assert value and g['unexpected'].value==0,(name,case,log());cases.append(dict(method=name,case=case))
    for slot in ns['slots']:
        cid=slot['type_id'];entry='boom_m'+str(slot['methods'][0]['id']);init='boom_m'+str(slot['methods'][1]['id']);root=U64.in_dll(dll,'boom_s'+str(cid)+'_0')
        for suffix in('','_body'):
            name=entry+suffix
            for bits in(0,1,0xffffffff,0x7fffffff,0x80000000,0xfedcba9880000001):
                reset();context=ctx();g['virtual_result'].value=bits;result=call(name,context)
                good(name,'int_bits_'+str(bits),result==bits&0xffffffff and context.kind==context.pending==0 and context.depth==3 and
                    [g['arg'+str(i)].value for i in range(count)]==list(argv)[1:]+[T.addressof(member)]and g['key_kind'].value==1 and g['key_return'].value==109940 and
                    next(e[1]for e in log()if e[0]==ids['boom_m45855'])==argv[0])
            for field,value in(('kind',23),('pending',0x123456789ABC)):
                reset();context=ctx();setattr(context,field,value);before=bytes(context);good(name,'incoming_'+field,call(name,context)==0 and bytes(context)==before and not log())
            reset();good(name,'null_Context',call(name,None)==0 and not log())
            reset();context=ctx();good(name,'null_argv',call(name,context,None)==0 and context.kind==7 and context.depth==3)
            reset();context=ctx();context.depth=128;good(name,'stack_limit',call(name,context)==0 and context.kind==10 and context.depth==128)
            reset();context=ctx();g['bad_cast_type'].value=4939;good(name,'original_cast_PC',call(name,context)==0 and(context.kind,context.pc,context.method,context.depth)==(11,shape['cast_PC'],slot['methods'][0]['id'],3)and not any(e[0]==ids['boom_mhn_intrinsic_signature_invoke']for e in log()))
            for helper in('boom_trace_enter','boom_m45855','boom_runtime_cast','boom_mhn_intrinsic_signature_invoke'):
                for pending in(False,True):
                    reset();context=ctx();g['fail_id'].value=ids[helper];g['fail_kind'].value=0 if pending else 20;g['fail_pending'].value=0xCAFE1234 if pending else 0;g['cleanup_kind'].value=7;g['cleanup_pending'].value=0xDEAD
                    result=call(name,context);good(name,helper+('_pending'if pending else'_kind'),result==0 and context.kind==(0 if pending else 20)and context.pending==(0xCAFE1234 if pending else 0)and context.depth==3 and context.aux==0x314159)
        reset(cold=True);context=ctx();g['virtual_result'].value=0x80000001;good(entry,'cold_ClassData_then_virtual',call(entry,context)==0x80000001 and root.value==T.addressof(data)and context.kind==context.pending==0 and context.depth==3)
        for suffix in('','_body'):
            reset();context=ctx();good(init+suffix,'real_ClassData_initializer',call(init+suffix,context)==0 and root.value==T.addressof(data)and context.kind==context.pending==0 and context.depth==3)
    for ref in inputs:pin(ref)
    result=dict(verified=True,namespace=nsref,machine=mref,case_count=len(cases),cases=cases,commands=commands,controlled_peer_assembly=artifact(asm),image=artifact(dllpath),peer_Source_inverse=peer_inverse,inputs=inputs,inputs_before_after_equal=True,actual_generated_Code_executed=True,controlled_ASM_callbacks=True,original_MethodHandle_or_managed_heap_or_GC_executed=False,full_game_ready=False);path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),verification=artifact(path))),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
