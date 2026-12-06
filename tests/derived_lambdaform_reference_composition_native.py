"""Execute emitted composition ASM against controlled ASM services.

This checks reference flow, both failure boundaries and ClassData ordering.
The fixture does not execute original MethodHandles, a managed heap or GC.
"""
from pathlib import Path
import argparse,ctypes as T,importlib.util,json,subprocess
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
L=load('composition_native_common',ROOT/'tests/derived_lambdaform_leaf_native.py')
H=load('composition_native_projection',ROOT/'scripts/normal-lambda-initializer-source.py')
U64,Context,artifact,TOOL=L.U64,L.Context,L.artifact,L.TOOL

def peers(imports,slots):
    controls=['poly_count','poly_fail_at','first_result','second_result','receiver1','receiver2','argument1','argument2','mode','argc','return_type','caller']
    capture=''' inc QWORD PTR [test_poly_count]
 mov r10,QWORD PTR [test_poly_count]
 cmp r10,1
 jne composition_second
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [test_receiver1],rax
 mov rax,QWORD PTR [rdx+8]
 mov QWORD PTR [test_argument1],rax
 jmp composition_signature
composition_second:
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [test_receiver2],rax
 mov rax,QWORD PTR [rdx+8]
 mov QWORD PTR [test_argument2],rax
composition_signature:
 mov eax,DWORD PTR [r8+12]
 mov QWORD PTR [test_mode],rax
 mov eax,DWORD PTR [r8+16]
 mov QWORD PTR [test_argc],rax
 mov eax,DWORD PTR [r8+20]
 mov QWORD PTR [test_return_type],rax
 mov eax,DWORD PTR [r8+24]
 mov QWORD PTR [test_caller],rax
 cmp QWORD PTR [test_poly_fail_at],0
 je composition_record
 xor eax,eax
 cmp r10,QWORD PTR [test_poly_fail_at]
 jne composition_failure_selected
 mov eax,9
composition_failure_selected:
 mov QWORD PTR [test_fail_id],rax
composition_record:
 xor r8d,r8d
'''
    result="elif name=='boom_mhn_invoke_exact_external':result=f' cmp QWORD PTR [test_poly_count],1\\n jne composition_result_second\\n mov rax,QWORD PTR [test_first_result]\\n jmp {name}_done\\ncomposition_result_second:\\n mov rax,QWORD PTR [test_second_result]\\n jmp {name}_done\\n'\n        "
    stub="text+='PUBLIC boom_mhn_invoke_exact_external\\nboom_mhn_invoke_exact_external PROC\\n inc QWORD PTR [test_unexpected]\\n xor eax,eax\\n ret\\nboom_mhn_invoke_exact_external ENDP\\n'"
    projected,inverse=H.project(L.peers,[
        ("'boom_java_class_load','boom_exception_materialize']","'boom_java_class_load','boom_exception_materialize','boom_mhn_invoke_exact_external']"),
        ("'bad_cast_type','unexpected']","'bad_cast_type','unexpected',"+','.join(repr(n)for n in controls)+']'),
        ("'boom_exception_materialize':' xor edx,edx\\n xor r8d,r8d\\n'}[name]","'boom_mhn_invoke_exact_external':"+repr(capture)+",\n            'boom_exception_materialize':' xor edx,edx\\n xor r8d,r8d\\n'}[name]"),
        ("elif name=='boom_java_class_load':result=",result+"elif name=='boom_java_class_load':result="),
        (stub,"text += ''  # The controlled mode2 service is defined above." )],{})
    text,ids,names=projected(imports,slots);assert ids['boom_mhn_invoke_exact_external']==9
    return text,ids,names,inverse

def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref,ref['path']
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    nsref=artifact(args.namespace);ns=json.loads(pin(nsref).read_bytes());mref=artifact(args.compiled);machine=json.loads(pin(mref).read_bytes())
    assert machine['verified']and machine['namespace']==nsref and machine['complete_COFF_equal'];code,support=machine['units']
    for unit in(code,support):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for path in(__file__,L.__file__,H.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    imports=sorted(set(code['imports']+support['imports'])-set(code['exports']+support['exports']))
    text,ids,names,inverse=peers(imports,ns['slots']);out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'controlled.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled.obj';dllpath=out/'controlled.dll'
    exports=code['exports']+support['exports']+['test_'+n for n in names]+['test_events'];commands=[]
    for label,argv in [('assemble',[str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)]),
        ('link',[str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(support['object']))]+['/EXPORT:'+n for n in exports])]:
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0))
    dll=T.WinDLL(str(dllpath));g={n:U64.in_dll(dll,'test_'+n)for n in names};events=(U64*4096).in_dll(dll,'test_events');cases=[]
    receiver=(U64*8)();objects=[(U64*8)(*range(i,i+8))for i in range(1,7)]
    first,second,argument,intermediate,result,data=map(T.addressof,objects);mirror=(U64*16)();argv=(U64*2)(T.addressof(receiver),argument)
    receiver[4]=second;receiver[5]=first
    def context():return Context(0,0x1234,0x5678,3,0,0xABCDEF0123456789)
    def reset(cold=False):
        for n in names:g[n].value=0
        g['classdata'].value=data;g['mirror'].value=T.addressof(mirror);g['first_result'].value=intermediate;g['second_result'].value=result
        for slot in ns['slots']:
            desc=(U64*8).in_dll(dll,'boom_class'+str(slot['type_id']));T.c_uint32.from_address(T.addressof(desc)+8).value=0 if cold else 2
            U64.in_dll(dll,'boom_s'+str(slot['type_id'])+'_0').value=0
    def log():
        assert g['count'].value<1024
        return[tuple(events[4*i+j]for j in range(3))for i in range(g['count'].value)]
    def call(name,ctx,args_=argv):
        fn=getattr(dll,name);fn.restype=U64;fn.argtypes=[T.POINTER(Context),T.POINTER(U64)]
        return fn(T.byref(ctx)if ctx is not None else None,args_)
    def good(name,case,value):
        assert value and not g['unexpected'].value,(name,case,log());cases.append(dict(method=name,case=case))
    for slot in ns['slots']:
        cid=slot['type_id'];entry='boom_m'+str(slot['methods'][0]['id']);init='boom_m'+str(slot['methods'][1]['id']);root=U64.in_dll(dll,'boom_s'+str(cid)+'_0')
        for suffix in('','_body'):
            name=entry+suffix
            for mid,final in((intermediate,result),(0,result),(intermediate,0),(argument,argument)):
                reset();ctx=context();g['first_result'].value=mid;g['second_result'].value=final;before=bytes(receiver);actual=call(name,ctx)
                good(name,'two_reference_calls_'+str(len(cases)),actual==final and ctx.kind==ctx.pending==0 and ctx.depth==3 and bytes(receiver)==before and
                    [g[n].value for n in('poly_count','receiver1','argument1','receiver2','argument2','mode','argc','return_type','caller')]==[2,first,argument,second,mid,2,1,4591,cid])
            for field,value in(('kind',23),('pending',0x123456789ABC)):
                reset();ctx=context();setattr(ctx,field,value);before=bytes(ctx);good(name,'incoming_'+field,call(name,ctx)==0 and bytes(ctx)==before and not log())
            reset();good(name,'null_Context',call(name,None)==0 and not log())
            reset();ctx=context();good(name,'null_argv',call(name,ctx,None)==0 and ctx.kind==7 and ctx.depth==3 and not g['poly_count'].value)
            reset();ctx=context();ctx.depth=128;good(name,'stack_limit',call(name,ctx)==0 and ctx.kind==10 and ctx.depth==128 and not g['poly_count'].value)
            reset();ctx=context();g['bad_cast_type'].value=4876;good(name,'bound_cast_original_PC',call(name,ctx)==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(11,1,slot['methods'][0]['id'],3)and not g['poly_count'].value)
            reset();ctx=context();good(name,'null_bound_object_original_PC',call(name,ctx,(U64*2)(0,argument))==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(7,6,slot['methods'][0]['id'],3)and not g['poly_count'].value)
            for stage in(1,2):
                for pending in(False,True):
                    reset();ctx=context();g['poly_fail_at'].value=stage;g['fail_kind'].value=0 if pending else 20;g['fail_pending'].value=0xCAFE1234 if pending else 0;g['cleanup_kind'].value=7;g['cleanup_pending'].value=0xDEAD
                    actual=call(name,ctx);good(name,'stage_'+str(stage)+('_pending'if pending else'_kind'),actual==0 and g['poly_count'].value==stage and
                        (ctx.kind,ctx.pending,ctx.depth,ctx.pc,ctx.method,ctx.aux)==(0 if pending else 20,0xCAFE1234 if pending else 0,3,0x123456,0x789ABC,0x314159))
            for helper in('boom_trace_enter','boom_runtime_cast','boom_object_check'):
                reset();ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x123456789ABC;g['cleanup_kind'].value=19;g['cleanup_pending'].value=0xEEEE
                good(name,'pending_'+helper,call(name,ctx)==0 and(ctx.kind,ctx.pending,ctx.depth,ctx.pc,ctx.method,ctx.aux)==(0,0x123456789ABC,3,0x123456,0x789ABC,0x314159)and not g['poly_count'].value)
            reset();ctx=context();g['cleanup_kind'].value=19;good(name,'cleanup_failure',call(name,ctx)==0 and ctx.kind==19 and ctx.depth==3)
        reset(True);ctx=context();good(entry,'cold_ClassData_before_both_calls',call(entry,ctx)==result and root.value==data and ctx.kind==ctx.pending==0 and ctx.depth==3 and g['poly_count'].value==2)
        good(entry,'original_ClassData_argument',any(e[0]==ids['boom_m47111']and e[1]==T.addressof(mirror)for e in log()))
        for helper in('boom_java_class_load','boom_m47111'):
            reset(True);ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x12345678
            good(entry,'initializer_pending_'+helper,call(entry,ctx)==0 and root.value==0 and ctx.pending==0x12345678 and ctx.depth==3 and not g['poly_count'].value)
        for suffix in('','_body'):
            reset();ctx=context();good(init+suffix,'actual_ClassData_initializer',call(init+suffix,ctx,None)==0 and root.value==data and ctx.kind==ctx.pending==0 and ctx.depth==3)
    for ref in inputs:pin(ref)
    target=out/'verification.json';target.write_text(json.dumps(dict(verified=True,namespace=nsref,machine=mref,case_count=len(cases),cases=cases,commands=commands,
        controlled_peer_assembly=artifact(asm),controlled_DLL=artifact(dllpath),peer_Source_inverse=inverse,inputs=inputs,inputs_before_after_equal=True,
        actual_generated_Code_executed=True,controlled_ASM_services=True,original_MethodHandles_or_managed_heap_or_GC_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),receipt=artifact(target))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
