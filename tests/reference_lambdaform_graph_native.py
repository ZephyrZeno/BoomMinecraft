"""Execute complete emitted reference call graphs against controlled ASM peers.

Every call is logged independently with its receiver, full raw argument vector,
mode, caller and CP. This does not execute original MethodHandles or real GC.
"""
from pathlib import Path
import argparse,ctypes as T,importlib.util,json,subprocess
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
G=load('graph_native_trace',ROOT/'scripts/reference-lambdaform-call-trace-source.py');F=G.F
L=load('graph_native_services',ROOT/'tests/derived_lambdaform_leaf_native.py');U64,Context,TOOL=L.U64,L.Context,L.TOOL

def peers(imports,slots):
    capture=''' inc QWORD PTR [test_poly_count]
 mov r10,QWORD PTR [test_poly_count]
 cmp r10,64
 jbe graph_log_bounded
 inc QWORD PTR [test_unexpected]
 mov r10,64
graph_log_bounded:
 dec r10
 shl r10,9
 lea r11,test_call_rows
 add r11,r10
 mov eax,DWORD PTR [r8+12]
 mov [r11],rax
 mov eax,DWORD PTR [r8+16]
 mov [r11+8],rax
 mov eax,DWORD PTR [r8+20]
 mov [r11+16],rax
 mov eax,DWORD PTR [r8+24]
 mov [r11+24],rax
 mov eax,DWORD PTR [r8+28]
 mov [r11+32],rax
 cmp DWORD PTR [r8+16],31
 jbe graph_log_arguments
 inc QWORD PTR [test_unexpected]
 jmp graph_failure_select
graph_log_arguments:
 xor r9d,r9d
graph_log_argument:
 mov rax,[rdx+r9*8]
 mov [r11+r9*8+64],rax
 inc r9d
 cmp r9d,DWORD PTR [r8+16]
 jbe graph_log_argument
graph_failure_select:
 cmp QWORD PTR [test_poly_fail_at],0
 je graph_record
 xor eax,eax
 mov r10,QWORD PTR [test_poly_count]
 cmp r10,QWORD PTR [test_poly_fail_at]
 jne graph_failure_chosen
 mov eax,9
graph_failure_chosen:
 mov QWORD PTR [test_fail_id],rax
graph_record:
 xor r8d,r8d
'''
    stub="text+='PUBLIC boom_mhn_invoke_exact_external\\nboom_mhn_invoke_exact_external PROC\\n inc QWORD PTR [test_unexpected]\\n xor eax,eax\\n ret\\nboom_mhn_invoke_exact_external ENDP\\n'"
    result="elif name=='boom_mhn_invoke_exact_external':result=f' mov r10,QWORD PTR [test_poly_count]\\n dec r10\\n and r10,63\\n lea r11,test_results\\n mov rax,[r11+r10*8]\\n jmp {name}_done\\n'\n        "
    fn,inverse=F.H.project(L.peers,[
        ("'boom_java_class_load','boom_exception_materialize']","'boom_java_class_load','boom_exception_materialize','boom_mhn_invoke_exact_external']"),
        ("'bad_cast_type','unexpected']","'bad_cast_type','unexpected','poly_count','poly_fail_at']"),
        ("'boom_exception_materialize':' xor edx,edx\\n xor r8d,r8d\\n'}[name]","'boom_mhn_invoke_exact_external':"+repr(capture)+",\n            'boom_exception_materialize':' xor edx,edx\\n xor r8d,r8d\\n'}[name]"),
        ("elif name=='boom_java_class_load':result=",result+"elif name=='boom_java_class_load':result="),
        (stub,"text += ''  # controlled graph service defined above")],{})
    text,ids,names=fn(imports,slots);arrays='PUBLIC test_call_rows\ntest_call_rows QWORD 4096 DUP(0)\nPUBLIC test_results\ntest_results QWORD 64 DUP(0)\n';assert text.count('.data\n')==1;text=text.replace('.data\n','.data\n'+arrays,1)
    return text,ids,names,inverse

def run(args):
    inputs=[]
    def pin(ref):
        F.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    nsref=F.A.artifact(args.namespace);ns=json.loads(pin(nsref).read_bytes());mref=F.A.artifact(args.compiled);machine=json.loads(pin(mref).read_bytes());proof=F.N.read(ns['definition_source']);raw=F.C.I.Source(pin(ns['class_file']).read_bytes());graph=G.graph(raw);shape=graph['shape'];assert shape==proof['entry_shape'];n=len(graph['calls']);assert 1<=n<=64
    assert machine['verified']and machine['namespace']==nsref and machine['complete_COFF_equal'];code,support=machine['units']
    for unit in(code,support):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for path in(__file__,G.__file__,F.__file__,F.BASE.__file__,L.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(F.A.artifact(path))
    imports=sorted(set(code['imports']+support['imports'])-set(code['exports']+support['exports']));text,ids,names,inverse=peers(imports,ns['slots']);out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm=out/'controlled.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled.obj';dllpath=out/'controlled.dll';commands=[];exports=code['exports']+support['exports']+['test_'+name for name in names]+['test_events','test_call_rows','test_results']
    for label,argv in [('assemble',[str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)]),('link',[str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(support['object']))]+['/EXPORT:'+name for name in exports])]:
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0))
    dll=T.WinDLL(str(dllpath));g={name:U64.in_dll(dll,'test_'+name)for name in names};rows=(U64*4096).in_dll(dll,'test_call_rows');results=(U64*64).in_dll(dll,'test_results');events=(U64*4096).in_dll(dll,'test_events');receiver=(U64*128)();mirror=(U64*16)();objects=[(U64*8)(*range(i,i+8))for i in range(1,513)];pointers=list(map(T.addressof,objects));data=pointers[-1]
    fields={};by_id={};holder=proof['original_field_holder']['id']
    for field in proof['field_bindings']:
        assert field['reference']and field['storage_bytes']==8 and field['offset']%8==0 and field['offset']<T.sizeof(receiver)
        value=by_id.setdefault(field['field_id'],pointers[128+len(by_id)]);fields[field['constant']]=value;receiver[field['offset']//8]=value
    base_params=[T.addressof(receiver)]+pointers[:shape['parameter_count']-1];base_returns=pointers[32:32+n];assert len(base_returns)==n;cases=[]
    def context():return Context(0,0x1234,0x5678,3,0,0xABCDEF0123456789)
    def reset(cold=False):
        for name in names:g[name].value=0
        T.memset(T.addressof(rows),0,T.sizeof(rows));T.memset(T.addressof(results),0,T.sizeof(results));g['classdata'].value=data;g['mirror'].value=T.addressof(mirror)
        for slot in ns['slots']:
            desc=(U64*8).in_dll(dll,'boom_class'+str(slot['type_id']));T.c_uint32.from_address(T.addressof(desc)+8).value=0 if cold else 2;U64.in_dll(dll,'boom_s'+str(slot['type_id'])+'_0').value=0
    def set_returns(values):
        for i,value in enumerate(values):results[i]=value
    def call(name,ctx,parameters=base_params):
        argv=(U64*len(parameters))(*parameters)if parameters is not None else None;fn=getattr(dll,name);fn.restype=U64;fn.argtypes=[T.POINTER(Context),T.POINTER(U64)];return fn(T.byref(ctx)if ctx is not None else None,argv)
    def captured(count):
        assert g['poly_count'].value==count and count<=64
        return [dict(mode=rows[64*i],argc=rows[64*i+1],result_type=rows[64*i+2],caller=rows[64*i+3],constant=rows[64*i+4],raw_arguments=list(rows[64*i+8:64*i+9+rows[64*i+1]]))for i in range(count)]
    def expected_rows(parameters,returns,cid):
        expected,result=G.expected(graph,parameters,fields,returns)
        return [dict(mode=2,argc=len(row['arguments']),result_type=4591,caller=cid,constant=row['constant'],raw_arguments=[row['receiver'],*row['arguments']])for row in expected],result
    def good(name,case,condition):
        assert condition and not g['unexpected'].value,(name,case,g['poly_count'].value);cases.append(dict(method=name,case=case))
    poison=list(base_params)
    for i in shape['dropped_parameter_locals']:poison[i]=0xDEADBEEFDEADBEEF
    zeros=[base_params[0]]+[0]*(len(base_params)-1);swapped=[base_params[0]]+list(reversed(base_params[1:]));variants=[('distinct',base_params,base_returns),('unused_poison',poison,base_returns),('null_inputs',zeros,base_returns),('swapped_inputs',swapped,base_returns),('all_null_results',base_params,[0]*n)]
    for index in range(n):changed=list(base_returns);changed[index]=0;variants.append(('null_result_'+str(index),base_params,changed))
    cast_PC=next(p['pc']for p in shape['program']if p['opcode']==192 and p['operand']['Constant']==shape['cast_constant']);field_PC=next(p['pc']for p in shape['program']if p['opcode']==180)
    for slot in ns['slots']:
        cid=slot['type_id'];entry='boom_m'+str(slot['methods'][0]['id']);init='boom_m'+str(slot['methods'][1]['id']);root=U64.in_dll(dll,'boom_s'+str(cid)+'_0')
        for suffix in('','_body'):
            name=entry+suffix
            for label,parameters,returned in variants:
                reset();set_returns(returned);ctx=context();before=bytes(receiver);expected,result=expected_rows(parameters,returned,cid);actual=call(name,ctx,parameters);good(name,label,actual==result and ctx.kind==ctx.pending==0 and ctx.depth==3 and bytes(receiver)==before and captured(n)==expected)
            for member,value in [('kind',23),('pending',0x123456789ABC)]:
                reset();ctx=context();setattr(ctx,member,value);before=bytes(ctx);good(name,'incoming_'+member,call(name,ctx)==0 and bytes(ctx)==before and g['count'].value==g['poly_count'].value==0)
            reset();good(name,'null_Context',call(name,None)==0 and g['count'].value==0)
            reset();ctx=context();good(name,'null_argv',call(name,ctx,None)==0 and ctx.kind==7 and ctx.depth==3 and not g['poly_count'].value)
            reset();ctx=context();ctx.depth=128;good(name,'stack_limit',call(name,ctx)==0 and ctx.kind==10 and ctx.depth==128 and not g['poly_count'].value)
            reset();ctx=context();g['bad_cast_type'].value=holder;good(name,'holder_cast_PC',call(name,ctx)==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(11,cast_PC,slot['methods'][0]['id'],3)and not g['poly_count'].value)
            reset();ctx=context();parameters=list(base_params);parameters[0]=0;good(name,'null_receiver_field_PC',call(name,ctx,parameters)==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(7,field_PC,slot['methods'][0]['id'],3)and not g['poly_count'].value)
            expected,_=expected_rows(base_params,base_returns,cid)
            for stage in range(1,n+1):
                for pending in(False,True):
                    reset();set_returns(base_returns);ctx=context();g['poly_fail_at'].value=stage;g['fail_kind'].value=0 if pending else 20;g['fail_pending'].value=0xCAFE1234 if pending else 0;g['cleanup_kind'].value=7;g['cleanup_pending'].value=0xDEAD;actual=call(name,ctx)
                    good(name,'failure_'+str(stage)+('_pending'if pending else'_kind'),actual==0 and captured(stage)==expected[:stage]and(ctx.kind,ctx.pending,ctx.depth,ctx.pc,ctx.method,ctx.aux)==(0 if pending else 20,0xCAFE1234 if pending else 0,3,0x123456,0x789ABC,0x314159))
            for helper in ['boom_trace_enter','boom_runtime_cast','boom_object_check']:
                reset();ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x123456789ABC;g['cleanup_kind'].value=19;g['cleanup_pending'].value=0xEEEE;good(name,'pending_'+helper,call(name,ctx)==0 and(ctx.kind,ctx.pending,ctx.depth,ctx.pc,ctx.method,ctx.aux)==(0,0x123456789ABC,3,0x123456,0x789ABC,0x314159)and not g['poly_count'].value)
            reset();ctx=context();set_returns(base_returns);g['cleanup_kind'].value=19;good(name,'cleanup_failure',call(name,ctx)==0 and ctx.kind==19 and ctx.depth==3)
        reset(True);ctx=context();set_returns(base_returns);expected,result=expected_rows(base_params,base_returns,cid);good(entry,'cold_ClassData_before_graph',call(entry,ctx)==result and root.value==data and ctx.kind==ctx.pending==0 and ctx.depth==3 and captured(n)==expected)
        good(entry,'original_ClassData_argument',any(events[4*i]==ids['boom_m47111']and events[4*i+1]==T.addressof(mirror)for i in range(g['count'].value)))
        for helper in ['boom_java_class_load','boom_m47111']:
            reset(True);ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x12345678;good(entry,'initializer_pending_'+helper,call(entry,ctx)==0 and root.value==0 and ctx.pending==0x12345678 and ctx.depth==3 and not g['poly_count'].value)
        for suffix in('','_body'):
            reset();ctx=context();good(init+suffix,'original_ClassData_initializer',call(init+suffix,ctx,None)==0 and root.value==data and ctx.kind==ctx.pending==0 and ctx.depth==3)
    inputs += [ns['definition_source'],F.A.artifact(asm),F.A.artifact(dllpath)]
    for ref in inputs:pin(ref)
    target=out/'verification.json';target.write_text(json.dumps(dict(verified=True,namespace=nsref,machine=mref,case_count=len(cases),cases=cases,commands=commands,trace_Source_inverse=G.SOURCE_INVERSE,peer_Source_inverse=inverse,original_call_trace=graph['calls'],original_call_count=n,actual_generated_Code_executed=True,all_original_calls_and_full_vectors_checked=True,all_failure_boundaries_checked=True,controlled_ASM_services=True,original_MethodHandles_or_managed_heap_or_GC_executed=False,full_game_ready=False,inputs=inputs,inputs_before_after_equal=True),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),original_calls=n,receipt=F.A.artifact(target))),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
