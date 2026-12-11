"""Bounded per-call ASM records and independent original-instruction replay.

Repeated CPs, intermediate references and every failure boundary are checked.
These are controlled peers, not original MethodHandles, a managed heap or GC.
"""
from pathlib import Path
import argparse, ctypes as T, importlib.util, json, subprocess
ROOT=Path(__file__).resolve().parents[1]
MAX_CALLS,MAX_RAW,RECORD_WORDS=64,32,40

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

L=load('void_native_common',ROOT/'tests/derived_lambdaform_leaf_native.py')
F=load('void_native_contract',ROOT/'scripts/derived-reference-lambdaform-void-source.py')
U64,Context,artifact,TOOL=L.U64,L.Context,L.artifact,L.TOOL

def peers(imports,slots):
    text,ids,names=L.peers(imports,slots)
    stub='PUBLIC boom_mhn_invoke_exact_external\nboom_mhn_invoke_exact_external PROC\n inc QWORD PTR [test_unexpected]\n xor eax,eax\n ret\nboom_mhn_invoke_exact_external ENDP\n'
    assert text.count(stub)==1
    service=f'''.data
PUBLIC test_poly_count
test_poly_count QWORD 0
PUBLIC test_poly_fail_at
test_poly_fail_at QWORD 0
PUBLIC test_poly_records
test_poly_records QWORD {MAX_CALLS*RECORD_WORDS} DUP(0)
PUBLIC test_poly_results
test_poly_results QWORD {MAX_CALLS} DUP(0)
.code
PUBLIC boom_mhn_invoke_exact_external
boom_mhn_invoke_exact_external PROC FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov QWORD PTR [rsp+48],r8
 mov r10,QWORD PTR [test_poly_count]
 cmp r10,{MAX_CALLS}
 jae poly_overflow
 inc QWORD PTR [test_poly_count]
 imul r10,r10,{RECORD_WORDS*8}
 lea r11,test_poly_records
 add r11,r10
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [r11],rax
 mov eax,DWORD PTR [r8+16]
 cmp eax,{MAX_RAW-1}
 ja poly_overflow
 mov QWORD PTR [r11+8],rax
 lea r10,[rax+1]
 mov QWORD PTR [r11+48],r10
 mov eax,DWORD PTR [r8+20]
 mov QWORD PTR [r11+16],rax
 mov eax,DWORD PTR [r8+24]
 mov QWORD PTR [r11+24],rax
 mov eax,DWORD PTR [r8+28]
 mov QWORD PTR [r11+32],rax
 mov eax,DWORD PTR [r8+12]
 mov QWORD PTR [r11+40],rax
 xor r9d,r9d
poly_copy:
 cmp r9,r10
 jae poly_select_failure
 mov rax,QWORD PTR [rdx+r9*8]
 mov QWORD PTR [r11+r9*8+64],rax
 inc r9
 jmp poly_copy
poly_select_failure:
 cmp QWORD PTR [test_poly_fail_at],0
 je poly_event
 xor eax,eax
 mov r10,QWORD PTR [test_poly_count]
 cmp r10,QWORD PTR [test_poly_fail_at]
 jne poly_store_failure
 mov eax,9
poly_store_failure:
 mov QWORD PTR [test_fail_id],rax
poly_event:
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rsp+40]
 xor r8d,r8d
 mov r9d,9
 call test_event
 test eax,eax
 jnz poly_done
 mov r10,QWORD PTR [test_poly_count]
 dec r10
 lea r11,test_poly_results
 mov rax,QWORD PTR [r11+r10*8]
 jmp poly_done
poly_overflow:
 inc QWORD PTR [test_unexpected]
 mov r10,QWORD PTR [rsp+32]
 mov DWORD PTR [r10],7
 xor eax,eax
poly_done:
 add rsp,72
 ret
boom_mhn_invoke_exact_external ENDP
'''
    ids['boom_mhn_invoke_exact_external']=9
    return text.replace(stub,service),ids,names+['poly_count','poly_fail_at'],dict(before=stub,after=service)

def expected_calls(shape,bindings,parameters,results,caller):
    """Replay preserved original instructions, not a fixed expression/PC profile."""
    locals_=dict(enumerate(parameters));stack=[];records=[]
    fields={r['constant']:r for r in bindings};sites={r['constant']:r for r in shape['invoke_sites']}
    for op in shape['program']:
        opcode=op['opcode']
        if opcode in (25,42,43,44,45):stack.append(locals_[op['operand']['Local']])
        elif opcode in (58,75,76,77,78):locals_[op['operand']['Local']]=stack.pop()
        elif opcode==1:stack.append(0)
        elif opcode==89:stack.append(stack[-1])
        elif opcode==192:pass
        elif opcode==180:
            field=fields[op['operand']['Constant']];receiver=stack.pop()
            assert receiver==parameters[0]and field['offset']%8==0
            stack.append(U64.from_address(receiver+field['offset']).value)
        elif opcode==182:
            cp=op['operand']['Constant'];descriptor=sites[cp]['invocation_descriptor'];count=F.object_parameters(descriptor)
            arguments=[stack.pop()for _ in range(count)][::-1];receiver=stack.pop();ret=109944 if descriptor.endswith(')V')else 4591
            records.append([receiver,count,ret,caller,cp,2,count+1,0,receiver,*arguments])
            if ret!=109944:stack.append(results[len(records)-1])
        elif opcode==177:assert not stack
        else:raise AssertionError('Unqualified fixture opcode '+str(opcode))
    return records

def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref,ref['path']
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    nsref,mref=artifact(args.namespace),artifact(args.compiled);ns,machine=[json.loads(pin(r).read_bytes())for r in(nsref,mref)]
    assert machine['verified']and machine['namespace']==nsref and machine['complete_COFF_equal'];code,support=machine['units']
    proof=F.N.read(ns['definition_source']);shape,fields=proof['entry_shape'],proof['field_bindings'];calls,argc=len(shape['invoke_PCs']),shape['parameter_count']
    assert 1<=calls<=MAX_CALLS and 1<=argc<MAX_RAW
    for unit in(code,support):
        for key in('assembly','object','canonical_assembly','canonical_object'):pin(unit[key])
    for path in(__file__,L.__file__,F.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    pin(ns['definition_source']);imports=sorted(set(code['imports']+support['imports'])-set(code['exports']+support['exports']))
    text,ids,names,inverse=peers(imports,ns['slots']);out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    asm,obj,dllpath=out/'controlled.asm',out/'controlled.obj',out/'controlled.dll';asm.write_text(text,encoding='ascii')
    exports=code['exports']+support['exports']+['test_'+n for n in names]+['test_events','test_poly_records','test_poly_results'];commands=[]
    for label,argv in[
        ('assemble',[str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)]),
        ('link',[str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(support['object']))]+['/EXPORT:'+n for n in exports])]:
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0,CreateNoWindow=True))
    dll=T.WinDLL(str(dllpath));g={n:U64.in_dll(dll,'test_'+n)for n in names}
    records=(U64*(MAX_CALLS*RECORD_WORDS)).in_dll(dll,'test_poly_records');returned=(U64*MAX_CALLS).in_dll(dll,'test_poly_results');events=(U64*4096).in_dll(dll,'test_events')
    receiver=(U64*max(8,1+max(r['offset']for r in fields)//8))();objects=[(U64*8)(*range(i,i+8))for i in range(1,len(fields)+argc+calls+4)];pointers=list(map(T.addressof,objects))
    for i,row in enumerate(fields):receiver[row['offset']//8]=pointers[i]
    parameters=[T.addressof(receiver),*pointers[len(fields):len(fields)+argc-1]];defaults=pointers[len(fields)+argc:len(fields)+argc+calls];data,mirror=pointers[-2:];cases=[]
    def context():return Context(0,0x1234,0x5678,3,0,0xABCDEF0123456789)
    def reset(cold=False):
        for n in names:g[n].value=0
        for i in range(len(records)):records[i]=0
        for i in range(MAX_CALLS):returned[i]=defaults[i]if i<calls else 0
        g['classdata'].value,g['mirror'].value=data,mirror
        for slot in ns['slots']:
            cid=slot['type_id'];desc=(U64*8).in_dll(dll,'boom_class'+str(cid));T.c_uint32.from_address(T.addressof(desc)+8).value=0 if cold else 2
            U64.in_dll(dll,'boom_s'+str(cid)+'_0').value=0
    def call(name,ctx,args_=parameters):
        fn=getattr(dll,name);fn.restype,fn.argtypes=U64,[T.POINTER(Context),T.POINTER(U64)]
        argv=None if args_ is None else(U64*len(args_))(*args_);return fn(T.byref(ctx)if ctx is not None else None,argv)
    def good(name,label,condition):
        assert condition and not g['unexpected'].value,(name,label,g['poly_count'].value);cases.append(dict(method=name,case=label))
    def match(params,values,cid):
        expected=expected_calls(shape,fields,params,values,cid)
        return g['poly_count'].value==len(expected)and all(list(records[i*RECORD_WORDS:i*RECORD_WORDS+len(row)])==row for i,row in enumerate(expected))
    def event_log():
        assert g['count'].value<1024
        return[tuple(events[4*i+j]for j in range(3))for i in range(g['count'].value)]
    variations=[(parameters,defaults)]
    for index in range(1,argc):
        changed=parameters[:];changed[index]=0;variations.append((changed,defaults))
    variations.append(([parameters[0]]+[0]*(argc-1),[0]*calls))
    for index in range(calls):
        for value in(0,parameters[-1]):
            changed=defaults[:];changed[index]=value;variations.append((parameters,changed))
    if argc>=3:
        changed=parameters[:];changed[1],changed[2]=changed[2],changed[1];variations.append((changed,defaults))
    for slot in ns['slots']:
        cid=slot['type_id'];entry,init=['boom_m'+str(m['id'])for m in slot['methods']];root=U64.in_dll(dll,'boom_s'+str(cid)+'_0')
        for suffix in('','_body'):
            name=entry+suffix
            for index,(params,values)in enumerate(variations):
                reset()
                for i,value in enumerate(values):returned[i]=value
                ctx,before=context(),bytes(receiver)
                good(name,'ordered_calls_'+str(index),call(name,ctx,params)==0 and ctx.kind==ctx.pending==0 and ctx.depth==3 and bytes(receiver)==before and match(params,values,cid))
            for field,value in[('kind',23),('pending',0x123456789ABC)]:
                reset();ctx=context();setattr(ctx,field,value);before=bytes(ctx);good(name,'incoming_'+field,call(name,ctx)==0 and bytes(ctx)==before and not g['count'].value)
            reset();good(name,'null_Context',call(name,None)==0 and not g['count'].value)
            reset();ctx=context();good(name,'null_argv',call(name,ctx,None)==0 and ctx.kind==7 and ctx.depth==3 and not g['poly_count'].value)
            reset();ctx=context();ctx.depth=128;good(name,'stack_limit',call(name,ctx)==0 and ctx.kind==10 and ctx.depth==128 and not g['poly_count'].value)
            first_field=next(op['pc']for op in shape['program']if op['opcode']==180);first_cast=next(op['pc']for op in shape['program']if op['opcode']==192)
            reset();ctx=context();good(name,'null_bound',call(name,ctx,[0,*parameters[1:]])==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(7,first_field,slot['methods'][0]['id'],3)and not g['poly_count'].value)
            reset();ctx=context();g['bad_cast_type'].value=fields[0]['holder'];good(name,'bound_cast',call(name,ctx)==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(11,first_cast,slot['methods'][0]['id'],3)and not g['poly_count'].value)
            for stage in range(1,calls+1):
                for pending in(False,True):
                    reset();ctx=context();g['poly_fail_at'].value=stage;g['fail_kind'].value,g['fail_pending'].value=(0,0xCAFE1234)if pending else(20,0);g['cleanup_kind'].value,g['cleanup_pending'].value=7,0xDEAD
                    good(name,f'failure_{stage}_{pending}',call(name,ctx)==0 and g['poly_count'].value==stage and(ctx.kind,ctx.pending,ctx.depth,ctx.pc,ctx.method,ctx.aux)==(0 if pending else 20,0xCAFE1234 if pending else 0,3,0x123456,0x789ABC,0x314159))
            for helper in('boom_trace_enter','boom_runtime_cast','boom_object_check'):
                reset();ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x123456789ABC;g['cleanup_kind'].value,g['cleanup_pending'].value=19,0xEEEE
                good(name,'pending_'+helper,call(name,ctx)==0 and(ctx.kind,ctx.pending,ctx.depth,ctx.pc,ctx.method,ctx.aux)==(0,0x123456789ABC,3,0x123456,0x789ABC,0x314159)and not g['poly_count'].value)
            reset();ctx=context();g['cleanup_kind'].value=19;good(name,'cleanup_failure',call(name,ctx)==0 and ctx.kind==19 and ctx.depth==3)
        reset(True);ctx=context();good(entry,'cold_ClassData',call(entry,ctx)==0 and root.value==data and ctx.kind==ctx.pending==0 and ctx.depth==3 and match(parameters,defaults,cid))
        good(entry,'ClassData_argument',any(e[0]==ids['boom_m47111']and e[1]==mirror for e in event_log()))
        for helper in('boom_java_class_load','boom_m47111'):
            reset(True);ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x12345678;good(entry,'initializer_pending_'+helper,call(entry,ctx)==0 and root.value==0 and ctx.pending==0x12345678 and ctx.depth==3 and not g['poly_count'].value)
        reset(True);ctx=context();g['bad_cast_type'].value=4925;good(init,'ClassData_cast_failure',call(entry,ctx)==0 and root.value==0 and(ctx.kind,ctx.pc,ctx.method,ctx.depth)==(11,5,slot['methods'][1]['id'],3))
        for suffix in('','_body'):
            reset();ctx=context();good(init+suffix,'original_initializer',call(init+suffix,ctx,None)==0 and root.value==data and ctx.kind==ctx.pending==0 and ctx.depth==3)
        desc=(U64*8).in_dll(dll,'boom_class'+str(cid));initialize=T.WINFUNCTYPE(T.c_uint32,T.POINTER(Context))(desc[2])
        reset(True);good(init,'private_null_Context',initialize(None)!=0 and root.value==0 and not event_log())
        for field,value in[('kind',23),('pending',0x123456789ABC)]:
            reset(True);ctx=context();setattr(ctx,field,value);before=bytes(ctx);good(init,'private_incoming_'+field,initialize(T.byref(ctx))!=0 and bytes(ctx)==before and root.value==0 and not event_log())
        reset(True);ctx=context();g['fail_id'].value=ids['boom_class_ensure32'];g['fail_status'].value=37;good(init,'Object_initializer_status',initialize(T.byref(ctx))==37 and ctx.kind==ctx.pending==0 and root.value==0 and len(event_log())==1)
    for ref in inputs:pin(ref)
    target=out/'verification.json';target.write_text(json.dumps(dict(verified=True,namespace=nsref,machine=mref,case_count=len(cases),cases=cases,commands=commands,controlled_peer_assembly=artifact(asm),controlled_DLL=artifact(dllpath),peer_Source_inverse=inverse,original_instruction_call_replay=True,calls_per_entry=calls,repeated_CP_occurrences_preserved=True,every_call_failure_boundary_checked=True,raw_argument_vectors_and_signatures_checked=True,actual_generated_Code_executed=True,controlled_ASM_services=True,original_MethodHandles_or_managed_heap_or_GC_executed=False,full_game_ready=False,inputs=inputs,inputs_before_after_equal=True),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),calls=calls,receipt=artifact(target))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
