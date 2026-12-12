"""Execute original spread Code with bounded ASM array/static/MH fixtures.

The independent instruction replay below is a test oracle, never a game
runtime. Fixtures do not implement the original JDK helper, heap, or GC.
"""
from pathlib import Path
import argparse, ctypes as T, importlib.util, json, subprocess

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

BASE=load('spread_native_boundaries',ROOT/'tests/derived_reference_lambdaform_void_native.py')
TYPED=load('spread_native_type_vectors',ROOT/'tests/derived_lambdaform_bound_typed_native.py')
F=load('spread_native_contract',ROOT/'scripts/derived-lambdaform-spread-source.py')
S=load('spread_native_signature',ROOT/'scripts/derived-lambdaform-spread-support-source.py')
U64,Context,TOOL=BASE.U64,BASE.Context,BASE.TOOL

def replay(shape,bindings,parameters,results,caller,arrays):
    """Replay every original instruction, without replacing ordered effects."""
    locals_=dict(enumerate(parameters));stack=[];calls=[];loads=[];checks=[];effects=[]
    fields={r['constant']:r for r in bindings};sites={r['constant']:r for r in shape['invoke_sites']}
    for op in shape['program']:
        code=op['opcode']
        if code in (25,42,43,44,45,21,26,27,28,29):
            value=locals_[op['operand']['Local']];stack.append(value&0xffffffff if code in (21,26,27,28,29) else value)
        elif code in (58,75,76,77,78,54,59,60,61,62):
            value=stack.pop();locals_[op['operand']['Local']]=value&0xffffffff if code in (54,59,60,61,62) else value
        elif code==1:stack.append(0)
        elif 2<=code<=8:stack.append((code-3)&0xffffffff)
        elif code==89:stack.append(stack[-1])
        elif code==192:pass
        elif code==180:
            field,receiver=fields[op['operand']['Constant']],stack.pop()
            assert receiver==parameters[0] and field['storage_bytes']==8
            stack.append(U64.from_address(receiver+field['offset']).value)
        elif code==184:
            count,array=stack.pop(),stack.pop();checks.append([array,count]);effects.append(10)
        elif code==50:
            index,array=stack.pop(),stack.pop();assert array in arrays and 0<=index<len(arrays[array])
            loads.append([array,index,1]);effects.append(11);stack.append(arrays[array][index])
        elif code==182:
            cp=op['operand']['Constant'];descriptor=sites[cp]['invocation_descriptor'];types,result=F.signature(descriptor,allow_zero_user=True)
            arguments=[stack.pop() for _ in types][::-1];receiver=stack.pop();ret=S.return_type_id(descriptor)
            calls.append([receiver,len(types),ret,caller,cp,2,len(types)+1,0,receiver,*arguments]);effects.append(9)
            if result!='V':stack.append(results[len(calls)-1]&0xffffffff if result=='I' else results[len(calls)-1])
        elif code==176:
            assert len(stack)==1 and op is shape['program'][-1]
            return dict(calls=calls,loads=loads,checks=checks,effects=effects,result=stack.pop())
        else:raise AssertionError('Separate spread test oracle required for opcode '+str(code))
    raise AssertionError('Missing original reference return')

def peers(imports,slots):
    text,ids,names,inverse=TYPED.peers([n for n in imports if n not in ('boom_m46816','boom_covariant_array')],slots)
    controls=['array_base','array_length','array_count','array_fail_at','static_count','static_array','static_length']
    service='.data\n'+''.join('PUBLIC test_'+n+'\ntest_'+n+' QWORD 0\n' for n in controls)
    service+=f'''PUBLIC test_array_records
test_array_records QWORD {BASE.MAX_CALLS*4} DUP(0)
.code
PUBLIC boom_m46816
boom_m46816 PROC FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 inc QWORD PTR [test_static_count]
 mov r8,QWORD PTR [rdx+8]
 mov rdx,QWORD PTR [rdx]
 mov QWORD PTR [test_static_array],rdx
 mov QWORD PTR [test_static_length],r8
 mov r9d,10
 call test_event
 xor eax,eax
 add rsp,72
 ret
boom_m46816 ENDP
PUBLIC boom_covariant_array
boom_covariant_array PROC FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov QWORD PTR [rsp+48],r8
 mov QWORD PTR [rsp+56],r9
 mov QWORD PTR [rsp+64],0
 mov r10,QWORD PTR [test_array_count]
 cmp r10,{BASE.MAX_CALLS}
 jae spread_array_overflow
 inc QWORD PTR [test_array_count]
 shl r10,5
 lea r11,test_array_records
 add r11,r10
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [r11],rax
 mov r8,QWORD PTR [rdx+8]
 mov QWORD PTR [r11+8],r8
 mov QWORD PTR [r11+16],r9
 test rax,rax
 jz spread_array_null
 cmp rax,QWORD PTR [test_array_base]
 jne spread_array_overflow
 cmp r8,QWORD PTR [test_array_length]
 jae spread_array_bounds
 mov rax,QWORD PTR [rax+r8*8]
 mov QWORD PTR [rsp+64],rax
 jmp spread_array_event
spread_array_null:
 mov DWORD PTR [rcx],7
 jmp spread_array_event
spread_array_bounds:
 mov DWORD PTR [rcx],8
spread_array_event:
 cmp QWORD PTR [test_array_fail_at],0
 je spread_array_invoke_event
 xor eax,eax
 mov r10,QWORD PTR [test_array_count]
 cmp r10,QWORD PTR [test_array_fail_at]
 jne spread_array_set_failure
 mov eax,11
spread_array_set_failure:
 mov QWORD PTR [test_fail_id],rax
spread_array_invoke_event:
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [rdx+8]
 mov rdx,QWORD PTR [rdx]
 mov r9d,11
 call test_event
 jmp spread_array_done
spread_array_overflow:
 inc QWORD PTR [test_unexpected]
 mov r10,QWORD PTR [rsp+32]
 mov DWORD PTR [r10],7
spread_array_done:
 mov rax,QWORD PTR [rsp+64]
 add rsp,72
 ret
boom_covariant_array ENDP
'''
    assert text.endswith('END\n');text=text[:-4]+service+'END\n'
    return text,dict(ids,boom_m46816=10,boom_covariant_array=11),names+controls,inverse

def run(args):
    inputs=[]
    def pin(ref):
        F.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    nsref,mref=F.A.artifact(args.namespace),F.A.artifact(args.compiled)
    ns,machine=[json.loads(pin(r).read_bytes()) for r in (nsref,mref)]
    assert machine['verified'] and machine['namespace']==nsref and machine['complete_COFF_equal']
    proof=F.N.read(ns['definition_source']);shape,fields=proof['entry_shape'],proof['field_bindings'];pin(ns['definition_source'])
    calls,argc=len(shape['invoke_PCs']),shape['parameter_count'];assert 1<=calls<BASE.MAX_CALLS and argc>=2
    array_parameter=shape['array_loads'][0]['array']['value']['parameter']
    assert array_parameter>0 and all(row['array']==shape['array_loads'][0]['array'] and 'integer' in row['index'] for row in shape['array_loads'])
    length=1+max(row['index']['integer'] for row in shape['array_loads']);assert 0<length<BASE.MAX_RAW and len(shape['static_sites'])==1
    code,support=machine['units']
    for unit in (code,support):
        for k in ('assembly','object','canonical_assembly','canonical_object'):pin(unit[k])
    for path in (__file__,BASE.__file__,BASE.L.__file__,TYPED.__file__,F.__file__,S.__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(F.A.artifact(path))
    imports=sorted(set(code['imports']+support['imports'])-set(code['exports']+support['exports']))
    text,ids,names,inverse=peers(imports,ns['slots']);out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom') and not out.exists();out.mkdir(parents=True)
    asm,obj,dllpath=out/'controlled.asm',out/'controlled.obj',out/'controlled.dll';asm.write_text(text,encoding='ascii')
    exports=code['exports']+support['exports']+['test_'+n for n in names]+['test_events','test_poly_records','test_poly_results','test_array_records'];commands=[]
    for label,argv in [('assemble',[str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)]),('link',[str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object'])),str(pin(support['object']))]+['/EXPORT:'+n for n in exports])]:
        with (out/(label+'.log')).open('xb') as log:r=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0,CreateNoWindow=True))
    dll=T.WinDLL(str(dllpath));g={n:U64.in_dll(dll,'test_'+n) for n in names}
    records=(U64*(BASE.MAX_CALLS*BASE.RECORD_WORDS)).in_dll(dll,'test_poly_records');returned=(U64*BASE.MAX_CALLS).in_dll(dll,'test_poly_results')
    array_records=(U64*(BASE.MAX_CALLS*4)).in_dll(dll,'test_array_records');events=(U64*4096).in_dll(dll,'test_events')
    receiver=(U64*max(8,1+max(r['offset'] for r in fields)//8))()
    objects=[(U64*8)(*range(i,i+8)) for i in range(1,len(fields)+argc+calls+length+8)];pointers=list(map(T.addressof,objects))
    values=pointers[-length:];array=(U64*length)(*values);arrayptr=T.addressof(array)
    parameters=[T.addressof(receiver),*pointers[len(fields):len(fields)+argc-1]];parameters[array_parameter]=arrayptr
    defaults=pointers[len(fields)+argc:len(fields)+argc+calls];data,mirror=pointers[-length-2:-length];cases=[]
    def context():return Context(0,0x1234,0x5678,3,0,0xABCDEF0123456789)
    def reset(cold=False):
        for n in names:g[n].value=0
        T.memset(T.addressof(records),0,T.sizeof(records));T.memset(T.addressof(array_records),0,T.sizeof(array_records))
        T.memset(T.addressof(g['poly_types']),0,BASE.MAX_CALLS*BASE.MAX_RAW*8)
        for i in range(BASE.MAX_CALLS):returned[i]=defaults[i] if i<calls else 0
        for i,v in enumerate(values):array[i]=v
        for i,row in enumerate(fields):receiver[row['offset']//8]=pointers[i]
        g['classdata'].value,g['mirror'].value=data,mirror;g['array_base'].value,g['array_length'].value=arrayptr,length
        for slot in ns['slots']:
            cid=slot['type_id'];desc=(U64*8).in_dll(dll,'boom_class'+str(cid));T.c_uint32.from_address(T.addressof(desc)+8).value=0 if cold else 2
            U64.in_dll(dll,'boom_s'+str(cid)+'_0').value=U64.in_dll(dll,'boom_hidden_failure'+str(cid)).value=0
    def call(name,ctx,args_=parameters):
        fn=getattr(dll,name);fn.restype,fn.argtypes=U64,[T.POINTER(Context),T.POINTER(U64)]
        argv=None if args_ is None else (U64*len(args_))(*args_)
        return fn(T.byref(ctx) if ctx is not None else None,argv)
    def event_log():
        assert g['count'].value<1024
        return [tuple(events[4*i+j] for j in range(3)) for i in range(g['count'].value)]
    def good(name,label,condition):
        assert condition and not g['unexpected'].value,(name,label,event_log(),g['poly_count'].value,g['array_count'].value)
        cases.append(dict(method=name,case=label))
    def match(params,results,cid):
        wanted=replay(shape,fields,params,results,cid,{arrayptr:list(array)})
        return (g['poly_count'].value==len(wanted['calls']) and g['array_count'].value==len(wanted['loads']) and
            all(list(records[i*BASE.RECORD_WORDS:i*BASE.RECORD_WORDS+len(row)])==row for i,row in enumerate(wanted['calls'])) and
            all(list(array_records[i*4:i*4+3])==row for i,row in enumerate(wanted['loads'])) and
            g['static_count'].value==len(wanted['checks']) and [g['static_array'].value,g['static_length'].value]==wanted['checks'][0] and
            [row[0] for row in event_log() if row[0] in (9,10,11)]==wanted['effects'] and TYPED.types_match(g,shape))
    variations=[(values,defaults),(list(reversed(values)),defaults),([0]*length,defaults)]
    for i in range(length):
        changed=values[:];changed[i]=0;variations.append((changed,defaults))
    for i in range(calls):
        for value in (0,values[0]):
            changed=defaults[:];changed[i]=value;variations.append((values,changed))
    for slot in ns['slots']:
        cid=slot['type_id'];entry,init=['boom_m'+str(m['id']) for m in slot['methods']];root=U64.in_dll(dll,'boom_s'+str(cid)+'_0');uid=slot['methods'][0]['id']
        for suffix in ('','_body'):
            name=entry+suffix
            for i,(elements,results) in enumerate(variations):
                reset()
                for j,v in enumerate(elements):array[j]=v
                for j,v in enumerate(results):returned[j]=v
                ctx=context();before=(bytes(receiver),bytes(array));expected=replay(shape,fields,parameters,results,cid,{arrayptr:elements})
                good(name,'ordered_original_effects_'+str(i),call(name,ctx)==expected['result'] and ctx.kind==ctx.pending==0 and ctx.depth==3 and before==(bytes(receiver),bytes(array)) and match(parameters,results,cid))
            for parameter in range(1,argc):
                if parameter==array_parameter:continue
                reset();params=parameters[:];params[parameter]=0;ctx=context()
                expected=replay(shape,fields,params,defaults,cid,{arrayptr:values})
                good(name,'null_nonarray_parameter_'+str(parameter),call(name,ctx,params)==expected['result'] and ctx.kind==ctx.pending==0 and ctx.depth==3 and match(params,defaults,cid))
            for field,value in [('kind',23),('pending',0x123456789ABC)]:
                reset();ctx=context();setattr(ctx,field,value);before=bytes(ctx);good(name,'incoming_'+field,call(name,ctx)==0 and bytes(ctx)==before and not g['count'].value)
            reset();good(name,'null_Context',call(name,None)==0 and not g['count'].value)
            reset();ctx=context();good(name,'null_argv',call(name,ctx,None)==0 and ctx.kind==7 and ctx.depth==3 and not g['static_count'].value)
            reset();ctx=context();ctx.depth=128;good(name,'stack_limit',call(name,ctx)==0 and ctx.kind==10 and ctx.depth==128 and not g['static_count'].value)
            for type_id,pc in [(proof['retained_array']['runtime_type_id'],shape['array_casts'][0]['PC']),(fields[0]['holder'],next(op['pc'] for op in shape['program'] if op['opcode']==192 and op['pc']>shape['array_loads'][-1]['PC']))]:
                reset();ctx=context();g['bad_cast_type'].value=type_id;good(name,'cast_'+str(type_id),call(name,ctx)==0 and (ctx.kind,ctx.pc,ctx.method,ctx.depth)==(11,pc,uid,3) and not g['poly_count'].value)
            null_array=parameters[:];null_array[array_parameter]=0;short_length=length-1
            first_bounds=next(i+1 for i,row in enumerate(shape['array_loads']) if row['index']['integer']>=short_length)
            for label,changed,n,kind in [('null_array',null_array,1,7),('short_array',parameters,first_bounds,8)]:
                reset();ctx=context()
                if label=='short_array':g['array_length'].value=short_length
                good(name,label,call(name,ctx,changed)==0 and (ctx.kind,ctx.pc,ctx.method,ctx.depth)==(kind,shape['array_loads'][n-1]['PC'],uid,3) and g['array_count'].value==n and not g['poly_count'].value)
            for family,count in [('static',1),('array',len(shape['array_loads'])),('poly',calls)]:
                for stage in range(1,count+1):
                    for pending in (False,True):
                        reset();ctx=context();g['fail_kind'].value,g['fail_pending'].value=(0,0xCAFE1234) if pending else (20,0)
                        if family=='static':g['fail_id'].value=10
                        else:g[family+'_fail_at'].value=stage
                        g['cleanup_kind'].value,g['cleanup_pending'].value=7,0xDEAD
                        expected_pc,expected_method=(shape['array_loads'][stage-1]['PC'],uid) if family=='array' and not pending else (0x123456,0x789ABC)
                        good(name,f'{family}_failure_{stage}_{pending}',call(name,ctx)==0 and (ctx.kind,ctx.pending,ctx.depth,ctx.pc,ctx.method,ctx.aux)==(0 if pending else 20,0xCAFE1234 if pending else 0,3,expected_pc,expected_method,0x314159) and g[family+'_count'].value==stage and (family=='poly' or not g['poly_count'].value))
            for helper in ('boom_trace_enter','boom_runtime_cast','boom_object_check'):
                reset();ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x123456789ABC;g['cleanup_kind'].value,g['cleanup_pending'].value=19,0xEEEE
                good(name,'pending_'+helper,call(name,ctx)==0 and (ctx.kind,ctx.pending,ctx.depth,ctx.pc,ctx.method,ctx.aux)==(0,0x123456789ABC,3,0x123456,0x789ABC,0x314159) and not g['poly_count'].value)
            reset();ctx=context();g['cleanup_kind'].value=19;good(name,'cleanup_failure',call(name,ctx)==0 and ctx.kind==19 and ctx.depth==3)
        reset(True);ctx=context();good(entry,'cold_ClassData',call(entry,ctx)==replay(shape,fields,parameters,defaults,cid,{arrayptr:values})['result'] and root.value==data and ctx.kind==ctx.pending==0 and ctx.depth==3 and match(parameters,defaults,cid))
        good(entry,'ClassData_argument',any(e[0]==ids['boom_m47111'] and e[1]==mirror for e in event_log()))
        for helper in ('boom_java_class_load','boom_m47111'):
            reset(True);ctx=context();g['fail_id'].value=ids[helper];g['fail_pending'].value=0x12345678
            good(entry,'initializer_pending_'+helper,call(entry,ctx)==0 and root.value==0 and ctx.pending==0x12345678 and ctx.depth==3 and not g['static_count'].value)
        reset(True);ctx=context();g['bad_cast_type'].value=4925;good(init,'ClassData_cast_failure',call(entry,ctx)==0 and root.value==0 and (ctx.kind,ctx.pc,ctx.method,ctx.depth)==(11,5,slot['methods'][1]['id'],3))
        for suffix in ('','_body'):
            reset();ctx=context();good(init+suffix,'original_initializer',call(init+suffix,ctx,None)==0 and root.value==data and ctx.kind==ctx.pending==0 and ctx.depth==3)
        desc=(U64*8).in_dll(dll,'boom_class'+str(cid));initialize=T.WINFUNCTYPE(T.c_uint32,T.POINTER(Context))(desc[2])
        reset(True);good(init,'private_null_Context',initialize(None)!=0 and root.value==0 and not event_log())
        for field,value in [('kind',23),('pending',0x123456789ABC)]:
            reset(True);ctx=context();setattr(ctx,field,value);before=bytes(ctx);good(init,'private_incoming_'+field,initialize(T.byref(ctx))!=0 and bytes(ctx)==before and root.value==0 and not event_log())
        reset(True);ctx=context();g['fail_id'].value=ids['boom_class_ensure32'];g['fail_status'].value=37
        good(init,'Object_initializer_status',initialize(T.byref(ctx))==37 and ctx.kind==ctx.pending==0 and root.value==0 and len(event_log())==1)
    for ref in inputs:F.A.checked(ref)
    result=dict(verified=True,namespace=nsref,machine=mref,case_count=len(cases),cases=cases,commands=commands,
        controlled_peer_assembly=F.A.artifact(asm),controlled_DLL=F.A.artifact(dllpath),peer_Source_inverse=inverse,
        complete_original_instruction_oracle=True,ordered_static_array_and_polymorphic_effects_checked=True,
        array_values_indices_modes_and_reference_result_checked=True,all_array_and_call_pending_failure_boundaries_checked=True,
        original_Code_executed_as_native=True,controlled_ASM_services=True,original_static_helper_or_heap_or_GC_executed=False,
        full_game_ready=False,inputs=inputs,inputs_before_after_equal=True)
    target=out/'verification.json';target.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),proof=F.A.artifact(target))),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('namespace','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
