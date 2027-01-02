"""Pure current-source Class-only StackWalker pool and native facade projection.

No registration, heap access, Java execution or machine build occurs here. The
old three-native producer remains unchanged; checkStackWalkModes is separate.
"""
import copy
import hashlib
import re
import struct

POOL='boom_provider_stack_walk_pool'
SERVICE='boom_provider_stack_walk_service'
OWNER='java/lang/StackStreamFactory$AbstractStackWalker'
CALLBACK_SHA='71e7573775b08f54acfead8f0469015517cebeef172d850a94c2c39052c2458d'
CLASS_SHA='fc60c6aa414a27267c2b629fd16d1963e397f00eeec828be118d1da676f7f12b'
PARENT_SHA='abf56b75f62fc00955d624236c37f712d98bb4e7e23619bc1ac2499d4308dc50'
AUTHORITY_KEYS={'contract','Classfile','class_inventory','current_domain','callback_machine','typed_request','typed_verification'}
DECLS=((43032,21,'callStackWalk','(JILjdk/internal/vm/ContinuationScope;Ljdk/internal/vm/Continuation;II[Ljava/lang/Object;)Ljava/lang/Object;',1),
       (43033,22,'fetchStackFrames','(JJII[Ljava/lang/Object;)I',2))
FIELDS=(('thread',27856,'Ljava/lang/Thread;',True),('mode',27858,'J',False),
        ('contScope',27862,'Ljdk/internal/vm/ContinuationScope;',True),('continuation',27863,'Ljdk/internal/vm/Continuation;',True))
PREFIX_IDS=[4663,4664,4669,4674]
RUNTIME_PROCS=['AcquireSRWLockExclusive','GetCurrentThreadId','ReleaseSRWLockExclusive','boom_heap_contains',
    'boom_java_class_load','boom_runtime_type','boom_threads_current','boom_trace_head','boom_type_assignable']
POINTER_BINDINGS={16:'boom_heap_ptr',24:'boom_trace_pool',32:'boom_java_class_pool',40:'boom_provider_thread_registry',
    48:'boom_runtime_type_map',56:'boom_t4663',64:'boom_t58158',72:'boom_stack_walk_skip_classes',
    88:'boom_field_map27856',96:'boom_field_map27858',104:'boom_field_map27862',112:'boom_field_map27863',
    120:'boom_m43024',128:'boom_t4460',136:'boom_t4664'}


def _fields():
    return [dict(name=n,field_id=f,descriptor=d,width=8,reference=r,rows=[dict(receiver_class=t,
        offset=(40 if t==4663 else 48)if n=='mode'else {'thread':8,'contScope':24,'continuation':32}[n])
        for t in(4663,4664,4667,4669)])for n,f,d,r in FIELDS]


def _callsites():
    return [dict(native_uid=43032,caller_uid=43030,caller_slot=19,PC=39,CP=298,opcode=182,descriptor=DECLS[0][3],
        caller_Code_SHA256='4d3c959b0b80a4410c63a052ed4d69a592fa92ac8d1f6e5bf839444b54ff1098'),
        dict(native_uid=43033,caller_uid=43031,caller_slot=20,PC=35,CP=306,opcode=182,descriptor=DECLS[1][3],
        caller_Code_SHA256='4d1a730c36ec7f3ad97ed97abcba146db18d5eecce4f58df8f2d5eaf4e645f60')]


def require(value,message):
    if not value:raise ValueError(message)


def artifact(value):
    require(isinstance(value,dict)and isinstance(value.get('path'),str)and value['path'],'Source Artifact required')
    digest=value.get('digest',{})
    require(type(digest.get('size'))is int and digest['size']>=0 and
        isinstance(digest.get('sha256'),str)and re.fullmatch('[0-9a-f]{64}',digest['sha256']),'Exact source digest required')
    return copy.deepcopy(value)


def _hex(value,size,label):
    try:raw=bytes.fromhex(value)
    except(ValueError,TypeError)as error:raise ValueError(label)from error
    require(len(raw)==size,label)
    return raw


def project(contract,class_row,raw_class,field_domain,callback_machine,typed,*,ir_api,frame_api,source_refs):
    """Bind original CF/Code/CP and independently checked current metadata.

    File locking and machine/typed proof production belong to the caller. Values
    are rechecked here; proof artifacts are retained for the later admission.
    """
    build=artifact(contract['actual_build'])
    require(build['digest']==dict(size=8793,sha256=PARENT_SHA),'This current-source realm is actual366')
    require(contract['verified']and field_domain['verified']and callback_machine['verified']and typed['verified'],
        'Explicit source/current-domain/typed authorities required')
    require(field_domain['actual_build']==callback_machine['actual_build']==build and
        typed['actual_build_sha256']==build['digest']['sha256'],'Current source realm differs')
    require(isinstance(raw_class,bytes)and hashlib.sha256(raw_class).hexdigest()==class_row['origin']['sha256']==CLASS_SHA,
        'Original Classfile bytes differ')
    require(class_row['id']==4663 and class_row['name']==OWNER and class_row['origin']['loader']=='bootstrap'and
        class_row['origin']['source_id']=='jdk:java.base'and not class_row['origin'].get('generated',False),
        'Original bootstrap AbstractStackWalker required')
    raw=ir_api.Source(raw_class)
    require(raw.name==OWNER and len(raw.methods)==len(class_row['method_ids']),'Original method inventory differs')
    require(class_row['method_ids']==list(range(43011,43035))and class_row['fields']==
        [{k:f[k]for k in('name','descriptor','access')}for f in raw.fields],'Complete original namespace/fields differ')
    _,annotated=frame_api.original_methods(raw_class)
    declarations=[]
    for uid,slot,name,descriptor,op in DECLS:
        method=raw.methods[slot];decl=contract['methods'][str(uid)]
        require(class_row['method_ids'][slot]==uid and(method['name'],method['descriptor'],method['access'])==(name,descriptor,0x102)
            and raw.code(method)is None,'Original private instance native declaration differs')
        flags=frame_api.flags(OWNER,annotated[slot],True,False,False)
        require(flags==decl['source_Frame_flags']==32 and decl['Classfile']['digest']['sha256']==class_row['origin']['sha256']and
            (decl['UID'],decl['declared_slot'],decl['name'],decl['descriptor'],decl['access'],decl['Code_length'])==
            (uid,slot,name,descriptor,0x102,None),'Native Frame/source identity differs')
        declarations.append(dict(uid=uid,slot=slot,name=name,descriptor=descriptor,access=0x102,Frame_flags=32,Code=None,operation=op))
    method=raw.methods[13];code=raw.code(method)
    callback=contract['methods']['43024']
    require(class_row['method_ids'][13]==43024 and(method['name'],method['descriptor'],method['access'])==
        ('doStackWalk','(JIIII)Ljava/lang/Object;',2)and code is not None and len(code['bytes'])==82 and
        hashlib.sha256(code['bytes']).hexdigest()==CALLBACK_SHA==callback['Code_SHA256'],
        'Original real Java callback differs')
    physical,=[row for row in callback_machine['functions']if row['uid']==43024]
    require(physical['entry_leaf_jmp_to_actual_Frame_body_exact']and physical['whole_unwind_bytes_equal']and
        physical['TraceRow_flags']==0 and physical['original_Code_bytes']==82 and physical['declaring_type4663_matches_current_JCLS'],
        'Current callback entry/Frame/normal declaring type authority differs')
    callsites=[]
    for ordinal,method in enumerate(raw.methods):
        body=raw.code(method)
        if not body:continue
        for inst in ir_api.stream(body['bytes']):
            operand=inst['operand']
            if inst['opcode']not in(182,183,184,185)or not isinstance(operand,dict)or'Constant'not in operand:continue
            cp=operand['Constant'];member=raw.member(cp)
            for decl in declarations:
                if(member['owner'],member['name'],member['descriptor'])==(OWNER,decl['name'],decl['descriptor']):
                    require(inst['opcode']==182 and not member['interface'],'Original native invocation opcode differs')
                    callsites.append(dict(native_uid=decl['uid'],caller_uid=class_row['method_ids'][ordinal],
                        caller_slot=ordinal,PC=inst['pc'],CP=cp,opcode=182,descriptor=member['descriptor'],
                        caller_Code_SHA256=hashlib.sha256(body['bytes']).hexdigest()))
    require(callsites==_callsites(),'Complete original call/fetch Code, CP and PC coverage differs')
    fields=[]
    for name,fid,descriptor,is_ref in FIELDS:
        declarations_in_CF=[f for f in raw.fields if(f['name'],f['descriptor'])==(name,descriptor)]
        require(len(declarations_in_CF)==1,'Original inherited field declaration differs')
        row,=[r for r in field_domain['normal_FMAPs']if r['field_id']==fid]
        require(row['name']==name and row['source_original_field_table_exact']and row['thunk_binds_current_RTYP']and
            row['nonrelocation_thunk_bytes_equal'],'Current real FMAP authority differs')
        require(row['exact_three_named_COFF_relocations']==[[3,'boom_batch_field_record'+str(fid),4],
            [10,'boom_runtime_type_map',4],[15,'boom_field_address',4]],'Actual FMAP/current RTYP named joins differ')
        header=_hex(row['FMAP32_hex'],32,'Complete FMAP32 required')
        require(struct.unpack_from('<6I',header)==(0x464d4150,1,4,8,int(is_ref),0),'FMAP width/reference/header differs')
        expected=[dict(receiver_class=typ,offset=(40 if typ==4663 else 48)if name=='mode'else
            {'thread':8,'contScope':24,'continuation':32}[name])for typ in(4663,4664,4667,4669)]
        require(row['rows']==expected,'Original inherited subtype-specific offsets differ')
        fields.append(dict(name=name,field_id=fid,descriptor=descriptor,width=8,reference=is_ref,rows=copy.deepcopy(expected)))
    rtyp=_hex(field_domain['current_RTYP_header_hex'],48,'RTYP48 header required')
    jcls=_hex(callback_machine['current_JCLS_header_hex'],144,'JCLS144 header required')
    trace=_hex(callback_machine['current_TracePool_header_hex'],48,'TracePool48 header required')
    require(struct.unpack_from('<2I',rtyp)==(0x52545950,2)and struct.unpack_from('<2I',jcls)==(0x4a434c53,1)and
        struct.unpack_from('<2I',trace)==(0x5452504c,3),'Current runtime ABI differs')
    rows,cap=struct.unpack_from('<2I',rtyp,8)
    require((rows,cap,struct.unpack_from('<I',trace,16)[0])==(106097,111983,506990)and struct.unpack_from('<I',jcls,12)[0]==cap and
        field_domain['MHRM_Q16_equals_JCLS_Q48']and
        field_domain['MHRM_Q16_ADDR64_target']=='boom_heap_ptr','Current heap/type/Trace domain join differs')
    require(typed['source_native_UID'], 'Typed source identity required')
    require((typed['source_native_UID'],typed['source_direct_caller_UID'],typed['source_direct_call_PC'],typed['CP'])==
        (43032,43030,39,298)and typed['raw8_and_operand8_and_RAX_cross_checks'],'Typed request source identity differs')
    receiver,frames=typed['actual_receiver'],typed['actual_frames_array']
    require((receiver['type_id'],receiver['kind'],receiver['payload'],receiver['refs'],receiver['shift'])==(4664,0,72,6,0),
        'Observed receiver is outside the proven normal CallerClassFinder layout')
    require((frames['type_id'],frames['kind'],frames['payload'],frames['refs'],frames['shift'])==(58158,2,64,8,3)and
        typed['array_length']==8 and typed['reserved_elements_0_and_1']==[0,0],'Observed normal Class array domain differs')
    argv=typed['rawargv']
    require(len(argv)==8 and argv[0]==receiver['oop']and argv[7]==frames['oop']and argv[1]==6 and argv[2]>=0 and
        argv[3]==argv[4]==0 and argv[5]>0 and argv[6]>=2 and argv[5]+argv[6]<=typed['array_length'],
        'Observed class-only request bounds/mode/continuation differ')
    observed_fields=typed['receiver_source_fields']
    for field in fields:
        value=observed_fields[field['name']]
        require(value['field_id']==field['field_id']and value['offset']==next(r['offset']for r in field['rows']if r['receiver_class']==4664)
            and value['width']==8 and value['reference']==field['reference'],'Observed receiver field is not its original FMAP slot')
    require(observed_fields['mode']['value']==argv[1]and observed_fields['thread']['value']!=0 and
        observed_fields['contScope']['value']==observed_fields['continuation']['value']==0,
        'Observed receiver mode/Thread/continuation differs from native argv')
    require(not typed['callback_or_stackwalk_implementation_executed']and not typed['program_code_Context_heap_or_metadata_written'],
        'Typed observation must not be relabelled as callback execution')
    authorities={key:artifact(value)for key,value in source_refs.items()}
    require(set(authorities)==AUTHORITY_KEYS,
        'Complete explicit source authorities required')
    require(authorities['Classfile']['digest']['sha256']==hashlib.sha256(raw_class).hexdigest(),'Class Artifact differs')
    model=dict(schema='source_bound_current_Class_only_StackWalker_v1',actual_build=build,source_refs=authorities,
        declarations=declarations,callsites=callsites,owner=4663,owner_Class_SHA256=hashlib.sha256(raw_class).hexdigest(),
        callback=dict(uid=43024,slot=13,name='doStackWalk',descriptor='(JIIII)Ljava/lang/Object;',access=2,
            Code_bytes=82,Code_SHA256=CALLBACK_SHA,entry_symbol='boom_m43024',Frame_flags=0,current_entry_and_Frame_provided=True),
        fields=fields,pool_symbol=POOL,service_symbol=SERVICE,pool_bytes=144,pool_ABI=1,skip_prefix_type_IDs=PREFIX_IDS.copy(),
        pointer_bindings={str(k):v for k,v in POINTER_BINDINGS.items()},
        current_dimensions=dict(RTYP_ABI=2,RTYP_rows=rows,type_capacity=cap,JCLS_bytes=144,TracePool_ABI=3,
            TracePool_rows=struct.unpack_from('<I',trace,16)[0],TraceNode_ABI=2,TraceNode_bytes=48,TraceRow_bytes=32),
        class_array_type=58158,BaseVirtualThread_type=4460,CallerClassFinder_type=4664,supported_mode=6,START_POS=2,
        class_array_and_receiver_observed=True,observed_example=dict(mode=6,batch_count=argv[5],start_index=argv[6],array_length=typed['array_length']),
        original_43005_replaced_or_generated=False,original_Java_Code_or_new_UID_generated=False,
        original_callback_execution_verified=False,registered=False,runtime_admission=False,
        GC_policy='explicit quiescence; no automatic GC; real callback roots/GC need independent admission',
        generated_hidden_native_and_caller_sensitive_kernel_policy_not_widened=True)
    validate_model(model)
    return model


def validate_model(model):
    require(model.get('schema')=='source_bound_current_Class_only_StackWalker_v1','Current original-source model required')
    require(model['owner']==4663 and model['pool_symbol']==POOL and model['service_symbol']==SERVICE and
        model['pool_bytes']==144 and model['pool_ABI']==1 and model['supported_mode']==6 and model['START_POS']==2,
        'Fixed source protocol ABI differs')
    require(model['skip_prefix_type_IDs']==PREFIX_IDS and model['class_array_type']==58158 and
        model['BaseVirtualThread_type']==4460 and model['CallerClassFinder_type']==4664,'Original source type identities differ')
    require(model['declarations']==[dict(uid=u,slot=s,name=n,descriptor=d,access=0x102,Frame_flags=32,Code=None,operation=o)
        for u,s,n,d,o in DECLS],'Only the two exact original instance natives may be emitted')
    cb=model['callback']
    require(cb==dict(uid=43024,slot=13,name='doStackWalk',descriptor='(JIIII)Ljava/lang/Object;',access=2,
        Code_bytes=82,Code_SHA256=CALLBACK_SHA,entry_symbol='boom_m43024',Frame_flags=0,current_entry_and_Frame_provided=True),
        'Real private Java callback may not be replaced by a fixture or Code0 body')
    require(model['fields']==_fields(),'Complete four original field/FMAP identities and subtype offsets required')
    require(model['callsites']==_callsites(),'Original caller Code/CP/PC identity required')
    require(model['owner_Class_SHA256']==CLASS_SHA and artifact(model['actual_build'])['digest']==dict(size=8793,sha256=PARENT_SHA),
        'Current parent and original Class identity required')
    require(model['current_dimensions']==dict(RTYP_ABI=2,RTYP_rows=106097,type_capacity=111983,JCLS_bytes=144,
        TracePool_ABI=3,TracePool_rows=506990,TraceNode_ABI=2,TraceNode_bytes=48,TraceRow_bytes=32),
        'Current RTYP/JCLS/Trace dimensions differ')
    require(model['pointer_bindings']=={str(k):v for k,v in POINTER_BINDINGS.items()},'Current SWCP pointer/source binding differs')
    require(not model['original_43005_replaced_or_generated']and not model['original_Java_Code_or_new_UID_generated']and
        not model['original_callback_execution_verified']and not model['registered']and not model['runtime_admission'],
        'Source projection is not runtime or callback admission')
    require(set(model['source_refs'])==AUTHORITY_KEYS,'Complete explicit source authorities required')
    for value in model['source_refs'].values():artifact(value)
    require(model['source_refs']['Classfile']['digest']==dict(size=8801,sha256=CLASS_SHA),'Original Classfile Artifact differs')
    return model


def pool_assembly(model):
    validate_model(model)
    procs=[f"boom_field_map{row['field_id']}"for row in model['fields']]+['boom_m43024']
    data=['boom_heap_ptr','boom_trace_pool','boom_java_class_pool','boom_provider_thread_registry','boom_runtime_type_map',
        'boom_t4663','boom_t58158','boom_t4460','boom_t4664']
    text='option casemap:none\n'+''.join('EXTERN '+name+':PROC\n'for name in sorted(procs))
    text+=''.join('EXTERN '+name+':BYTE\n'for name in sorted(data))
    text+='.const\nALIGN 4\nboom_stack_walk_skip_classes LABEL DWORD\n DWORD '+','.join(map(str,PREFIX_IDS))+'\n'
    text+='ALIGN 8\nPUBLIC '+POOL+'\n'+POOL+' DWORD 053574350h,1,1,128\n'
    for name in data[:5]+['boom_t4663','boom_t58158','boom_stack_walk_skip_classes']:text+=' QWORD OFFSET '+name+'\n'
    text+=' DWORD 4,0\n'
    for name in procs:text+=' QWORD OFFSET '+name+'\n'
    text+=' QWORD OFFSET boom_t4460,OFFSET boom_t4664\nEND\n'
    return text,sorted(procs+data)


def _facade(uid,operation,frame_api):
    source=frame_api.native_adapter(uid,4663,POOL,SERVICE,operation)
    # Keep standard ensure, Trace node/row and native identity; add32 save bytes.
    for before,after,count in [('sub rsp,120','sub rsp,152',1),('.allocstack 120','.allocstack 152',1),('add rsp,120','add rsp,152',2)]:
        require(source.count(before)==count,'Standard native Frame adapter allocation changed')
        source=source.replace(before,after)
    anchor=f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_zero\n'
    require(source.count(anchor)==2,'Standard native Context guard boundaries changed')
    source=source.replace(anchor,anchor+f' cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n',1)
    anchor=f' jnz boom_m{uid}_entered_error\n mov rcx,QWORD PTR [rsp+32]\n'
    require(source.count(anchor)==1,'Standard trace-enter call boundary changed')
    source=source.replace(anchor,anchor+f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_entered_error\n cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_entered_error\n',1)
    anchor=f' test eax,eax\n jnz boom_m{uid}_zero\n mov rcx,QWORD PTR [rsp+32]\n'
    require(source.count(anchor)==1,'Standard Class ensure boundary changed')
    source=source.replace(anchor,anchor+f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_zero\n cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n',1)
    anchor=f'boom_m{uid}_leave:\n mov QWORD PTR [rsp+48],rax\n'
    extra=(' mov r10,QWORD PTR [rsp+32]\n movdqu xmm0,XMMWORD PTR [r10]\n movdqu XMMWORD PTR [rsp+104],xmm0\n'
        ' movdqu xmm0,XMMWORD PTR [r10+16]\n movdqu XMMWORD PTR [rsp+120],xmm0\n')
    require(source.count(anchor)==1,'Standard native finally boundary changed');source=source.replace(anchor,anchor+extra,1)
    anchor=f' dec DWORD PTR [rcx+12]\n cmp DWORD PTR [rcx],0\n jne boom_m{uid}_zero\n'
    extra=(f' cmp DWORD PTR [rsp+104],0\n jne boom_m{uid}_restore_first\n'
        f' cmp QWORD PTR [rsp+120],0\n jne boom_m{uid}_restore_first\n'
        f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_zero\n cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n')
    require(source.count(anchor)==1,'Standard native trace-leave return boundary changed')
    source=source.replace(anchor,' dec DWORD PTR [rcx+12]\n'+extra,1)
    anchor=f'boom_m{uid}_limit:\n'
    extra=(f'boom_m{uid}_restore_first:\n sub DWORD PTR [rsp+116],1\n'
        ' movdqu xmm0,XMMWORD PTR [rsp+104]\n movdqu XMMWORD PTR [rcx],xmm0\n'
        f' movdqu xmm0,XMMWORD PTR [rsp+120]\n movdqu XMMWORD PTR [rcx+16],xmm0\n jmp boom_m{uid}_zero\n')
    require(source.count(anchor)==1,'Standard native error label changed');source=source.replace(anchor,extra+anchor,1)
    return source


def native_assembly(model,*,frame_api):
    validate_model(model)
    procs=['boom_class_ensure32','boom_trace_enter','boom_trace_leave',SERVICE]
    data=['boom_class4663','boom_trace_pool',POOL,'boom_trace_method43032','boom_trace_method43033']
    text='option casemap:none\n'+''.join('EXTERN '+name+':PROC\n'for name in sorted(procs))
    text+=''.join('EXTERN '+name+':BYTE\n'for name in sorted(data))
    for uid,_,_,_,operation in DECLS:
        text+=f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n'+_facade(uid,operation,frame_api)
    return text+'END\n',sorted(procs+data)


def _class_only_calls(kernel):
    # The class-only build never defines SW_FRAME_INFO. Its client helper
    # is local to the combined client image, not an external runtime import.
    require(not re.search(r'(?im)^\s*SW_FRAME_INFO\b', kernel), 'Unexpected frame mode definition')
    calls = set()
    client_frames = False
    for line in kernel.splitlines():
        instruction = line.strip()
        if instruction == 'IFDEF SW_FRAME_INFO':
            client_frames = True
        elif instruction in ('ELSE', 'ENDIF'):
            client_frames = False
        elif match := re.fullmatch(r'call\s+(\w+)', instruction):
            if not (client_frames and match[1] == 'sw_client_frame'):
                calls.add(match[1])
    return calls


def runtime_assembly(kernel):
    require(isinstance(kernel,str)and kernel.strip(),'Explicit current kernel source required')
    definitions=set(re.findall(r'(?m)^(\w+) PROC\b',kernel))
    calls=_class_only_calls(kernel)-definitions
    require(calls==set(RUNTIME_PROCS),'Kernel external call interface differs')
    require(set(re.findall(r'(?m)^PUBLIC (\w+)\s*$',kernel))==
        {SERVICE,'boom_stack_walk_active_count','boom_stack_walk_counters'},'Kernel exports differ')
    require(not re.search(r'(?m)^'+POOL+r'\b',kernel),'Readonly pool must have one separate provider')
    equates='SW_SUPPORTED_MODE EQU 6\nSW_BUFFER_START EQU 2\nSW_NATIVE_FIRST EQU 43032\nSW_NATIVE_FETCH EQU 43033\n'
    text='option casemap:none\n'+''.join('EXTERN '+name+':PROC\n'for name in sorted(calls))+equates+kernel
    return text.rstrip()+'\nEND\n'
