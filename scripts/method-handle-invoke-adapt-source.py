"""Source-bound MethodHandle.invoke requests for the separate ASM adapter.

The source declaration remains invoke. The embedded strict1 request and kind6
BSGN2 describe execution/normalization only; neither is a new Java declaration,
an intrinsic identity, a cache entry, or evidence that a target has executed.
Readers, loader resolution and the verified native canonicalizer are explicit.
"""
import copy
import hashlib
import re
import struct


MAX_USER_ARGUMENTS = 8
HANDLER = 'boom_mhn_invoke_adapt_external'
AS_TYPE_SHA256 = '9474923aec7980b4f8e4095359f09955c1e830583740ac1c46ad74401a66f020'


def require(value, message):
    if not value:
        raise ValueError(message)


def uint(value, bits, message):
    require(type(value) is int and 0 <= value < (1 << bits), message)
    return value


def symbol(value):
    require(isinstance(value, str) and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', value),
            'Explicit assembly symbol required')
    return value


def artifact(value):
    require(isinstance(value, dict) and isinstance(value.get('path'), str) and value['path'],
            'Explicit source artifact required')
    digest = value.get('digest', {})
    uint(digest.get('size'), 64, 'Source artifact size required')
    require(isinstance(digest.get('sha256'), str) and re.fullmatch(r'[0-9a-f]{64}', digest['sha256']),
            'Source artifact SHA256 required')
    return value


def reference_descriptor(descriptor):
    """Parse full reference descriptors without erasing source types."""
    require(isinstance(descriptor, str) and descriptor.startswith('('), 'Method descriptor required')

    def one(at):
        start = at
        while at < len(descriptor) and descriptor[at] == '[':
            at += 1
        dimensions = at - start
        require(dimensions <= 255 and at < len(descriptor), 'Invalid reference descriptor')
        if descriptor[at] == 'L':
            end = descriptor.find(';', at)
            require(end > at + 1, 'Invalid reference descriptor')
            name = descriptor[at + 1:end]
            require(not any(c in name for c in '.;[()\0') and all(name.split('/')),
                    'Invalid reference class name')
            at = end + 1
        else:
            require(dimensions > 0 and descriptor[at] in 'ZBCSIJFD',
                    'Invoke adaptation currently requires reference parameters and result; scalar/void rejected')
            at += 1
        return descriptor[start:at], at

    parameters, at = [], 1
    while at < len(descriptor) and descriptor[at] != ')':
        value, at = one(at)
        parameters.append(value)
    require(at < len(descriptor) and descriptor[at] == ')', 'Unterminated method descriptor')
    result, at = one(at + 1)
    require(at == len(descriptor), 'Trailing method descriptor data')
    require(len(parameters) <= MAX_USER_ARGUMENTS, 'Invoke adapter user argument limit is8')
    return parameters, result


def _bspc(bspc, sorts):
    require(isinstance(sorts, bytes), 'Immutable type-sort bytes required')
    cap = uint(bspc['type_capacity'], 32, 'Type capacity required')
    require(cap > 0 and len(sorts) == cap, 'Exact type-sort span required')
    for key in ('source_epoch', 'namespace_token'):
        require(uint(bspc[key], 64, 'Source epoch/namespace required') > 0, 'Nonzero source epoch/namespace required')
    obj = uint(bspc['canonical_type_ids']['Object'], 32, 'Canonical Object ID required')
    require(obj < cap and sorts[obj] == 1, 'Canonical Object must be a provided reference')
    if 'type_sort_table' in bspc:
        require(bspc['type_sort_table']['digest'] == dict(size=len(sorts), sha256=hashlib.sha256(sorts).hexdigest()),
                'Type-sort source artifact differs')
    return cap, obj


def _source_class(row, raw, ir_api):
    require(isinstance(raw, bytes) and hashlib.sha256(raw).hexdigest() == row['origin']['sha256'],
            'Locked original Class bytes differ')
    source = ir_api.Source(raw)
    require((source.name, source.access, len(source.methods)) == (row['name'], row['access'], len(row['method_ids'])),
            'Original Class identity/ownership differs')
    uint(row['id'], 32, 'Original Class ID required')
    require(len(set(row['method_ids'])) == len(row['method_ids']), 'Unique original method UIDs required')
    return source


def _selected(caller, uid, method, code, selected_methods):
    expected = dict(class_id=caller['id'], name=method['name'], descriptor=method['descriptor'],
                    source_sha256=caller['origin']['sha256'], code_sha256=hashlib.sha256(code['bytes']).hexdigest())
    actual = selected_methods.get(str(uid))
    require(actual is not None and all(actual.get(k) == v for k, v in expected.items()),
            'Original caller Code is not selected with exact identity')
    return expected


def project_site(caller, raw_class, method_handle, raw_handle, constant, opcode, selected_methods,
                 bspc, sorts, *, ir_api, frame_api, split_descriptor, resolve_type, canonicalize):
    """Validate one actual invoke CP and preserve every selected original use."""
    require(type(constant) is int and 0 < constant < 65536 and opcode == 182, 'Original invokevirtual CP/opcode required')
    source = _source_class(caller, raw_class, ir_api)
    holder = _source_class(method_handle, raw_handle, ir_api)
    require(holder.name == 'java/lang/invoke/MethodHandle' and
            method_handle['origin']['loader'] == 'bootstrap' and method_handle['origin']['source_id'] == 'jdk:java.base',
            'Original bootstrap MethodHandle declaration holder required')
    member = source.member(constant)
    require(member['owner'] == holder.name and member['name'] == 'invoke' and not member['interface'],
            'Original instance MethodHandle.invoke CP required; exact/basic are separate source domains')
    declarations = [(i, m) for i, m in enumerate(holder.methods) if m['name'] == 'invoke']
    require(len(declarations) == 1, 'Unique original invoke declaration required')
    slot, declaration = declarations[0]
    uid = uint(method_handle['method_ids'][slot],32,'Original declaration UID required')
    require(declaration['descriptor'] == '([Ljava/lang/Object;)Ljava/lang/Object;' and
            declaration['access'] == 0x191 and holder.code(declaration) is None,
            'Original public final native varargs invoke Code0 declaration differs')
    _, frames = frame_api.original_methods(raw_handle)
    annotations = frames[slot]['annotations']
    require('Ljava/lang/invoke/MethodHandle$PolymorphicSignature;' in annotations,
            'Original PolymorphicSignature annotation required')
    parameters, result = reference_descriptor(member['descriptor'])
    require(split_descriptor(member['descriptor']) == (parameters, result), 'Independent full descriptor parser differs')
    cap, obj = _bspc(bspc, sorts)
    ids = [resolve_type(caller['origin']['loader'], value) for value in parameters]
    ret = resolve_type(caller['origin']['loader'], result)
    require(all(type(i) is int and 0 <= i < cap and sorts[i] == 1 for i in [*ids, ret]),
            'Full caller reference type must be provided in the bound source namespace')
    uses = []
    for mid, method in zip(caller['method_ids'], source.methods):
        code = source.code(method)
        if not code:
            continue
        pcs = [inst['pc'] for inst in ir_api.stream(code['bytes']) if inst['opcode'] == opcode and
               isinstance(inst['operand'], dict) and inst['operand'].get('Constant') == constant]
        if pcs:
            uses.append(dict(UID=mid, PCs=pcs, **_selected(caller, mid, method, code, selected_methods)))
    require(uses, 'No selected original instruction uses this invoke CP')
    raw = canonicalize(6, ids, ret)
    require(isinstance(raw, bytes), 'Verified canonicalizer must return immutable complete BSGN2 bytes')
    suffix = str(caller['id']) + '_' + str(constant) + '_' + str(opcode)
    model = dict(schema='source_bound_MethodHandle_invoke_adapt_site_v1', caller=copy.deepcopy(caller),
        label='boom_batch_call_' + suffix, request_symbol='boom_mhn_invoke_request_' + suffix,
        parameter_vector_symbol='boom_mhn_invoke_types_' + suffix, normalization_symbol='boom_mhn_invoke_basic_shape_' + suffix,
        strict_shadow_symbol='boom_mhn_invoke_strict_shadow_' + suffix,
        constant=constant, opcode=opcode, name='invoke', descriptor=member['descriptor'],
        original_native_declaration=dict(UID=uid, holder=method_handle['id'], slot=slot, name='invoke',
            access=declaration['access'], descriptor=declaration['descriptor'], annotations=list(annotations), Code=None),
        original_declaration_holder=copy.deepcopy(method_handle), original_selected_uses=uses,
        full_parameter_descriptors=parameters, full_return_descriptor=result,
        full_parameter_type_IDs=ids, full_return_type_ID=ret, user_argument_count=len(ids), raw_argument_count=1+len(ids),
        source_epoch=bspc['source_epoch'], namespace_token=bspc['namespace_token'], type_capacity=cap,
        canonical_Object_type_ID=obj, canonical_BSGN_hex=raw.hex(), canonical_BSGN_SHA256=hashlib.sha256(raw).hexdigest(),
        normalization_only_kind=6, normalization_is_intrinsic_identity=False,
        strict_shadow=dict(mode=1, full_parameter_type_IDs=list(ids), full_return_type_ID=ret,
            caller_type_ID=caller['id'], constant=constant, source_epoch=bspc['source_epoch'], namespace_token=bspc['namespace_token'], reserved=0),
        handler=HANDLER, operation=3, full_live_type_equality_required_for_fast_path=True,
        mismatch_uses_original_Java_asType_then_strict_exact=True, Source_declaration_is_callable_target=False,
        new_Java_Code_or_numeric_UID=False, new_RMN_cache_record_or_root=False, source_name_relabelled_as_exact=False)
    validate_model(model)
    return model


def validate_model(model):
    require(model.get('schema') == 'source_bound_MethodHandle_invoke_adapt_site_v1', 'Explicit invoke source model required')
    args, result = reference_descriptor(model['descriptor'])
    require(model['name'] == 'invoke' and model['opcode'] == 182 and model['operation'] == 3 and model['handler'] == HANDLER,
            'Invoke source identity/operation/handler differs')
    require(args == model['full_parameter_descriptors'] and result == model['full_return_descriptor'], 'Full source descriptors differ')
    ids, ret = model['full_parameter_type_IDs'], model['full_return_type_ID']
    cap, obj = uint(model['type_capacity'],32,'Type capacity required'), uint(model['canonical_Object_type_ID'],32,'Canonical Object required')
    require(0 < cap and obj < cap and len(ids) == len(args) == model['user_argument_count'] and
            model['raw_argument_count'] == len(ids)+1, 'Full caller argument population differs')
    require(all(type(i) is int and 0 <= i < cap for i in [*ids,ret]), 'Unprovided full source type')
    caller = uint(model['caller']['id'],32,'Caller ID required')
    cp = uint(model['constant'],16,'Original CP required')
    require(cp > 0, 'Original CP required')
    suffix = str(caller)+'_'+str(cp)+'_182'
    for field, prefix in [('label','boom_batch_call_'),('request_symbol','boom_mhn_invoke_request_'),
                          ('parameter_vector_symbol','boom_mhn_invoke_types_'),('normalization_symbol','boom_mhn_invoke_basic_shape_'),
                          ('strict_shadow_symbol','boom_mhn_invoke_strict_shadow_')]:
        require(symbol(model[field]) == prefix+suffix, 'Source symbol identity differs')
    epoch, namespace = [uint(model[k],64,'Epoch/namespace required') for k in ('source_epoch','namespace_token')]
    require(epoch and namespace, 'Epoch/namespace must be nonzero')
    shadow = dict(mode=1, full_parameter_type_IDs=ids, full_return_type_ID=ret, caller_type_ID=caller,
                  constant=cp, source_epoch=epoch, namespace_token=namespace, reserved=0)
    require(model['strict_shadow'] == shadow and not model['source_name_relabelled_as_exact'], 'Operational strict1 shadow differs from full invoke source')
    decl = model['original_native_declaration']
    holder = model['original_declaration_holder']
    require(holder['name']=='java/lang/invoke/MethodHandle' and holder['origin']['loader']=='bootstrap' and
            holder['origin']['source_id']=='jdk:java.base', 'Original declaration holder differs')
    slot = uint(decl['slot'],32,'Original declaration slot required')
    require(decl['holder']==holder['id'] and slot<len(holder['method_ids']) and
            uint(decl['UID'],32,'Original declaration UID required')==holder['method_ids'][slot],
            'Original declaration UID/slot differs')
    require(decl['name']=='invoke' and decl['Code'] is None and decl['access']==0x191 and
            decl['descriptor']=='([Ljava/lang/Object;)Ljava/lang/Object;' and
            'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;' in decl['annotations'], 'Original invoke declaration identity differs')
    require(model['original_selected_uses'] and all(u['class_id']==caller and u['PCs'] for u in model['original_selected_uses']),
            'Original selected Code uses required')
    try:
        raw=bytes.fromhex(model['canonical_BSGN_hex'])
    except (TypeError,ValueError) as error:
        raise ValueError('Invalid complete normalization key') from error
    require(len(raw)==64+4*len(ids), 'Complete BSGN2 no-tail extent differs')
    require(struct.unpack_from('<8I2Q2IQ',raw)==(0x4e475342,2,64,len(raw),6,len(ids),len(ids),obj,epoch,namespace,cap,1,0),
            'BSGN2 normalization header/namespace/capacity differs')
    require(list(struct.unpack_from('<'+'I'*len(ids),raw,64)) == [obj]*len(ids), 'Reference normalization payload differs')
    require(hashlib.sha256(raw).hexdigest()==model['canonical_BSGN_SHA256'], 'Complete BSGN2 hash differs')
    require(model['normalization_only_kind']==6 and not model['normalization_is_intrinsic_identity'] and
            not model['Source_declaration_is_callable_target'] and not model['new_RMN_cache_record_or_root'] and
            not model['new_Java_Code_or_numeric_UID'] and
            model['full_live_type_equality_required_for_fast_path'] and model['mismatch_uses_original_Java_asType_then_strict_exact'],
            'Normalization or original Java adaptation scope differs')
    return raw


def project_pool(method_handle, raw_handle, selected_methods, call_target, bspc, *, ir_api, symbols):
    """Lock the actual final Java asType entry; factories remain in old MHFE."""
    source=_source_class(method_handle,raw_handle,ir_api)
    require(method_handle['id']==4941 and source.name=='java/lang/invoke/MethodHandle' and
            method_handle['origin']['loader']=='bootstrap' and method_handle['origin']['source_id']=='jdk:java.base',
            'Original asType holder required')
    require(len(source.methods)>12 and method_handle['method_ids'][12]==46754, 'Original asType UID/slot differs')
    method=source.methods[12];code=source.code(method)
    require(method['name']=='asType' and method['descriptor']=='(Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;' and
            method['access']==17 and code is not None and len(code['bytes'])==32 and
            hashlib.sha256(code['bytes']).hexdigest()==AS_TYPE_SHA256, 'Original final asType Code differs')
    _selected(method_handle,46754,method,code,selected_methods)
    require(all(type(call_target.get(k))is int for k in ('UID','holder','modifiers','state')) and
            all(call_target.get(k)==v for k,v in dict(UID=46754,holder=4941,modifiers=17,state=1,entry_symbol='boom_m46754').items())
            and (call_target.get('pending_symbol') is None or type(call_target.get('pending_symbol'))is int and call_target['pending_symbol']==0),
            'Current asType raw entry is not ready or differs')
    artifact(call_target['source_proof'])
    require(set(symbols)=={'pool','exact_pool','method_pool','bspc','call_targets'}, 'Explicit five pool symbols required')
    for value in symbols.values():symbol(value)
    require(len(set(symbols.values()))==len(symbols) and 'boom_m46754'not in symbols.values(),'Distinct pool symbols required')
    return dict(schema='MHIA128_source_bound_invoke_adapt_pool_v1',symbols=copy.deepcopy(symbols),
        source_epoch=bspc['source_epoch'],namespace_token=bspc['namespace_token'],maximum_user_arguments=8,
        asType=dict(UID=46754,holder=4941,slot=12,modifiers=17,entry_symbol='boom_m46754',code_sha256=AS_TYPE_SHA256,
                    source_Class_sha256=method_handle['origin']['sha256'],source_proof=copy.deepcopy(call_target['source_proof'])),
        raw_factory_and_full_type_checks_stay_in_old_MHFE=True,new_persistent_roots=[])


def _pool(pool):
    require(pool.get('schema')=='MHIA128_source_bound_invoke_adapt_pool_v1' and pool['maximum_user_arguments']==8,
            'Explicit MHIA128/1 pool required')
    require(set(pool['symbols'])=={'pool','exact_pool','method_pool','bspc','call_targets'},'Explicit five pool symbols required')
    for value in pool['symbols'].values():symbol(value)
    require(len(set(pool['symbols'].values()))==5 and 'boom_m46754'not in pool['symbols'].values(),'Distinct pool symbols required')
    for key in ('source_epoch','namespace_token'):require(uint(pool[key],64,'Pool epoch/namespace required')>0,'Nonzero pool epoch/namespace required')
    require(all(pool['asType'].get(k)==v for k,v in dict(UID=46754,holder=4941,slot=12,modifiers=17,
        entry_symbol='boom_m46754',code_sha256=AS_TYPE_SHA256).items()),'Bound original asType source entry differs')
    artifact(pool['asType']['source_proof'])
    require(pool['new_persistent_roots']==[] and pool['raw_factory_and_full_type_checks_stay_in_old_MHFE'], 'Unexpected factory or roots in adapter pool')
    return pool['symbols']


def data_assembly(models, pool):
    """Render one readonly pool, MHIV128 requests, strict shadows and BSGN2."""
    require(isinstance(models,list) and models,'Nonempty explicit invoke models required')
    symbols=_pool(pool)
    require(len({m['label']for m in models})==len(models),'Unique invoke CP labels required')
    imports=[symbols[k]for k in ('exact_pool','method_pool','bspc','call_targets')]+['boom_m46754']
    require(len(set(imports))==5,'Distinct original service dependencies required')
    definitions=[symbols['pool']]+[m[k]for m in models for k in ('request_symbol','parameter_vector_symbol','normalization_symbol','strict_shadow_symbol')]
    require(len(set(definitions))==len(definitions) and not set(definitions)&set(imports), 'Readonly symbols collide with source imports or another definition')
    text=['option casemap:none',*('EXTERN '+s+(':PROC'if s=='boom_m46754'else':BYTE')for s in sorted(imports)),
        '.const','ALIGN 8','PUBLIC '+symbols['pool'],symbols['pool']+' DWORD 04149484Dh,1,128,8',
        ' QWORD OFFSET '+symbols['exact_pool']+',OFFSET '+symbols['method_pool']+',OFFSET boom_m46754',
        ' DWORD 46754,4941,12,17',' QWORD '+str(pool['source_epoch'])+','+str(pool['namespace_token'])+
        ',OFFSET '+symbols['bspc']+',OFFSET '+symbols['call_targets'],' DWORD 1,0',' QWORD 0,0,0,0']
    for model in models:
        raw=validate_model(model)
        require(all(model[k]==pool[k]for k in ('source_epoch','namespace_token')),'Pool/site epoch/namespace differs')
        args=model['full_parameter_type_IDs'];vector=model['parameter_vector_symbol'];key=model['normalization_symbol']
        request=model['request_symbol'];shadow=model['strict_shadow_symbol']
        if args:
            text+=['ALIGN 8',vector+' DWORD '+','.join(map(str,args))]
        span='OFFSET '+vector if args else '0'
        text+=['ALIGN 8',key+' LABEL BYTE']
        text+=[' BYTE '+','.join(map(str,raw[i:i+16]))for i in range(0,len(raw),16)]
        text+=['ALIGN 8','PUBLIC '+request,request+' DWORD 05649484Dh,1,128,3',
            ' DWORD '+','.join(map(str,[len(args),model['full_return_type_ID'],model['caller']['id'],model['constant']])),
            ' QWORD '+span,' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token'])+',OFFSET '+key,
            shadow+' LABEL BYTE',' DWORD 04953484Dh,1,64,1',
            ' DWORD '+','.join(map(str,[len(args),model['full_return_type_ID'],model['caller']['id'],model['constant']])),
            ' QWORD '+span,' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token'])+',0']
    return '\n'.join(text+['END','']),sorted(imports)


def wrapper_assembly(model, *, pool_symbol='boom_mhn_invoke_adapt_pool'):
    validate_model(model);symbol(pool_symbol)
    require(pool_symbol!=model['label'],'Wrapper symbol collides with its source label')
    imports=sorted([model['request_symbol'],pool_symbol,HANDLER])
    require(len(set(imports))==3,'Distinct wrapper imports required')
    text='option casemap:none\n'+''.join('EXTERN '+s+(':PROC'if s==HANDLER else':BYTE')+'\n'for s in imports)
    label=model['label']
    text+='PUBLIC '+label+'\n.code\n'+label+' PROC FRAME\n .endprolog\n lea r8,'+model['request_symbol']+'\n lea r9,'+pool_symbol+'\n jmp '+HANDLER+'\n'+label+' ENDP\nEND\n'
    return text,imports


def runtime_assembly(kernel):
    """Wrap the owned native fragment without changing one executable byte."""
    require(isinstance(kernel,str) and kernel.endswith('\n') and '.code\n' in kernel,
            'Complete native kernel fragment required')
    require(re.findall(r'(?m)^PUBLIC (\w+)$',kernel)==[HANDLER] and
            not re.search(r'(?m)^(?:EXTERN|END\s*$|\.data\b|\.const\b|\.rdata\b)',kernel),
            'One code-only public adapter fragment required')
    functions=['boom_class_ensure32','boom_heap_contains','boom_java_class_load','boom_java_class_typeid',
        'boom_mhn_basic_signature_invoke_basic','boom_mhn_invoke_exact_external',
        'boom_mhn_method_owner_enter','boom_mhn_method_owner_leave','boom_mhn_method_scratch_acquire',
        'boom_mhn_method_scratch_set','boom_mhn_method_scratch_release','boom_object_check',
        'boom_runtime_instanceof','boom_runtime_row','boom_typed_multi_new']
    data=['boom_mhn_invoke_adapt_pool','boom_mhn_invoke_exact_pool']
    prefix='option casemap:none\n'+''.join('EXTERN '+s+':PROC\n'for s in sorted(functions))
    prefix+=''.join('EXTERN '+s+':BYTE\n'for s in sorted(data))
    text=prefix+kernel+'\nEND\n'
    require(text[len(prefix):-5]==kernel,'Complete native source inverse differs')
    return text
