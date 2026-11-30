"""Pure original-CP signature-polymorphic source and thin raw-argv wrappers.

Readers/resolvers/canonicalizers are explicit verified dependencies. No source
selection, Java field, RMN, cache entry or target code is manufactured here.
"""
import hashlib
import re
import struct


def require(value,message):
    if not value:raise ValueError(message)


def symbol(value):
    require(isinstance(value,str) and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',value),'Assembler symbol required')
    return value


def project_site(caller,raw_class,method_handle,raw_handle,constant,opcode,selected_methods,
                 bspc,sorts,*,ir_api,frame_api,split_descriptor,resolve_type,canonicalize):
    """Verify an original used CP and preserve its full signature separately.

    canonicalize(kind,argument_IDs,return_ID) supplies complete source-bound BSGN
    bytes. The producer must independently check them against the production
    basic-signature kernel; this API never assumes a cached/published record.
    """
    require(type(constant) is int and 0<constant<65536 and opcode in (182,184),'Original CP/opcode required')
    for cls,raw in ((caller,raw_class),(method_handle,raw_handle)):
        require(isinstance(raw,bytes) and hashlib.sha256(raw).hexdigest()==cls['origin']['sha256'],
            'Locked original Class bytes differ')
    require(method_handle['name']=='java/lang/invoke/MethodHandle' and method_handle['origin']['loader']=='bootstrap'
        and method_handle['origin']['source_id']=='jdk:java.base','Original MethodHandle declaration holder required')
    original=ir_api.Source(raw_class);holder=ir_api.Source(raw_handle)
    require((original.name,original.access,len(original.methods))==(caller['name'],caller['access'],len(caller['method_ids'])),
        'Original caller Class identity/ownership differs')
    reference=original.member(constant)
    require(reference['owner']==holder.name and not reference['interface'],'Ordinary MethodHandle CP member required')
    name=reference['name'];descriptor=reference['descriptor']
    mode={'invokeExact':1,'invokeBasic':2}.get(name)
    intrinsic={'linkToVirtual':1,'linkToStatic':2,'linkToSpecial':3,'linkToInterface':4,'linkToNative':5}.get(name)
    require((mode is not None and opcode==182) or (intrinsic is not None and opcode==184),
        'Unsupported invoke adaptation/name/opcode; invoke is not invokeExact')
    declarations=[(i,m) for i,m in enumerate(holder.methods) if m['name']==name]
    require(len(declarations)==1,'Unique original signature-polymorphic declaration required')
    slot,decl=declarations[0];uid=method_handle['method_ids'][slot]
    require(decl['descriptor']=='([Ljava/lang/Object;)Ljava/lang/Object;' and decl['access']&0x180==0x180
        and bool(decl['access']&8)==bool(intrinsic) and holder.code(decl) is None,
        'Original signature-polymorphic native declaration differs')
    _,annotation_rows=frame_api.original_methods(raw_handle)
    annotations=annotation_rows[slot]['annotations']
    require('Ljava/lang/invoke/MethodHandle$PolymorphicSignature;' in annotations,
        'Original PolymorphicSignature annotation required')
    arguments,result=split_descriptor(descriptor)
    require(len(arguments)+(1 if mode else 0)<=32,'Raw argv limit including MethodHandle exceeded')
    full_ids=[resolve_type(caller['origin']['loader'],d) for d in arguments]
    return_id=resolve_type(caller['origin']['loader'],result)
    require(len(sorts)==bspc['type_capacity'],'Exact fixed type-sort span required')
    all_ids=full_ids+[return_id]
    require(all(type(i) is int and 0<=i<len(sorts) and sorts[i]!=0 for i in all_ids),'Unprovided original full type')
    require(all(i!=bspc['canonical_type_ids']['V'] for i in full_ids),'Void parameter forbidden')
    uses=[]
    for mid,method in zip(caller['method_ids'],original.methods):
        code=original.code(method)
        if not code:continue
        pcs=[]
        for inst in ir_api.stream(code['bytes']):
            if inst['opcode']==opcode and isinstance(inst['operand'],dict) and inst['operand'].get('Constant')==constant:
                pcs.append(inst['pc'])
        if not pcs:continue
        selected=selected_methods.get(str(mid));expected=dict(class_id=caller['id'],name=method['name'],descriptor=method['descriptor'],
            source_sha256=caller['origin']['sha256'],code_sha256=hashlib.sha256(code['bytes']).hexdigest())
        require(selected is not None and all(selected.get(k)==v for k,v in expected.items()),
            'Original caller Code is not selected with exact identity')
        uses.append(dict(UID=mid,PCs=pcs,**expected))
    require(uses,'No selected original instruction uses this CP/opcode')
    suffix=str(caller['id'])+'_'+str(constant)+'_'+str(opcode)
    model=dict(schema='source_bound_sigpoly_call_site_v1',label='boom_batch_call_'+suffix,
        caller=caller,constant=constant,opcode=opcode,name=name,descriptor=descriptor,
        original_native_declaration=dict(UID=uid,holder=method_handle['id'],slot=slot,access=decl['access'],
            descriptor=decl['descriptor'],annotations=annotations,Code=None),original_selected_uses=uses,
        full_parameter_type_IDs=full_ids,full_return_type_ID=return_id,
        source_epoch=bspc['source_epoch'],namespace_token=bspc['namespace_token'],
        Source_declaration_is_callable_target=False,new_Java_Code_or_numeric_UID=False,new_RMN_cache_record_or_root=False)
    if mode:
        model.update(domain='ordinary_method_handle_frontend',mode=mode,site_symbol='boom_mhn_sigpoly_site_'+suffix,
            parameter_vector_symbol='boom_mhn_sigpoly_types_'+suffix,handler='boom_mhn_invoke_exact_external')
    else:
        raw=canonicalize(intrinsic,full_ids,return_id)
        require(type(raw) is bytes and len(raw)>=64,'Complete canonical BSGN bytes required')
        header=struct.unpack_from('<8I2Q2IQ',raw)
        magic,abi,bytes_header,used,kind,argc,slots,ret,epoch,namespace,cap,record_kind,reserved=header
        require((magic,abi,bytes_header,used,kind,argc,epoch,namespace,cap,record_kind,reserved)==
            (0x4e475342,1,64,len(raw),intrinsic,len(full_ids),bspc['source_epoch'],bspc['namespace_token'],len(sorts),1,0)
            and used==64+4*argc,'Canonical BSGN header/namespace differs')
        c=bspc['canonical_type_ids'];tail=c['NativeEntryPoint' if intrinsic==5 else 'MemberName']
        require(full_ids and full_ids[-1]==tail,'Exact original trailing target type required')
        if intrinsic in (1,3,4):require(len(full_ids)>=2 and sorts[full_ids[0]]==1,'Original reference receiver required')
        def basic(ident):
            value=sorts[ident]
            return c['Object'] if value==1 else c['I'] if 2<=value<=5 else ident
        expected=[basic(i) if j+1<len(full_ids) else i for j,i in enumerate(full_ids)]
        actual=list(struct.unpack_from('<'+'I'*argc,raw,64))
        expected_slots=sum(2 if sorts[i] in (7,9) else 1 for i in full_ids)
        require(actual==expected and ret==basic(return_id) and slots==expected_slots<=255,
            'Canonical BSGN source types/slot bound differs')
        model.update(domain='intrinsic_signature_query',intrinsic_kind=intrinsic,
            signature_symbol='boom_mhn_sigpoly_key_'+suffix,canonical_BSGN_hex=raw.hex(),
            canonical_BSGN_SHA256=hashlib.sha256(raw).hexdigest(),canonical_parameter_type_IDs=actual,
            canonical_return_type_ID=ret,parameter_slots=slots,
            handler='boom_mhn_intrinsic_signature_invoke',missing_signature_record_must_not_create_success=True,
            runtime_intrinsic_kind_implemented=intrinsic in (2,3))
    return model


def data_assembly(models,contract):
    """Render exact Pool160/Site64 and full byte-identical canonical BSGN keys."""
    require(contract['schema']=='MHFE160_MHSI64_native_invoke_frontend_v1','Explicit native frontend contract required')
    require(len({m['label'] for m in models})==len(models),'Duplicate source CP label')
    require(models and len({(m['source_epoch'],m['namespace_token']) for m in models})==1,'One source epoch/namespace required')
    require(contract['pool']['bytes']==160 and contract['pool']['abi']==1 and contract['request']['bytes']==64,
        'Native Pool/Site ABI differs')
    pool=symbol(contract['pool_symbol']);vector=symbol(contract['field_vector_symbol']);required=contract['required_symbols']
    imports=set(required.values())|set(contract['FMAP_symbols']);epoch=models[0]['source_epoch'];namespace=models[0]['namespace_token']
    require(len(contract['FMAP_symbols'])==5 and len(set(contract['FMAP_symbols']))==5,'Five distinct original FMAPs required')
    for name in imports:symbol(name)
    types=contract['original_types'];callbacks=contract['callbacks']
    text=['option casemap:none',*('EXTERN '+name+':BYTE' for name in sorted(imports)),'.const','ALIGN 8',
        'PUBLIC '+pool,'PUBLIC '+vector,pool+' DWORD '+str(contract['pool']['magic'])+',1,160,32',
        ' QWORD '+','.join('OFFSET '+name for name in (required['MHRM'],required['MHCT'],required['BSPC'],required['InitMap16'],vector,
            required['MethodType_factory'],required['WrongMethodType_factory'])),
        ' DWORD '+','.join(map(str,[types['MethodHandle'],types['LambdaForm'],types['MethodType'],types['MemberName'],types['Class_array'],
            callbacks['MethodType_factory']['UID'],callbacks['WrongMethodType_factory']['UID'],5])),
        ' QWORD '+str(epoch)+','+str(namespace),' QWORD 0,0,0,0,0',vector+' LABEL QWORD',
        ' QWORD '+','.join('OFFSET '+name for name in contract['FMAP_symbols'])]
    for model in models:
        if model['domain']=='ordinary_method_handle_frontend':
            args=model['full_parameter_type_IDs'];site=symbol(model['site_symbol']);span=symbol(model['parameter_vector_symbol'])
            text+=['ALIGN 8','PUBLIC '+site,span+' DWORD '+','.join(map(str,args or [0])),'ALIGN 8',
                site+' DWORD '+str(contract['request']['magic'])+',1,64,'+str(model['mode']),
                ' DWORD '+','.join(map(str,[len(args),model['full_return_type_ID'],model['caller']['id'],model['constant']])),
                ' QWORD OFFSET '+span,' QWORD '+str(epoch)+','+str(namespace)+',0']
        else:
            key=symbol(model['signature_symbol']);raw=bytes.fromhex(model['canonical_BSGN_hex'])
            text+=['ALIGN 8','PUBLIC '+key,key+' LABEL BYTE']
            text+=[' BYTE '+','.join(map(str,raw[i:i+16])) for i in range(0,len(raw),16)]
    text+=['END','']
    return '\n'.join(text),sorted(imports)


def wrapper_assembly(model,*,pool_symbol):
    label=symbol(model['label']);handler=symbol(model['handler']);pool=symbol(pool_symbol)
    if model['domain']=='ordinary_method_handle_frontend':
        target=symbol(model['site_symbol']);imports=[target,pool,handler]
        body=' lea r8,'+target+'\n lea r9,'+pool+'\n jmp '+handler+'\n'
    else:
        require(model['runtime_intrinsic_kind_implemented'],'Intrinsic execution kind remains unsupported')
        target=symbol(model['signature_symbol']);imports=[target,handler]
        body=' lea r8,'+target+'\n jmp '+handler+'\n'
    text='option casemap:none\n'+''.join('EXTERN '+name+':'+('PROC' if name==handler else 'BYTE')+'\n' for name in sorted(imports))
    text+='PUBLIC '+label+'\n.code\n'+label+' PROC FRAME\n .endprolog\n'+body+label+' ENDP\nEND\n'
    return text,sorted(imports)


def batch_wrapper_assembly(models,*,pool_symbol):
    require(models and len({s['label']for s in models})==len(models),'Unique nonempty CP list required')
    imports={};exports=[];bodies=[];inverses=[]
    for site in models:
        text,names=wrapper_assembly(site,pool_symbol=pool_symbol)
        head,sep,tail=text.partition('.code\n')
        require(sep and tail.endswith('END\n'),'Original complete wrapper sections required')
        declarations=re.findall(r'(?m)^EXTERN ([A-Za-z_][A-Za-z_0-9]*):(BYTE|PROC)$',head)
        require(sorted(name for name,kind in declarations)==sorted(names),'Original import declarations differ')
        for name,kind in declarations:
            require(name not in imports or imports[name]==kind,'Conflicting external declaration kind')
            imports[name]=kind
        label=site['label'];require(head.count('PUBLIC '+label+'\n')==1,'Unique original public CP label required')
        body=tail[:-4];exports.append(label);bodies.append(body)
        require(head+'.code\n'+body+'END\n'==text,'Per-wrapper complete source inverse differs')
        inverses.append(dict(label=label,original_source_SHA256=hashlib.sha256(text.encode()).hexdigest(),
            complete_original_header=head,body_SHA256=hashlib.sha256(body.encode()).hexdigest(),
            original_wrapper_source_inverse_equal=True))
    text='option casemap:none\n'+''.join('EXTERN '+name+':'+imports[name]+'\n'for name in sorted(imports))
    text+=''.join('PUBLIC '+name+'\n'for name in exports)+'.code\n'+''.join(bodies)+'END\n'
    return text,sorted(imports),dict(verified=True,wrapper_count=len(models),imports_deduplicated_with_exact_kind=True,
        all_original_bodies_byte_exact=True,per_wrapper_source_inverses=inverses)
