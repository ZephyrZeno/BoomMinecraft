"""Project original invokeBasic provenance and readonly MHIP2/MHBI data.

The declaration remains provenance; this API allocates no ordinary method ID,
NMTH row, Java code, managed root, native owner record, or signature cache key.
Runtime resolution, access checks, dispatch and acceptance are separate stages.
"""
import hashlib
import re

def require(value,message):
    if not value:raise ValueError(message)

def symbol(value):
    require(isinstance(value,str)and re.fullmatch('[A-Za-z_][A-Za-z_0-9]*',value)is not None,'Explicit assembler symbol required')
    return value

def specification(catalogue,cls,raw,*,ir_api,frame_api):
    require(cls['id']==catalogue['holder']['class_id'] and cls['name']=='java/lang/invoke/MethodHandle' and
        cls['origin']['loader']=='bootstrap'and cls['origin']['source_id']=='jdk:java.base' and
        hashlib.sha256(raw).hexdigest()==cls['origin']['sha256']==catalogue['holder']['Class_SHA256'],
        'Exact original bootstrap MethodHandle holder required')
    parsed=ir_api.Source(raw);_,declarations=frame_api.original_methods(raw)
    found=[(slot,m)for slot,m in enumerate(parsed.methods)if m['name']=='invokeBasic'];require(len(found)==1,'Unique original invokeBasic declaration')
    slot,method=found[0];annotations=declarations[slot]['annotations'];uid=cls['method_ids'][slot]
    require(method['descriptor']=='([Ljava/lang/Object;)Ljava/lang/Object;' and method['access']==0x190 and
        parsed.code(method)is None and 'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'in annotations,
        'Original nonpublic native-varargs final declaration differs')
    flags=frame_api.flags(cls['name'],declarations[slot],True,False,False)
    require(flags==96,'Original native/ignored Frame facts differ')
    return dict(intrinsic_id='_invokeBasic',name=method['name'],kind=6,synthetic_method_modifiers=0x1110,
        canonical_MemberName_flags=0x07011110,input_reference_kind=5,canonical_reference_kind=7,vmindex=-2,
        original_declaration_provenance=dict(method_id=uid,holder=cls['id'],declslot=slot,access=method['access'],
            descriptor=method['descriptor'],Class_SHA256=cls['origin']['sha256'],annotations=annotations,Code=None,
            Frame_flags_from_original_annotations=flags),
        ordinary_MethodUID=None,NMTH144_row=None,original_declaration_directly_callable=False,
        MemberName_type_includes_implicit_receiver=False,raw_argv_includes_MethodHandle_receiver=True,
        trailing_MemberName_or_NativeEntryPoint=False,signature_ABI=2,max_user_arguments=31,
        parameter_slots='user slots only; receiver adds one for JVM255 bound',
        reference_normalization='Object, primitive subwords I; preserve basic J/F/D and return V',
        runtime_loader_module_package_and_lookup_access_checks_must_remain=True)

def project(spec,*,types,ABI,old_pool_source,old_pool_renderer,old_catalogue,object_array_type_id,capacity=1024):
    require(ABI['new_intrinsic_kind']==6 and ABI['pool_bytes']==128 and ABI['canonical_MemberName_flags']==0x07011110 and
        ABI['synthetic_method_modifiers']==0x1110 and ABI['canonical_reference_kind']==7 and ABI['vmindex']==-2,
        'Exact invokeBasic metadata ABI required')
    require(spec['kind']==6 and spec['ordinary_MethodUID']is None and spec['NMTH144_row']is None and
        not spec['MemberName_type_includes_implicit_receiver']and not spec['trailing_MemberName_or_NativeEntryPoint'],
        'Synthetic/native source namespaces must remain separate')
    expected=old_pool_renderer(old_catalogue,types,object_array_type_id=object_array_type_id,capacity=capacity)
    require(old_pool_source==expected,'Exact five-kind source prefix required')
    epoch=types['source_epoch'];namespace=types['namespace_token'];holder=old_catalogue['holder']['class_id']
    require(epoch==old_catalogue['boundary']['canonical_method_owner_epoch']and holder==spec['original_declaration_provenance']['holder'],
        'Original owner epoch/holder differs')
    return dict(schema='invokeBasic_kind6_readonly_source_v1',specification=spec,source_epoch=epoch,namespace_token=namespace,
        type_capacity=types['type_capacity'],holder_type_id=holder,provenance_uid=spec['original_declaration_provenance']['method_id'],
        capacity=capacity,object_array_type_id=object_array_type_id,old_pool_source=old_pool_source,
        old_five_specifications_exact=old_catalogue['specifications'],dispatch_symbol=symbol(ABI['dispatch_export']),
        pool_symbol=symbol(ABI['pool_symbol']),name_symbol='mhbi_invoke_basic_name',
        no_new_ordinary_UID_NMTH_Java_Code_or_managed_root=True,source_only=True)

def assembly(model):
    old=model['old_pool_source'];text=old;dispatch=symbol(model['dispatch_symbol']);pool=symbol(model['pool_symbol']);name=symbol(model['name_symbol'])
    replacements=[('option casemap:none\n','option casemap:none\nEXTERN '+dispatch+':PROC\nEXTERN boom_mhn_invoke_exact_pool:BYTE\n'),
        ('boom_mhn_intrinsic_owner_pool DWORD 05049484Dh,1,192,','boom_mhn_intrinsic_owner_pool DWORD 05049484Dh,2,192,'),
        (' DWORD 1152,1084,5,32,192,0\n',' DWORD 1152,1084,6,32,192,0\n')]
    for before,after in replacements:
        require(text.count(before)==1,'Exact old MHIP field/source span required');text=text.replace(before,after)
    require(text.endswith('END\n'),'Complete old MHIP source required')
    appended=' DWORD 6,'+str(model['provenance_uid'])+'\n QWORD OFFSET '+dispatch+'\n'
    appended+='ALIGN 8\nPUBLIC '+pool+'\n'+pool+' DWORD 04942484Dh,1,128,32\n'
    appended+=' QWORD OFFSET boom_mhn_method_pool,OFFSET boom_mhn_intrinsic_owner,OFFSET boom_mhn_intrinsic_owner_pool,OFFSET boom_mhn_basic_signature_pool,OFFSET boom_mhn_invoke_exact_pool\n'
    appended+=' DWORD '+','.join(map(str,[model['holder_type_id'],model['provenance_uid'],0x07011110,0x1110,31,6]))+'\n'
    appended+=' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token'])+'\n'
    appended+=' QWORD OFFSET '+dispatch+',OFFSET '+name+'\n DWORD 11,2\n QWORD 0\n'
    appended+=name+' WORD '+','.join(str(v)for v in 'invokeBasic'.encode('utf-16-le')[::2])+'\n'
    text=text[:-4]+appended+'END\n'
    # The only old data-body changes are ABI/count; all five original Row16s
    # and every old pointer source spelling are retained literally.
    undo=text[:text.index(appended)]+'END\n'
    for before,after in reversed(replacements):undo=undo.replace(after,before)
    require(undo==old,'Complete MHIP source inverse failed')
    return text,dict(exact_replacements=replacements,appended_source=appended,whole_source_inverse_equal=True)
