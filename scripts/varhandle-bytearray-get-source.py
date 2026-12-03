"""Pure original-Class projection for plain byte-array-view VarHandle.get."""
from pathlib import Path
import hashlib
import re

FAMILY=re.compile(r'java/lang/invoke/VarHandleByteArrayAs(Chars|Shorts|Ints|Longs|Floats|Doubles)\$ArrayHandle')
WIRES={'C':1,'S':2,'I':3,'J':4,'F':5,'D':6}
WIDTHS={'C':2,'S':2,'I':4,'J':8,'F':4,'D':8}
SERVICE='boom_varhandle_bytearray_get'

def check(v,m):
    if not v:raise ValueError(m)

def digest(blob):return hashlib.sha256(blob).hexdigest()

def original(cls,blob,I):
    check(type(blob)is bytes and digest(blob)==cls['origin']['sha256'],'Exact original Class bytes')
    raw=I.Source(blob)
    check((raw.name,raw.access,len(raw.methods))==(cls['name'],cls['access'],len(cls['method_ids']))and cls['origin']['loader']=='bootstrap'and cls['origin']['source_id']=='jdk:java.base','Exact original bootstrap java.base declaration domain')
    return raw

def methods(cls,raw):
    return {(m['name'],m['descriptor']):(uid,ordinal,m)for ordinal,(uid,m)in enumerate(zip(cls['method_ids'],raw.methods))}

def method_fact(cls,raw,uid,ordinal,m,I):
    code=raw.code(m);ops=list(I.stream(code['bytes']))if code else[];refs=[]
    for op in ops:
        if op['opcode']in range(178,186):refs.append(dict(PC=op['pc'],opcode=op['opcode'],CP=op['operand']['Constant'],member=raw.member(op['operand']['Constant'])))
    return dict(UID=uid,ordinal=ordinal,owner=cls['name'],class_id=cls['id'],name=m['name'],descriptor=m['descriptor'],access=m['access'],
        Class_SHA256=cls['origin']['sha256'],Code_bytes=len(code['bytes'])if code else 0,Code_SHA256=digest(code['bytes'])if code else None,
        Code_hex=code['bytes'].hex()if code else None,references=refs)

def sites(caller,blob,holder,holder_blob,*,I,frames):
    raw=original(caller,blob,I);vh=original(holder,holder_blob,I)
    check(vh.name=='java/lang/invoke/VarHandle','VarHandle declaration holder required, never MethodHandle')
    decl=[(u,o,m)for(u,o,m)in methods(holder,vh).values()if m['name']=='get'];check(len(decl)==1,'Unique original get declaration')
    uid,ordinal,m=decl[0]
    check(m['descriptor']=='([Ljava/lang/Object;)Ljava/lang/Object;'and m['access']==401 and vh.code(m)is None,'Original native varargs plain-get declaration, not a callable Java body')
    _,annotations=frames.original_methods(holder_blob)
    check('Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'in annotations[ordinal]['annotations'],'Original PolymorphicSignature annotation')
    rows={}
    for mid,slot,method in methods(caller,raw).values():
        code=raw.code(method)
        if not code:continue
        for op in I.stream(code['bytes']):
            if op['opcode']!=182:continue
            cp=op['operand']['Constant'];member=raw.member(cp)
            if member['owner']!=vh.name or member['name']!='get':continue
            match=re.fullmatch(r'\(\[BI\)([CSIJFD])',member['descriptor'])
            if not match:continue
            check(member['interface']is False,'Original invokevirtual Methodref required')
            result=match[1];key=(caller['id'],cp,182)
            row=rows.setdefault(key,dict(caller_class=caller['id'],constant=cp,opcode=182,label=f'boom_batch_call_{caller["id"]}_{cp}_182',
                operation='get',bridge_operation=1,access_mode='GET',access_type='GET',callsite_descriptor=member['descriptor'],
                argument_descriptors=['[B','I'],result_descriptor=result,result_wire=WIRES[result],argv_slots=3,
                original_CP_member=member,original_Class_SHA256=caller['origin']['sha256'],occurrences=[]))
            row['occurrences'].append(dict(UID=mid,ordinal=slot,name=method['name'],descriptor=method['descriptor'],BCI=op['pc'],Code_SHA256=digest(code['bytes']),Code_bytes=len(code['bytes'])))
    check(rows,'At least one real plain-get byte-array-view CP use required')
    return dict(native_declaration=method_fact(holder,vh,uid,ordinal,m,I),annotation=annotations[ordinal]['annotations'],
        handle_kind='VarHandle access-mode GET via invokevirtual; no CONSTANT_MethodHandle REF_kind is inferred',
        source_declaration_is_callable_target=False,sites=sorted(rows.values(),key=lambda r:r['constant']))

def family(cls,blob,*,I):
    raw=original(cls,blob,I);check(FAMILY.fullmatch(raw.name)is not None,'Only the six original direct byte-array ArrayHandle classes')
    mm=methods(cls,raw);get=[(u,o,m)for(u,o,m)in mm.values()if m['name']=='get'];check(len(get)==1,'Unique plain get, never volatile/acquire/opaque mode')
    uid,ordinal,m=get[0];match=re.fullmatch(r'\(Ljava/lang/invoke/VarHandle;Ljava/lang/Object;I\)([CSIJFD])',m['descriptor'])
    check(match is not None and m['access']==8,'Original package static access target, no public access relaxation')
    result=match[1];fact=method_fact(cls,raw,uid,ordinal,m,I);code=raw.code(m);ops=list(I.stream(code['bytes']))
    check(ops[0]['opcode']==42 and ops[1]['opcode']==192 and raw.class_name(ops[1]['operand']['Constant'])==raw.name,'Original target checks its runtime handle class')
    check(ops[4]['opcode']==192 and raw.class_name(ops[4]['operand']['Constant'])=='[B','Original target checks coordinate byte-array type')
    calls=[r for r in fact['references']if r['opcode']in(182,183,184,185)]
    index,= [r for r in calls if r['member']['owner']==raw.name and r['member']['name']=='index']
    check(index['PC']==19 and index['member']['descriptor']=='([BI)I'and not any(r['member']['name']=='address'for r in calls),'Plain get uses index bounds, no volatile natural-alignment path')
    unsafe,=[r for r in calls if r['member']['owner']=='jdk/internal/misc/Unsafe']
    unsafe_kind={'C':'Char','S':'Short','I':'Int','F':'Int','J':'Long','D':'Long'}[result]
    unsafe_result={'F':'I','D':'J'}.get(result,result)
    check(unsafe['PC']==32 and unsafe['member']['name']=='get'+unsafe_kind+'Unaligned'and unsafe['member']['descriptor']=='(Ljava/lang/Object;JZ)'+unsafe_result,'Original unaligned read and receiver byte-order operand')
    be,=[r for r in fact['references']if r['opcode']==180 and r['member']['name']=='be'];check(be['PC']==29 and be['member']['descriptor']=='Z','Original per-receiver byte order field, never hard-coded big endian')
    index_uid,index_slot,index_method=mm['index','([BI)I'];index_fact=method_fact(cls,raw,index_uid,index_slot,index_method,I)
    index_ops=list(I.stream(raw.code(index_method)['bytes']));width=WIDTHS[result]
    # The unaligned plain getter permits every byte index in its source bounds.
    check([o['opcode']for o in index_ops[:3]]==[27,42,190]and index_ops[-2]['opcode']==184 and index_ops[-1]['opcode']==172,'Actual index, arraylength, subtract, checkIndex path')
    bound=index_ops[3];bound_value=bound['opcode']-3 if 2<=bound['opcode']<=8 else bound['operand'].get('Integer')
    if bound['opcode']==16:bound_value=int.from_bytes(raw.code(index_method)['bytes'][bound['pc']+1:bound['pc']+2],'big',signed=True)
    check(bound_value==width-1 and index_ops[4]['opcode']==100,'Exact length-(width-1) original bound')
    if result in('F','D'):
        bitcast,=[r for r in calls if r['member']['owner']in('java/lang/Float','java/lang/Double')]
        check(bitcast['PC']==39 and bitcast['member']['name']==('intBitsToFloat'if result=='F'else'longBitsToDouble'),'Original F/D bitcast must remain Java Code')
    return dict(runtime_class=cls['id'],runtime_class_name=raw.name,result_descriptor=result,result_wire=WIRES[result],width_bytes=width,
        original_target=fact,original_index=index_fact,original_Unsafe_call=unsafe,byte_order_field=be,
        normal_entry='boom_m'+str(uid),layout='boom_layout'+str(cls['id']),class_symbol='boom_class'+str(cls['id']),
        whole_original_Java_Code_retained=True,no_alignment_rejection_for_plain_get=True,
        source_bounds='len>=width and0<=signed_index<=len-width; delegated to original index/checkIndex',
        static_target_is_not_native_declaration=True,other_modes_not_admitted=True)

def validate_model(model):
    """Reject inconsistent typed input before emitting ASM; performs no I/O."""
    check(type(model)is dict,'Typed model required')
    def uint(value,bits,name,nonzero=False):
        check(type(value)is int and int(nonzero)<=value<(1<<bits),'Unsigned '+name)
        return value
    cap=uint(model['type_capacity'],32,'type capacity',True)
    uint(model['source_epoch'],64,'source epoch',True)
    uint(model['namespace_token'],64,'namespace token',True)
    def tid(value,name):
        check(0<uint(value,32,name)<cap,'Type outside namespace capacity: '+name)
        return value
    array=tid(model['byte_array_type'],'byte array');integer=tid(model['int_type'],'int')
    check(array!=integer,'Byte array and int are distinct types')
    symbols=model['symbols']
    check(type(symbols)is dict and set(symbols)=={'heap_cell','runtime_map','class_pool','WMT_class','WMT_layout','WMT_ctor','Throwable_type','BSPC'},'Complete typed runtime symbols')
    for symbol in symbols.values():
        check(type(symbol)is str and re.fullmatch(r'boom_[A-Za-z0-9_]+',symbol)is not None,'MASM symbol spelling')
    check(len(set(symbols.values()))==len(symbols),'Distinct runtime role symbols')
    rows=model['sites'];families=model['families']
    check(type(rows)is list and type(families)is list and len(rows)==len(families)==6,'Finite six-shape GET product')
    check({f['result_descriptor']for f in families}==set(WIRES),'Exactly one family per supported result')
    check({r['result_descriptor']for r in rows}==set(WIRES),'Exactly one source site per supported result')
    check(len({f['runtime_class']for f in families})==6,'Distinct exact runtime receiver classes')
    check(len({f['runtime_class_name']for f in families})==6,'Distinct source receiver names')
    check(len({r['label']for r in rows})==6,'Unique source CP labels')
    result_types={}
    for family in families:
        result=family['result_descriptor'];cid=tid(family['runtime_class'],'runtime receiver')
        check(type(family['runtime_class_name'])is str and FAMILY.fullmatch(family['runtime_class_name'])is not None,'Exact direct ArrayHandle family')
        family_word={'C':'Chars','S':'Shorts','I':'Ints','J':'Longs','F':'Floats','D':'Doubles'}[result]
        check(family['runtime_class_name']=='java/lang/invoke/VarHandleByteArrayAs'+family_word+'$ArrayHandle','Receiver result family matches original Java')
        check(uint(family['result_wire'],32,'family result wire')==WIRES[result]and family['width_bytes']==WIDTHS[result],'Result wire and source access width')
        result_types[result]=tid(family['result_type'],'result '+result)
        target=family['original_target'];uid=uint(target['UID'],32,'normal method UID',True)
        check((target['class_id'],target['owner'],target['name'],target['access'],target['descriptor'])==(cid,family['runtime_class_name'],'get',8,'(Ljava/lang/invoke/VarHandle;Ljava/lang/Object;I)'+result),'Original package static getter contract')
        check(family['normal_entry']=='boom_m'+str(uid)and family['layout']=='boom_layout'+str(cid)and family['class_symbol']=='boom_class'+str(cid),'Source-derived normal entry/layout/class symbols')
        check(family['whole_original_Java_Code_retained']is True and family['no_alignment_rejection_for_plain_get']is True and family['other_modes_not_admitted']is True,'Plain original Java delegation boundaries')
        exact=family['exact_source_field'];field=exact['original'];layout=exact['layout_field'];candidate=family['runtime_layout']['candidate']
        check((field['name'],field['descriptor'],field['access'],field['storage_bytes'],field['reference'])==('exact','Z',16,1,False),'Original typed final boolean exact field')
        mapper=uint(field['address_map'],32,'exact field mapper',True)
        check(family['exact_field_address']=='boom_field_map'+str(mapper),'Source-derived exact field mapper symbol')
        check(exact['receiver']['receiver_class']==cid and family['runtime_layout']['class_id']==cid and candidate['class']==cid,'Receiver layout provenance')
        offset=uint(exact['receiver']['offset'],32,'exact field offset')
        check(layout['offset']==offset and layout['storage_bytes']==1 and layout['reference']is False and offset<candidate['payload_bytes'],'Exact field within one-byte payload span')
        check(layout['member']=={'owner':field['class_id'],'index':field['field_index'],'name':'exact','descriptor':'Z','access':16}and layout in candidate['fields'],'Exact field declaration/receiver layout join')
    check(len(set(result_types.values()))==6 and result_types['I']==integer and array not in result_types.values(),'Distinct source primitive types and int binding')
    check(not({f['runtime_class']for f in families}&({array}|set(result_types.values()))),'Reference receivers are distinct from coordinate and primitive types')
    for row in rows:
        result=row['result_descriptor'];caller=tid(row['caller_class'],'caller');constant=uint(row['constant'],16,'CP index',True)
        check(row['label']==f'boom_batch_call_{caller}_{constant}_182','Exact source CP label')
        check((row['opcode'],row['operation'],row['bridge_operation'],row['access_mode'],row['access_type'],row['argv_slots'])==(182,'get',1,'GET','GET',3),'Only invokevirtual plain GET argv3')
        check(row['argument_descriptors']==['[B','I']and row['callsite_descriptor']=='([BI)'+result,'Exact source coordinate/result descriptor')
        check(tid(row['result_type'],'site result')==result_types[result]and uint(row['result_wire'],32,'site result wire')==WIRES[result],'Site/result type and wire join')
        member=row['original_CP_member']
        check(member=={'owner':'java/lang/invoke/VarHandle','name':'get','descriptor':row['callsite_descriptor'],'interface':False},'Original VarHandle Methodref')
        check(type(row['occurrences'])is list and row['occurrences'],'Every shared CP retains real source Code uses')
    return None


def render(model,fragment):
    validate_model(model)
    rows=model['sites'];families=model['families'];symbols=model['symbols']
    check(len(rows)==6 and len(families)==6 and {r['result_descriptor']for r in families}==set(WIRES),'Complete finite six-shape product')
    site=['option casemap:none','EXTERN '+SERVICE+':PROC','EXTERN boom_varhandle_bytearray_get_pool:BYTE','EXTERN boom_varhandle_bytearray_get_sites:BYTE']
    for n,r in enumerate(rows):
        name=r['label'];site+=['PUBLIC '+name,'.code',name+' PROC FRAME',' .endprolog',' lea r8,boom_varhandle_bytearray_get_pool',
            ' lea r9,boom_varhandle_bytearray_get_sites+'+str(n*64),' jmp '+SERVICE,name+' ENDP']
    site+=['END','']
    imports={'boom_heap_contains':'PROC','boom_runtime_row':'PROC','boom_object_check':'PROC','boom_class_ensure32':'PROC','boom_object_new':'PROC','boom_exception_set32':'PROC'}
    for name in symbols.values():imports[name]='BYTE'
    imports[symbols['WMT_ctor']]='PROC'
    for f in families:
        imports.update({f['normal_entry']:'PROC',f['layout']:'BYTE',f['class_symbol']:'BYTE',f['exact_field_address']:'PROC'})
    service=['option casemap:none',*('EXTERN '+n+':'+k for n,k in sorted(imports.items())),'.const','ALIGN 8',
        'PUBLIC boom_varhandle_bytearray_get_pool','PUBLIC boom_varhandle_bytearray_get_sites','PUBLIC boom_varhandle_bytearray_get_dispatch',
        'boom_varhandle_bytearray_get_pool DWORD 050474256h,1,192,'+str(len(rows)),
        ' QWORD '+','.join('OFFSET '+symbols[k]for k in('heap_cell','runtime_map','class_pool')),
        ' QWORD OFFSET boom_varhandle_bytearray_get_sites,OFFSET boom_varhandle_bytearray_get_dispatch',
        ' DWORD '+str(len(families))+',64,80,3',' QWORD '+','.join('OFFSET '+symbols[k]for k in('WMT_class','WMT_layout','WMT_ctor','Throwable_type')),
        ' DWORD '+','.join(map(str,[model['type_capacity'],model['byte_array_type'],model['int_type'],0])),
        ' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token']),
        ' QWORD OFFSET '+symbols['BSPC'],' QWORD 0,0,0,0,0,0','ALIGN 8','boom_varhandle_bytearray_get_sites LABEL BYTE']
    for r in rows:service+=[' DWORD '+','.join(map(str,[r['caller_class'],r['constant'],182,1,model['byte_array_type'],model['int_type'],r['result_type'],r['result_wire'],3,0])),' QWORD 0,0,0']
    service+=['ALIGN 8','boom_varhandle_bytearray_get_dispatch LABEL BYTE']
    for f in families:
        service += [' DWORD 1,'+str(f['runtime_class']),
            ' QWORD OFFSET '+f['normal_entry']+',OFFSET '+f['layout']+',OFFSET '+f['exact_field_address'],
            ' DWORD '+','.join(map(str,[model['byte_array_type'],model['int_type'],f['result_type'],f['result_wire'],2,1])),
            ' QWORD 0,OFFSET '+f['class_symbol']+',0']
    service += [fragment,'END','']
    return dict(sites='\n'.join(site),service='\n'.join(service),imports=imports,
        exports=dict(sites=[r['label']for r in rows],service=[SERVICE,'boom_varhandle_bytearray_get_pool','boom_varhandle_bytearray_get_sites','boom_varhandle_bytearray_get_dispatch']))
