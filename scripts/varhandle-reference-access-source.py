"""Original reference-instance VarHandle access sites and assembly dispatch.

All eight modes delegate unchanged arguments to their original static Java
implementations compiled by the self backend. Native/primitive/static/indexed
conversion coverage is explicit; this is not a complete VarHandle runtime.
"""
from functools import lru_cache
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
KERNEL=ROOT/'native/providers/varhandle_reference_access.asm.inc'
POOL='boom_varhandle_reference_access_pool'
SERVICE='boom_varhandle_reference_access'
MODES=('get','set','getVolatile','setVolatile','getAcquire','setRelease','getOpaque','setOpaque')
READ_ONLY='java/lang/invoke/VarHandleReferences$FieldInstanceReadOnly'
READ_WRITE='java/lang/invoke/VarHandleReferences$FieldInstanceReadWrite'
REFERENCE=r'(?:L[^;]+;|\[+(?:L[^;]+;|[ZBCSIJFD]))'

def require(ok,message):
    if not ok:raise ValueError(message)

@lru_cache(maxsize=None)
def module(name):
    spec=importlib.util.spec_from_file_location('reference_access_'+name.replace('-','_'),Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

def original(cls,blob):
    require(hashlib.sha256(blob).hexdigest()==cls['origin']['sha256'],'Exact original Class digest required')
    raw=module('verify-translation-ir').Source(blob)
    require(raw.name==cls['name'] and len(raw.methods)==len(cls['method_ids']) and
        [{k:f[k]for k in ('name','descriptor','access')}for f in raw.fields]==cls['fields'],'Original Class declaration inventory differs')
    return raw

def provided(cls,raw,name,descriptor,selection):
    candidates=[(uid,m)for uid,m in zip(cls['method_ids'],raw.methods)if(m['name'],m['descriptor'])==(name,descriptor)]
    require(len(candidates)==1,'One exact original method required: '+name+descriptor)
    uid,method=candidates[0];code=raw.code(method)
    expected=dict(class_id=cls['id'],name=name,descriptor=descriptor,code_sha256=hashlib.sha256(code['bytes']).hexdigest()if code else None,source_sha256=cls['origin']['sha256'])
    body=selection['selected_function_sha256'].get('boom_m'+str(uid)+'_body')
    require(code is not None and selection['selected_methods'].get(str(uid))==expected and isinstance(body,str)and len(body)==64,
        'Original callback Code is not selected and provided: '+cls['name']+'.'+name)
    return dict(uid=uid,owner=cls['name'],access=method['access'],symbol='boom_m'+str(uid),**expected,body_sha256=body)

def modes(holder,holder_blob,enum,enum_blob):
    vh=original(holder,holder_blob);raw=original(enum,enum_blob)
    require(vh.name=='java/lang/invoke/VarHandle'and raw.name=='java/lang/invoke/VarHandle$AccessMode','Original VarHandle access-mode declarations required')
    require(all(c['origin']['loader']=='bootstrap'and c['origin']['source_id']=='jdk:java.base'for c in(holder,enum)),'Original java.base access-mode domain')
    _,annotated=module('verify-batch-frames').original_methods(holder_blob)
    declarations={}
    for ordinal,(uid,method)in enumerate(zip(holder['method_ids'],vh.methods)):
        if method['name']not in MODES:continue
        result='V'if method['name'].startswith('set')else'Ljava/lang/Object;'
        require(method['descriptor']=='([Ljava/lang/Object;)'+result and method['access']==0x191 and vh.code(method)is None and
            'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'in annotated[ordinal]['annotations'],'Original signature-polymorphic declaration differs')
        declarations[method['name']]=dict(uid=uid,name=method['name'],descriptor=method['descriptor'],access=method['access'])
    require(set(declarations)==set(MODES),'All eight original read/write modes required')
    clinit=next(m for m in raw.methods if m['name']=='<clinit>');code=raw.code(clinit)['bytes'];active=None;rows={}
    for ins in module('verify-translation-ir').stream(code):
        op,pc=ins['opcode'],ins['pc']
        if op==187 and raw.class_name(ins['operand']['Constant'])==raw.name:active=dict(strings=[],integers=[],types=[])
        elif active is not None:
            if op in(18,19):
                cp=ins['operand']['Constant']
                if raw.cp[cp][0]==8:active['strings'].append(raw.text(raw.cp[cp][1]))
            elif 2<=op<=8:active['integers'].append(op-3)
            elif op in(16,17):active['integers'].append(int.from_bytes(code[pc+1:pc+(2 if op==16 else 3)],'big',signed=True))
            elif op==178:
                member=raw.member(ins['operand']['Constant'])
                if member['owner']=='java/lang/invoke/VarHandle$AccessType':active['types'].append(member['name'])
            elif op==179:
                member=raw.member(ins['operand']['Constant'])
                if member['owner']==raw.name:
                    require(len(active['strings'])==2 and active['strings'][0]==member['name']and len(active['integers'])==len(active['types'])==1,'Original AccessMode constructor operands differ')
                    name=active['strings'][1]
                    if name in declarations:
                        argc=2 if name.startswith('set')else 1;result=0 if argc==2 else 2
                        require(active['types'][0]==('SET'if argc==2 else'GET'),'Original AccessType differs')
                        rows[name]=dict(declarations[name],enum_name=member['name'],enum_ordinal=active['integers'][0],
                            operation=active['integers'][0]+1,argument_count=argc,result_tag=result,access_type=active['types'][0])
                    active=None
    require(set(rows)==set(MODES)and {r['operation']for r in rows.values()}==set(range(1,9)),'Exact original eight leading access-mode ordinals required')
    return rows

def shape(descriptor,write):
    match=re.fullmatch(r'\((' + REFERENCE + r')('+REFERENCE+r')?\)(V|'+REFERENCE+r')',descriptor)
    if not match:return None
    first,second,result=match.groups()
    if write:return ([first,second],result)if second is not None and result=='V'else None
    return ([first],result)if second is None else None

def sites(cls,blob,selection,operations,resolve,unprovided):
    raw=original(cls,blob);rows={}
    for uid,method in zip(cls['method_ids'],raw.methods):
        if str(uid)not in selection['selected_methods']:continue
        code=raw.code(method)
        fact=provided(cls,raw,method['name'],method['descriptor'],selection)
        for ins in module('verify-translation-ir').stream(code['bytes']):
            if ins['opcode']!=182:continue
            cp=ins['operand']['Constant'];member=raw.member(cp)
            if member['owner']!='java/lang/invoke/VarHandle'or member['name']not in operations:continue
            label=f"boom_batch_call_{cls['id']}_{cp}_182"
            if label not in unprovided:continue
            mode=operations[member['name']];parsed=shape(member['descriptor'],mode['argument_count']==2)
            if parsed is None:continue
            arguments,result=parsed;types=[resolve(cls['origin']['loader'],d)for d in arguments]
            return_type=resolve(cls['origin']['loader'],result)if result!='V'else None
            require(all(type(t)is int and t>=0 for t in types)and(result=='V'or type(return_type)is int),'Exact source coordinate/result type resolution')
            row=rows.setdefault(cp,dict(label=label,caller_class=cls['id'],constant=cp,opcode=182,operation=mode['operation'],
                mode=member['name'],argument_count=len(arguments),receiver_type=types[0],value_or_return_type=types[1]if len(arguments)==2 else return_type,
                result_tag=0 if result=='V'else 2,descriptor=member['descriptor'],arguments=arguments,result=result,
                original_CP=member,source_sha256=cls['origin']['sha256'],occurrences=[]))
            row['occurrences'].append(dict(uid=uid,BCI=ins['pc'],code_sha256=fact['code_sha256'],body_sha256=fact['body_sha256']))
    return sorted(rows.values(),key=lambda r:r['constant'])

def family(cls,blob,layout,originals,unsafe_fields,field_maps):
    raw=original(cls,blob)
    require(raw.name in(READ_ONLY,READ_WRITE)and layout['class_id']==cls['id']and layout['source_sha256']==cls['origin']['sha256']and
        layout['candidate']is not None and layout['diagnostic']is None,'Original normal reference-instance family required')
    fields={}
    for name in('exact','receiverType','fieldType'):
        physical,=[f for f in layout['candidate']['fields']if f['member']['name']==name]
        member=physical['member'];owner,owner_blob=originals[member['owner']];parsed=original(owner,owner_blob)
        declared=parsed.fields[member['index']]
        require(all(member[k]==declared[k]for k in('name','descriptor','access')),'Original inherited field declaration differs')
        unsafe=unsafe_fields[member['owner'],member['index']];fmap=field_maps[unsafe['address_map']]
        receiver,=[r for r in fmap['rows']if r['receiver_class']==cls['id']]
        require(receiver['offset']==physical['offset']and unsafe['storage_bytes']==physical['storage_bytes']and
            unsafe['descriptor']==member['descriptor']and fmap['reference']==physical['reference'],'Exact original UFMP/FMAP physical binding required')
        require((member['descriptor'],physical['storage_bytes'],physical['reference'])==('Z',1,False)if name=='exact'else
            (member['descriptor'],physical['storage_bytes'],physical['reference'])==('Ljava/lang/Class;',8,True),'Reference family control-field types differ')
        fields[name]=dict(physical=physical,UFMP=unsafe,FMAP_receiver=receiver,address='boom_field_map'+str(unsafe['address_map']))
    return dict(runtime_class=cls['id'],layout='boom_layout'+str(cls['id']),fields=fields)

def render(model):
    sites=model['sites'];dispatch=model['dispatch'];symbols=model['symbols']
    require(sites and len({r['label']for r in sites})==len(sites),'Unique admitted original sites required')
    require(len(dispatch)==12 and len({(r['operation'],r['runtime_class'])for r in dispatch})==12,'Four reads in both instance families and four read/write-family writes required')
    native='option casemap:none\nEXTERN '+SERVICE+':PROC\nEXTERN '+POOL+':BYTE\nEXTERN boom_varhandle_reference_access_sites:BYTE\n'
    for index,row in enumerate(sites):
        native+=f"PUBLIC {row['label']}\n.code\n{row['label']} PROC FRAME\n .endprolog\n lea r8,{POOL}\n lea r9,boom_varhandle_reference_access_sites+{index*32}\n jmp {SERVICE}\n{row['label']} ENDP\n"
    imports={name:'BYTE'for name in symbols.values()}
    for row in dispatch:
        for key in('target','layout','exact_field_address','receiver_class_field_address','field_class_field_address'):
            imports[row[key]]='BYTE'if key=='layout'else'PROC'
    imports[symbols['WMT_ctor']]='PROC'
    imports.update({name:'PROC'for name in('boom_heap_contains','boom_runtime_row','boom_object_check','boom_java_class_typeid',
        'boom_class_ensure32','boom_object_new','boom_exception_set32','boom_runtime_cast')})
    source='option casemap:none\n'+''.join('EXTERN '+name+':'+kind+'\n'for name,kind in sorted(imports.items()))
    source+=f'.const\nALIGN 8\nPUBLIC {POOL}\nPUBLIC boom_varhandle_reference_access_sites\n{POOL} DWORD 050415256h,1,160,{len(sites)}\n'
    source+=' QWORD '+','.join('OFFSET '+symbols[k]for k in('heap_cell','runtime_map','class_pool'))+'\n'
    source+=' QWORD OFFSET boom_varhandle_reference_access_sites,OFFSET boom_varhandle_reference_access_dispatch\n DWORD 12,32,64,0\n'
    source+=' QWORD '+','.join('OFFSET '+symbols[k]for k in('WMT_class','WMT_layout','WMT_ctor','Throwable_type'))+'\n QWORD 7 DUP(0)\nboom_varhandle_reference_access_sites LABEL BYTE\n'
    for row in sites:
        source+=' DWORD '+','.join(map(str,(row['caller_class'],row['constant'],182,row['operation'],row['receiver_type'],
            row['value_or_return_type']if row['value_or_return_type']is not None else 0xffffffff,row['argument_count'],row['result_tag'])))+'\n'
    source+='ALIGN 8\nboom_varhandle_reference_access_dispatch LABEL BYTE\n'
    for row in dispatch:
        source+=f" DWORD {row['operation']},{row['runtime_class']}\n QWORD "+','.join('OFFSET '+row[k]for k in('target','layout','exact_field_address','receiver_class_field_address','field_class_field_address'))+'\n'
        source+=f" DWORD {row['argument_count']},{row['result_tag']},1,0\n"
    return dict(sites=native+'END\n',runtime=source+KERNEL.read_text(encoding='utf8')+'\nEND\n')
