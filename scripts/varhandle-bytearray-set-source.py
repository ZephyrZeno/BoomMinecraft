"""Source-bound plain byte-array-view SET adapters to original Java setters."""
from pathlib import Path
import importlib.util,copy,re
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
G=load('bytearray_SET_retained_GET','varhandle-bytearray-get-cohort-source.py');O=G.OLD;A=G.A;I=G.I;R=G.R;check=O.check
SERVICE='boom_varhandle_bytearray_set'
KERNEL=ROOT/'native/providers/varhandle_bytearray_set.asm.inc'

def selected(cls,fact,selection):
    check(selection['selected_methods'].get(str(fact['UID']))==dict(class_id=cls['id'],name=fact['name'],descriptor=fact['descriptor'],code_sha256=fact['Code_SHA256'],source_sha256=cls['origin']['sha256']),'Already selected complete original Java Code required')

def sites(caller,blob,holder,holder_blob,selection):
    raw=O.original(caller,blob,I);vh=O.original(holder,holder_blob,I);check(vh.name=='java/lang/invoke/VarHandle','Original VarHandle holder required')
    declarations=[(uid,o,m)for(uid,o,m)in O.methods(holder,vh).values()if m['name']=='set'];check(len(declarations)==1,'Unique original set declaration required');uid,ordinal,m=declarations[0]
    check(m['descriptor']=='([Ljava/lang/Object;)V'and m['access']==401 and vh.code(m)is None,'Original native varargs SET declaration required; it is not a Java call target')
    _,annotations=R.original_methods(holder_blob);check('Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'in annotations[ordinal]['annotations'],'Original signature-polymorphic annotation required');rows={}
    for mid,slot,method in O.methods(caller,raw).values():
        code=raw.code(method)
        if not code:continue
        for op in I.stream(code['bytes']):
            if op['opcode']!=182:continue
            cp=op['operand']['Constant'];member=raw.member(cp)
            if member['owner']!=vh.name or member['name']!='set':continue
            match=re.fullmatch(r'\(\[BI([CSIJFD])\)V',member['descriptor'])
            if not match:continue
            check(member['interface']is False,'Original invokevirtual Methodref required');value=match[1];row=rows.setdefault(cp,dict(caller_class=caller['id'],constant=cp,opcode=182,label=f'boom_batch_call_{caller["id"]}_{cp}_182',operation='set',bridge_operation=2,access_mode='SET',access_type='SET',callsite_descriptor=member['descriptor'],argument_descriptors=['[B','I',value],result_descriptor='V',value_descriptor=value,value_wire=O.WIRES[value],argv_slots=4,original_CP_member=member,original_Class_SHA256=caller['origin']['sha256'],occurrences=[]))
            fact=O.method_fact(caller,raw,mid,slot,method,I);selected(caller,fact,selection);row['occurrences'].append(dict(UID=mid,ordinal=slot,name=method['name'],descriptor=method['descriptor'],BCI=op['pc'],Code_SHA256=fact['Code_SHA256'],Code_bytes=fact['Code_bytes']))
    check(rows,'Selected original byte-array SET callsites required')
    return sorted(rows.values(),key=lambda r:r['constant']),dict(native_declaration=O.method_fact(holder,vh,uid,ordinal,m,I),annotation=annotations[ordinal]['annotations'],source_declaration_is_callable_target=False)

def family(cls,blob,previous,selection):
    raw=O.original(cls,blob,I);fresh=O.family(cls,blob,I=I)
    for k,v in fresh.items():
        if k in('original_target','original_index'):check(all(previous[k].get(a)==b for a,b in v.items()),'Original retained GET family Code must replay')
        else:check(previous.get(k)==v,'Original retained GET family must replay')
    value=previous['result_descriptor'];members=[(uid,o,m)for(uid,o,m)in O.methods(cls,raw).values()if m['name']=='set'];check(len(members)==1,'Unique original plain setter required');uid,ordinal,m=members[0]
    check(m['access']==8 and m['descriptor']=='(Ljava/lang/invoke/VarHandle;Ljava/lang/Object;I'+value+')V','Original package-static setter contract required');fact=O.method_fact(cls,raw,uid,ordinal,m,I);selected(cls,fact,selection);selected(cls,fresh['original_index'],selection)
    ops=list(I.stream(raw.code(m)['bytes']));expected=[42,192,58,43,192,58,178,25,25,28,184,133,178,133,97,dict(C=29,S=29,I=29,J=33,F=37,D=41)[value]]+([184]if value in('F','D')else[])+[25,180,182,177]
    check([o['opcode']for o in ops]==expected,'Whole original plain setter opcode flow required');check(raw.class_name(ops[1]['operand']['Constant'])==raw.name and raw.class_name(ops[4]['operand']['Constant'])=='[B','Original runtime handle and byte-array casts required')
    calls=[r for r in fact['references']if r['opcode']in(182,183,184,185)];index,=[r for r in calls if r['member']['name']=='index'];check(index['PC']==20 and index['member']==dict(owner=raw.name,name='index',descriptor='([BI)I',interface=False),'Original unaligned bounds helper required')
    unsafe,=[r for r in calls if r['member']['owner']=='jdk/internal/misc/Unsafe'];kind=dict(C='Char',S='Short',I='Int',J='Long',F='Int',D='Long')[value];wire=dict(F='I',D='J').get(value,value)
    check(unsafe['PC']==(38 if value in('F','D')else 35)and unsafe['member']==dict(owner='jdk/internal/misc/Unsafe',name='put'+kind+'Unaligned',descriptor='(Ljava/lang/Object;J'+wire+'Z)V',interface=False),'Original unaligned write and per-receiver byte order required');be,=[r for r in fact['references']if r['opcode']==180];check(be['PC']==(35 if value in('F','D')else 32)and be['member']['name']=='be'and be['member']['descriptor']=='Z','Original receiver byte-order field required')
    if value in('F','D'):
        bitcast,=[r for r in calls if r['member']['owner']in('java/lang/Float','java/lang/Double')];check(bitcast['PC']==30 and bitcast['member']==dict(owner='java/lang/Float'if value=='F'else'java/lang/Double',name='floatToRawIntBits'if value=='F'else'doubleToRawLongBits',descriptor='(F)I'if value=='F'else'(D)J',interface=False),'Original raw-bit conversion required')
    return dict(receiver_GET_family=copy.deepcopy(previous),runtime_class=cls['id'],runtime_class_name=cls['name'],value_descriptor=value,value_type=previous['result_type'],value_wire=O.WIRES[value],width_bytes=O.WIDTHS[value],original_setter=fact,original_index=fresh['original_index'],original_Unsafe_call=unsafe,byte_order_field=be,normal_entry='boom_m'+str(uid),layout=previous['layout'],class_symbol=previous['class_symbol'],exact_field_address=previous['exact_field_address'],whole_original_Java_Code_retained=True,no_alignment_rejection_for_plain_set=True,other_modes_not_admitted=True)

def validate_model(model):
    check(type(model)is dict and model.get('rule')=='original_bytearray_plain_SET_v1','Qualified plain SET model required');base=model['receiver_GET_model'];G.validate_model(base)
    for k in('type_capacity','source_epoch','namespace_token','byte_array_type','int_type','symbols','BSPC'):check(model[k]==base[k],'Retained runtime namespace binding required')
    types=model['canonical_types'];check(set(types)=={'Object','MemberName','NativeEntryPoint',*'ZBCSIJFDV'}and all(type(t)is int and 0<t<model['type_capacity']for t in types.values())and len(set(types.values()))==12,'Complete canonical original type sorts required');check(types['I']==model['int_type']and types['V']==model['void_type'],'Original int/void binding required');families=model['families'];rows=model['sites'];check(type(families)is list and len(families)==6 and {f['value_descriptor']for f in families}==set(O.WIRES),'Exactly six original setter families required');check(type(rows)is list and 1<=len(rows)<=0x100000 and len({r['label']for r in rows})==len(rows),'Unique bounded nonempty original SET sites required')
    originals={f['result_descriptor']:f for f in base['families']}
    for f in families:
        v=f['value_descriptor'];old=originals[v];target=f['original_setter'];check(f['receiver_GET_family']==old and f['runtime_class']==old['runtime_class']and f['runtime_class_name']==old['runtime_class_name'],'Exact retained runtime receiver required');check(f['value_type']==old['result_type']==types[v]and f['value_wire']==O.WIRES[v]and f['width_bytes']==O.WIDTHS[v],'Original primitive argument type/wire/width required');check((target['class_id'],target['owner'],target['name'],target['access'],target['descriptor'])==(f['runtime_class'],f['runtime_class_name'],'set',8,'(Ljava/lang/invoke/VarHandle;Ljava/lang/Object;I'+v+')V'),'Exact source setter signature required');check(type(target['UID'])is int and 0<target['UID']<1<<32 and f['normal_entry']=='boom_m'+str(target['UID']),'Source-derived original setter entry required')
        for k in('layout','class_symbol','exact_field_address'):check(f[k]==old[k],'Retained source field/layout mapping required')
        check(f['whole_original_Java_Code_retained']is True and f['no_alignment_rejection_for_plain_set']is True and f['other_modes_not_admitted']is True,'Plain Java delegation boundaries required')
    for row in rows:
        v=row['value_descriptor'];check(v in O.WIRES and type(row['caller_class'])is int and 0<row['caller_class']<model['type_capacity']and type(row['constant'])is int and 0<row['constant']<65536,'Original source callsite domain required');check(row['label']==f'boom_batch_call_{row["caller_class"]}_{row["constant"]}_182','Exact original CP label required');check((row['opcode'],row['operation'],row['bridge_operation'],row['access_mode'],row['access_type'],row['argv_slots'])==(182,'set',2,'SET','SET',4),'Only plain SET compact argv4 admitted');check(row['argument_descriptors']==['[B','I',v]and row['result_descriptor']=='V'and row['result_type']==types['V']and row['callsite_descriptor']=='([BI'+v+')V','Original void result and trailing primitive argument required');check(row['value_type']==types[v]and row['value_wire']==O.WIRES[v],'Original site primitive type/wire join required');check(row['original_CP_member']==dict(owner='java/lang/invoke/VarHandle',name='set',descriptor=row['callsite_descriptor'],interface=False),'Original VarHandle SET Methodref required');check(row['occurrences']and all(type(o['UID'])is int and o['UID']>0 for o in row['occurrences']),'Original selected Code occurrences required')

def render(model,fragment):
    validate_model(model);check(fragment==KERNEL.read_text(encoding='utf8'),'Exact production SET kernel required');rows=model['sites'];families=model['families'];symbols=model['symbols'];site=['option casemap:none','EXTERN '+SERVICE+':PROC','EXTERN boom_varhandle_bytearray_set_pool:BYTE','EXTERN boom_varhandle_bytearray_set_sites:BYTE']
    for n,r in enumerate(rows):
        name=r['label'];site+=['PUBLIC '+name,'.code',name+' PROC FRAME',' .endprolog',' lea r8,boom_varhandle_bytearray_set_pool',' lea r9,boom_varhandle_bytearray_set_sites+'+str(n*64),' jmp '+SERVICE,name+' ENDP']
    site+=['END',''];imports={k:'PROC'for k in('boom_heap_contains','boom_runtime_row','boom_object_check','boom_class_ensure32','boom_object_new','boom_exception_set32')};imports.update({n:'BYTE'for n in symbols.values()});imports[symbols['WMT_ctor']]='PROC'
    for f in families:imports.update({f['normal_entry']:'PROC',f['layout']:'BYTE',f['class_symbol']:'BYTE',f['exact_field_address']:'PROC'})
    service=['option casemap:none',*('EXTERN '+n+':'+k for n,k in sorted(imports.items())),'.const','ALIGN 8','PUBLIC boom_varhandle_bytearray_set_pool','PUBLIC boom_varhandle_bytearray_set_sites','PUBLIC boom_varhandle_bytearray_set_dispatch','boom_varhandle_bytearray_set_pool DWORD 050534256h,1,192,'+str(len(rows)),' QWORD '+','.join('OFFSET '+symbols[k]for k in('heap_cell','runtime_map','class_pool')),' QWORD OFFSET boom_varhandle_bytearray_set_sites,OFFSET boom_varhandle_bytearray_set_dispatch',' DWORD 6,64,80,4',' QWORD '+','.join('OFFSET '+symbols[k]for k in('WMT_class','WMT_layout','WMT_ctor','Throwable_type')),' DWORD '+','.join(map(str,[model['type_capacity'],model['byte_array_type'],model['int_type'],model['void_type']])),' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token']),' QWORD OFFSET '+symbols['BSPC'],' QWORD 0,0,0,0,0,0','ALIGN 8','boom_varhandle_bytearray_set_sites LABEL BYTE']
    for r in rows:service+=[' DWORD '+','.join(map(str,[r['caller_class'],r['constant'],182,2,model['byte_array_type'],model['int_type'],r['value_type'],r['value_wire'],4,model['void_type']])),' QWORD 0,0,0']
    service+=['ALIGN 8','boom_varhandle_bytearray_set_dispatch LABEL BYTE']
    for f in families:service+=[' DWORD 2,'+str(f['runtime_class']),' QWORD OFFSET '+f['normal_entry']+',OFFSET '+f['layout']+',OFFSET '+f['exact_field_address'],' DWORD '+','.join(map(str,[model['byte_array_type'],model['int_type'],f['value_type'],f['value_wire'],3,1])),' QWORD 0,OFFSET '+f['class_symbol']+',0']
    service+=[fragment,'END',''];return dict(sites='\n'.join(site),service='\n'.join(service),imports=imports,exports=dict(sites=[r['label']for r in rows],service=[SERVICE,'boom_varhandle_bytearray_set_pool','boom_varhandle_bytearray_set_sites','boom_varhandle_bytearray_set_dispatch']))
