"""Append source-declared ordinary constructors to RTCN, NIVK and CINV64.

The selected site requires the actual compiler entry, class descriptor, layout
and parameter type records. The caller must separately qualify their machine
providers and root lifetime before linking or publishing a class.
"""
import importlib.util
from pathlib import Path
import re

spec=importlib.util.spec_from_file_location('named_ctor_source_helpers',Path(__file__).with_name('derived-captured-lambda-runtime-source.py'))
C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)
need=C.require


def declarations(namespace,members):
    g,=namespace['named_additions']
    need(members['schema']=='ordinary_named_member_catalogue_append_v1'and
         members['Class_SHA256']==g['source_sha256']and members['new_type_capacity']==namespace['type_capacity']and
         members['new_method_capacity']==namespace['method_capacity'],'Same complete ordinary member/namespace source required')
    declared=[m for m in g['methods']if m['name']=='<init>'];rows=members['constructors']
    need(len(rows)==len(declared),'Every original constructor must be retained')
    for row,method in zip(rows,declared):
        need(row['method_uid']==method['id']and row['declared_slot']==method['ordinal']and
             row['descriptor']==method['descriptor']and row['access']==method['access']and
             row['Code_SHA256']==method['code_sha256']and not row['access']&0x508 and row['descriptor'].endswith(')V'),
             'Original concrete constructor declaration and Code identity required')
    return g,rows


def append_catalogue(edit,namespace,members):
    g,rows=declarations(namespace,members);oldcap=namespace['old_type_capacity'];newcap=namespace['type_capacity']
    oldrows=C.constructor_count(edit.text,oldcap);newrows=oldrows+len(rows)
    edit.replace(f'boom_provider_constructor_pool DWORD 04E435452h,1,{oldcap},{oldrows}',
        f'boom_provider_constructor_pool DWORD 04E435452h,1,{newcap},{newrows}','Ordinary RTCN type/constructor counts')
    marker='ALIGN 8\nprovider_ctor_rows LABEL BYTE\n';label='provider_ctor_ranges LABEL BYTE\n'
    block=edit.text.split(label,1)[1].split(marker,1)[0]
    need(len(block.splitlines())==oldcap,'Complete original constructor Range16 directory required')
    edit.replace(marker,f' DWORD {oldrows},{len(rows)},1,0\n'+marker,'Available ordinary declared-constructor range')
    at=edit.text.index('provider_ctor_rows LABEL BYTE\n')+len('provider_ctor_rows LABEL BYTE\n')
    pattern=re.compile(r' DWORD \d+,\d+,\d+,\d+\n QWORD [^\n]+\n DWORD \d+,\d+\n QWORD [^\n]+\n DWORD \d+,\d+\n QWORD [^\n]+\n DWORD \d+,0\n QWORD [^\n]+\n')
    for _ in range(oldrows):
        match=pattern.match(edit.text,at);need(match is not None,'Complete retained RTCN Row80 required');at=match.end()
    extra='';payload=''
    for index,row in enumerate(rows):
        prefix=f'named_ctor_{g["type_id"]}_{index}_';attrs=row['raw_reflection_attributes']
        signature=attrs['signature'].encode('utf-16-le','surrogatepass')if attrs['signature']is not None else b''
        ann=bytes.fromhex(attrs['annotations']or'');par=bytes.fromhex(attrs['parameter_annotations']or'')
        ptr=lambda name,present:'OFFSET '+prefix+name if present else'0'
        extra+=f' DWORD {g["type_id"]},{row["declared_slot"]},{row["access"]&0x1dff},{len(row["parameters"])}\n'
        extra+=' QWORD '+ptr('params',row['parameters'])+','+ptr('exceptions',row['exceptions'])+'\n'
        extra+=f' DWORD {len(row["exceptions"])},0\n QWORD '+ptr('signature',signature)+f'\n DWORD {len(signature)//2},{len(ann)}\n'
        extra+=' QWORD '+ptr('annotations',ann)+f'\n DWORD {len(par)},0\n QWORD '+ptr('parameter_annotations',par)+'\n'
        for name,values in [('params',row['parameters']),('exceptions',row['exceptions'])]:
            if values:payload+=prefix+name+' DWORD '+','.join(map(str,values))+'\n'
        for name,data in [('signature',signature),('annotations',ann),('parameter_annotations',par)]:
            if data:payload+=prefix+name+' LABEL BYTE\n'+''.join(' BYTE '+','.join(map(str,data[i:i+32]))+'\n'for i in range(0,len(data),32))
    anchor=edit.text[at:at+min(100,len(edit.text)-at)];need(anchor,'Original RTCN row/payload boundary required')
    edit.replace(anchor,extra+payload+anchor,'Original ordinary Row80 declarations and raw attributes')
    return oldrows,newrows


def append_invoke(edit,namespace,members,oldrows):
    g,rows=declarations(namespace,members);oldcap=namespace['old_type_capacity'];newcap=namespace['type_capacity']
    edit.replace(f'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,{oldcap},{oldrows}',
        f'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,{newcap},{oldrows+len(rows)}','Ordinary NIVK type/row counts')
    label='provider_cinvoke_records LABEL BYTE\n';at=edit.text.index(label)+len(label);end=edit.text.index('.code\n',at);body=edit.text[at:end]
    need(len(body.splitlines())==2*oldrows,'Complete retained NIVK Row32 directory required')
    extra=''.join(f' DWORD {g["type_id"]},{r["declared_slot"]},{r["method_uid"]},{r["access"]&0x1dff},{len(r["parameters"])},1\n QWORD 0\n'for r in rows)
    edit.replace(label+body+'.code\n',label+body+extra+'.code\n','Actual ordinary constructor invocation records')


def append_sites(edit,namespace,members,oldrows,descriptor_types):
    g,rows=declarations(namespace,members)
    label='boom_provider_constructor_selected_sites LABEL QWORD\n';start=edit.text.index(label)+len(label)
    found=re.search(r'(?m)^ALIGN 8\nprovider_cinvoke_site\d+ DWORD',edit.text[start:]);need(found is not None,'Exact retained selected constructor-site boundary required')
    end=start+found.start();body=edit.text[start:end]
    need(len(body.splitlines())==oldrows,'Complete original selected constructor site index required')
    refs='';data='';imports=set()
    for index,row in enumerate(rows):
        ordinal=oldrows+index;typ=g['type_id'];uid=row['method_uid'];params,_=descriptor_types(row['descriptor'])
        need(len(params)==len(row['parameters']),'Exact constructor parameter descriptor bindings required')
        refs+=f' QWORD OFFSET provider_cinvoke_site{ordinal},0\n'
        ptr=f'OFFSET provider_cinvoke_params{ordinal}'if params else'0'
        data+=f'ALIGN 8\nprovider_cinvoke_site{ordinal} DWORD 0564E4943h,1,{typ},{len(params)},0,0\n QWORD OFFSET boom_layout{typ},OFFSET boom_class{typ},OFFSET boom_m{uid},{ptr}\n DWORD {uid},0\n'
        if params:data+=f'provider_cinvoke_params{ordinal} LABEL BYTE\n'
        for desc,tid in zip(params,row['parameters']):
            kind='ZBCSIJFD'.index(desc)if desc in 'ZBCSIJFD'else 8
            need(kind==8 and desc.startswith(('L','['))or kind<8,'Exact scalar/reference CINV argument kind required')
            data+=f' DWORD {kind},{tid}\n QWORD '+(f'OFFSET boom_t{tid}'if kind==8 else'0')+'\n'
            if kind==8:imports.add(f'boom_t{tid}')
        imports|={f'boom_layout{typ}',f'boom_class{typ}',f'boom_m{uid}'}
    anchor=edit.text[end:end+min(100,len(edit.text)-end)]
    edit.replace(label+body,label+body+refs,'Ordinary selected constructor-site index append')
    edit.replace(anchor,data+anchor,'Actual compiler-bound ordinary CINV64 and parameter records')
    edit.externs(imports)
