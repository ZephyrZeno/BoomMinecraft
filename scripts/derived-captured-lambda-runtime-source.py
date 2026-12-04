"""Metadata-only instance-layout/constructor/dispatch append helpers.

All executable Java bodies remain compiler inputs. These source edits retain
the exact old catalogue/code complement; they do not implement symbolic REF8.
"""
import hashlib
import json
from pathlib import Path
import re
import zipfile

PROFILE='caller-captured-reference-lambda'


def require(ok,message):
    if not ok:raise ValueError(message)


def fields(slot):
    return slot['fields']if slot.get('definition_profile')==PROFILE else[slot['static_field']]if 'static_field'in slot else[]


def slot_shape(slot,type_id,method_uid,field_uid,N):
    proof=N.read(slot['definition_source']);host=proof['host'];fs=slot['fields'];ms=slot['methods'];nf=len(fs)
    require(slot['type_id']==slot['class_id']==type_id and 1<=nf<=16 and
            slot['layout']==dict(abi=2,payload_bytes=8*nf,reference_prefix=nf,fields=fs),'Captured reference layout differs')
    require(slot['initializer']is None and 'static_field'not in slot and slot['raw_class_name']==slot['defined_name']==proof['raw_class_name'] and
            slot['lookup_type']==slot['access_domain_alias']==host['type_id'] and slot['effective_nest_host']==host['nest_host_type_id'],
            'Captured source identity/NoWork domain differs')
    require(slot['type']==dict(kind=1,parent_component=proof['type_ids']['Ljava/lang/Object;'],
            ancestors=sorted([proof['type_ids']['Ljava/lang/Object;'],proof['interfaces'][0]['type_id']])),'Captured TYPE hierarchy differs')
    mirror=slot['class_mirror']
    require(mirror==dict(component=None,flags=2,loader=host['loader'],major=65,module=host['module'],raw_access=0x1030,
            superclass=proof['type_ids']['Ljava/lang/Object;'],type_id=type_id),'Captured canonical mirror domain differs')
    require(slot['runtime_class_name']==slot['defined_name'].replace('/','.')+'/0x'+format(type_id,'016x')and
            re.fullmatch(r'[0-9a-f]{64}',slot['source_sha256'])is not None,'Captured source name/SHA differs')
    for j,f in enumerate(fs):
        require(f['id']==field_uid+j and f['class_id']==type_id and f['index']==j and f['access']==0x12 and
                f['descriptor'].startswith(('L','['))and f['offset']==8*j and f['storage_bytes']==f['width']==8 and f['reference']is True,
                'Actual contiguous captured reference Field/layout required')
    require(len(ms)==2 and [(m['id'],m['class_id'],m['ordinal'])for m in ms]==[(method_uid,type_id,0),(method_uid+1,type_id,1)]and
            ms[0]['name']=='<init>'and ms[0]['access']==2 and ms[0]['descriptor']=='('+''.join(f['descriptor']for f in fs)+')V'and
            ms[1]['access']==1 and ms[1]['name']not in('<init>','<clinit>')and
            [m['frame_flags']for m in ms]==[5,4],'Original constructor/SAM method shape differs')


def append_fields(rows,arena,ranges,slot):
    fs=slot['fields'];require(slot['type_id']==len(ranges),'Captured Class field range must append')
    ranges.append([len(rows),len(fs)])
    for f in fs:
        require(f['id']==len(rows)and f['class_id']==slot['type_id']and f['access']==0x12,'Contiguous captured FieldID required')
        encoded=f['name'].encode('utf-16-le');units=[int.from_bytes(encoded[i:i+2],'little')for i in range(0,len(encoded),2)]
        rows.append(dict(id=f['id'],class_id=slot['type_id'],class_sha256=slot['source_sha256'],field_index=f['index'],
            name=f['name'],descriptor=f['descriptor'],access=f['access'],kind=9,storage_bytes=8,reference=True,
            name_offset=len(arena),name_units=len(units),address_map=f['id']))
        arena.extend(units)


def fmap_assembly(slots):
    text='\n.const\n'
    for g in slots:
        for f in fields(g):
            n=f['id'];text+=f'ALIGN 8\nPUBLIC boom_batch_field_record{n}\nboom_batch_field_record{n} DWORD 0464D4150h,1,1,8,1,0\n QWORD OFFSET boom_batch_field_rows{n}\nboom_batch_field_rows{n} DWORD {g["type_id"]},{f["offset"]}\n.code\nPUBLIC boom_field_map{n}\nboom_field_map{n} PROC\n lea r8,boom_batch_field_record{n}\n lea r9,boom_runtime_type_map\n jmp boom_field_address\nboom_field_map{n} ENDP\n.const\n'
    return text


def constructor_count(text,oldcap):
    m=re.search(r'(?m)^boom_provider_constructor_pool DWORD 04E435452h,1,(\d+),(\d+)$',text)
    require(m is not None and int(m[1])==oldcap,'Exact RTCN type/row capacity required')
    return int(m[2])


def append_constructors(edit,namespace,slots,oldcap,newcap,N):
    oldrows=constructor_count(edit.text,oldcap);newrows=oldrows+len(slots)
    edit.replace(f'boom_provider_constructor_pool DWORD 04E435452h,1,{oldcap},{oldrows}',
                 f'boom_provider_constructor_pool DWORD 04E435452h,1,{newcap},{newrows}','Actual captured RTCN capacities')
    marker='ALIGN 8\nprovider_ctor_rows LABEL BYTE\n'
    ranges=edit.text.split('provider_ctor_ranges LABEL BYTE\n',1)[1].split(marker,1)[0]
    require(len(ranges.splitlines())==oldcap,'Actual RTCN Range16 count differs')
    edit.replace(marker,''.join(f' DWORD {oldrows+i},1,1,0\n'for i in range(len(slots)))+marker,'Real captured Constructor ranges')
    start=edit.text.index('provider_ctor_rows LABEL BYTE\n')+len('provider_ctor_rows LABEL BYTE\n')
    at=start
    pattern=re.compile(r' DWORD \d+,\d+,\d+,\d+\n QWORD [^\n]+\n DWORD \d+,\d+\n QWORD [^\n]+\n DWORD \d+,\d+\n QWORD [^\n]+\n DWORD \d+,0\n QWORD [^\n]+\n')
    for _ in range(oldrows):
        m=pattern.match(edit.text,at);require(m is not None,'Exact original RTCN Row80 source required');at=m.end()
    extra='';params=''
    for g in slots:
        proof=N.read(g['definition_source']);types=[proof['type_ids'][f['descriptor']]for f in g['fields']];cid=g['type_id'];label=f'derived_ctor_params{cid}'
        extra+=f' DWORD {cid},0,2,{len(types)}\n QWORD OFFSET {label},0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n'
        params+=label+' DWORD '+','.join(map(str,types))+'\n'
    anchor=edit.text[at:at+min(100,len(edit.text)-at)];require(anchor,'RTCN row tail anchor required')
    edit.replace(anchor,extra+params+anchor,'Actual captured RTCN Row80 and parameter vectors')
    return oldrows,newrows


def append_constructor_invoke(edit,slots,oldcap,newcap,oldrows):
    head=f'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,{oldcap},{oldrows}'
    edit.replace(head,f'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,{newcap},{oldrows+len(slots)}','Captured NIVK capacities')
    begin=edit.text.index('provider_cinvoke_records LABEL BYTE\n')+len('provider_cinvoke_records LABEL BYTE\n')
    end=edit.text.index('.code\n',begin);body=edit.text[begin:end]
    require(len(body.splitlines())==2*oldrows,'NIVK original record count differs')
    extra=''.join(f' DWORD {g["type_id"]},0,{g["methods"][0]["id"]},2,{len(g["fields"])},1\n QWORD 0\n'for g in slots)
    edit.replace('provider_cinvoke_records LABEL BYTE\n'+body+'.code\n','provider_cinvoke_records LABEL BYTE\n'+body+extra+'.code\n','Real captured constructor invocation records')


def append_constructor_sites(edit,slots,oldrows,N):
    label='boom_provider_constructor_selected_sites LABEL QWORD\n';start=edit.text.index(label)+len(label)
    found=re.search(r'(?m)^ALIGN 8\nprovider_cinvoke_site\d+ DWORD',edit.text[start:]);require(found is not None,'Actual selected constructor sites boundary required')
    end=start+found.start();body=edit.text[start:end]
    require(len(body.splitlines())==oldrows,'Selected Ctor site index count differs')
    refs='';data='';imports=set()
    for i,g in enumerate(slots):
        row=oldrows+i;cid=g['type_id'];uid=g['methods'][0]['id'];proof=N.read(g['definition_source']);types=[proof['type_ids'][f['descriptor']]for f in g['fields']]
        refs+=f' QWORD OFFSET provider_cinvoke_site{row},0\n'
        data+=f'ALIGN 8\nprovider_cinvoke_site{row} DWORD 0564E4943h,1,{cid},{len(types)},0,0\n QWORD OFFSET boom_layout{cid},OFFSET boom_class{cid},OFFSET boom_m{uid},OFFSET provider_cinvoke_params{row}\n DWORD {uid},0\nprovider_cinvoke_params{row} LABEL BYTE\n'
        data+=''.join(f' DWORD 8,{t}\n QWORD OFFSET boom_t{t}\n'for t in types)
        imports|={f'boom_layout{cid}',f'boom_class{cid}',f'boom_m{uid}'}|{f'boom_t{t}'for t in types}
    anchor=edit.text[end:end+min(100,len(edit.text)-end)]
    edit.replace(label+body,label+body+refs,'Captured selected constructor site index tail')
    edit.replace(anchor,data+anchor,'Real compiler-bound captured CINV64 sites')
    edit.externs(imports)


def append_dispatch(edit,namespace,slots,summary,N,*,current_units=None):
    """Append receivers through the original table recipes, not a SAM shortcut."""
    proof=N.read(namespace['definition_source'])
    if current_units is None:
        parent=N.read(namespace['parent']);metadata=N.read(parent['metadata_candidate'])
        current_units={u['role']:u for u in metadata['units']}
    owner=current_units['mhn-method-pool-and-original-services']
    source=N.checked(owner['assembly']).read_text(encoding='utf8')
    ranges=source.split('mhmm_class_method_ranges LABEL DWORD\n',1)[1].split('ALIGN 4\nmhmm_method_facts LABEL BYTE\n',1)[0].splitlines()
    I=N._module('captured_dispatch_IR','verify-translation-ir.py');C=N._module('captured_dispatch_classes','constructor-provider-source.py')
    reader=C.RawClasses(summary);decls={}
    try:
        for name,cid in [('java/lang/Object',proof['type_ids']['Ljava/lang/Object;'])]+[(x['name'],x['type_id'])for x in proof['interfaces']]:
            origin=reader.system.catalog['classes'][name.replace('/','.')];blob=reader.read(dict(origin=origin));raw=I.Source(blob)
            first,count=map(int,re.fullmatch(r' DWORD (\d+),(\d+)',ranges[cid]).groups());require(count==len(raw.methods),'Actual ClassMethodRange/dispatch declarations differ')
            for j,m in enumerate(raw.methods):decls[first+j]=dict(m,UID=first+j,holder=cid)
    finally:reader.close()
    with zipfile.ZipFile(N.checked(N.artifact(summary['dispatch']['index']['path'])))as z:
        tables=[json.loads(line)for line in z.open('tables.jsonl')if json.loads(line)['resolved_method']in decls]
    changed=[];imports=set()
    row_pattern=re.compile(r' DWORD (\d+),\d+\n QWORD (?:0|OFFSET boom_m\d+)\n')
    for t in tables:
        tid=t['id'];label=f'boom_batch_vtable{tid}'
        match=re.search(r'(?m)^'+label+r' DWORD 056445350h,1,(\d+),0\n QWORD OFFSET boom_batch_vrows'+str(tid)+r',([^\n]+)\n DWORD (\d+),0\nboom_batch_vrows'+str(tid)+r' LABEL BYTE\n',edit.text)
        if match is None:continue
        at=match.end();count=int(match[1]);receivers=[]
        for _ in range(count):
            row=row_pattern.match(edit.text,at);require(row is not None,'Complete actual dispatch rows required')
            receivers.append(int(row[1]));at=row.end()
        require(all(a<b for a,b in zip(receivers,receivers[1:]))and receivers[-1]<slots[0]['type_id'],'Dispatch receiver prefix must remain ordered')
        decl=decls[t['resolved_method']];extra=''
        for g in slots:
            sam=g['methods'][1]
            if (sam['name'],sam['descriptor'])==(decl['name'],decl['descriptor']):target=sam['id']
            else:
                choices=[m for m in decls.values()if m['holder']==proof['type_ids']['Ljava/lang/Object;']and
                         (m['name'],m['descriptor'])==(decl['name'],decl['descriptor'])and not m['access']&(8|2|0x400)]
                require(len(choices)==1,'Source-proven inherited Object dispatch target required');target=choices[0]['UID']
            extra+=f' DWORD {g["type_id"]},0\n QWORD OFFSET boom_m{target}\n';imports.add(f'boom_m{target}')
        before=edit.text[match.start():at];after=before.replace(f'{label} DWORD 056445350h,1,{count},0',f'{label} DWORD 056445350h,1,{count+len(slots)},0',1)+extra
        edit.replace(before,after,'Actual captured receiver dispatch:'+str(tid));changed.append(dict(id=tid,resolved_method=t['resolved_method'],old_rows=count,new_rows=count+len(slots)))
    require(any(t['resolved_method']==proof['interfaces'][0]['method_uid']for t in changed),'Actual functional-interface dispatch table missing')
    edit.externs(imports)
    return changed
