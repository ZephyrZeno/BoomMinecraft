"""Select one source-qualified ordinary receiver with original dispatch rules.

Only the new receiver and its complete raw ancestry are needed. Sparse maps
retain actual runtime TypeIDs and MethodUIDs; no placeholder class or method is
created. The existing resolver/selector executes unchanged on this closed view.
Old receiver rows remain exact. Target availability is a separate obligation.
"""
import hashlib
import importlib.util
from pathlib import Path
import re


def load(name):
    spec=importlib.util.spec_from_file_location('named_dispatch_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

N=load('named-generated-class-namespace-source');D=load('verify-batch-dispatch');need=N.need


def receiver_model(record,original_classes,original_sources):
    typ=record['type_id'];needed=set(record['type']['ancestors']);sources={s['runtime_type_id']:s['class_file']for s in original_sources}
    need(len(sources)==len(original_sources)and needed<=sources.keys(),'Unique complete original ancestry sources required')
    rows={};parsed={};source_facts=[];resolve=N.original_resolver(original_classes)
    loader=record['type']['defining_loader'];need(loader in N.LOADERS,'Qualified generated receiver loader required')
    need(record['class_mirror']['loader']==N.LOADERS[loader],'Receiver loader metadata differs')
    for cid in sorted(needed|{typ}):
        if cid==typ:
            ref=record['class_file'];origin=dict(loader=loader,sha256=record['source_sha256'])
            ids=[m['id']for m in record['methods']]
        else:
            ref=sources[cid];cls=original_classes[cid];need(cls['id']==cid and cls['origin']['loader']in N.LOADERS,'Exact retained loader-qualified hierarchy identity required')
            origin=cls['origin'];ids=cls['method_ids'];need(ref['digest']['sha256']==origin['sha256'],'Original hierarchy Source differs')
        blob=N.A.checked(ref).read_bytes();raw=N.I.Source(blob);parsed[cid]=raw
        need(len(raw.methods)==len(ids),'Complete actual declared method ownership required')
        rows[cid]=dict(id=cid,name=raw.name,access=raw.access,superclass=raw.parent,interfaces=raw.interfaces,method_ids=ids,origin=origin)
        if cid!=typ:need(all(rows[cid][key]==original_classes[cid][key]for key in('name','access','superclass','interfaces')),'Original hierarchy header differs')
        source_facts.append(dict(class_id=cid,class_file=ref,method_ids=ids))
    names={row['name']:cid for cid,row in rows.items()};need(len(names)==len(rows),'Unambiguous source hierarchy names required')
    model=object.__new__(D.Model);model.classes=rows;model.parents={};model.ancestry={};model.inventory={};model.indices={};model.methods={cid:{}for cid in rows}
    def ancestry(cid,active=()):
        need(cid not in active,'Acyclic complete original hierarchy required')
        if cid in model.ancestry:return model.ancestry[cid]
        raw=parsed[cid];result={cid};parents=([raw.parent]if raw.parent else[])+raw.interfaces
        for name in parents:
            resolved=resolve(name,N.LOADERS[rows[cid]['origin']['loader']])
            need(name in names and names[name]==resolved,'Complete correctly delegated original hierarchy name required')
            result|=ancestry(resolved,active+(cid,))
        model.parents[cid]=names[raw.parent]if raw.parent else None;model.ancestry[cid]=result;return result
    for cid in rows:ancestry(cid)
    need(model.ancestry[typ]==needed|{typ},'Reserved complete ancestry must equal raw source closure')
    model.root=names.get('java/lang/Object');need(model.root is not None,'Source Object root required')
    for cid,row in rows.items():
        raw=parsed[cid]
        for ordinal,(uid,method)in enumerate(zip(row['method_ids'],raw.methods)):
            key=method['name'],method['descriptor'];need(key not in model.methods[cid]and uid not in model.inventory,'Unique actual method signatures and UIDs required')
            code=raw.code(method)
            model.inventory[uid]=(cid,*key,row['origin']['sha256'],hashlib.sha256(code['bytes']).hexdigest()if code else None,
                len(code['bytes'])if code else 0,code['max_locals']if code else 0,code['max_stack']if code else 0,method['access'])
            model.methods[cid][key]=uid;model.indices[uid]=ordinal
    return model,dict(type_id=typ,raw_ancestry=source_facts,actual_runtime_IDs_preserved=True,original_selection_rules_unchanged=True,
        method_ids=sorted(model.inventory),selected_receiver_only=True,Java_target_availability_verified=False)


def append_receiver(edit,record,tables,model):
    typ=record['type_id'];facts=[];imports=set();known={t['id']:t for t in tables}
    present={int(value)for value in re.findall(r'(?m)^boom_batch_vtable(\d+) DWORD 056445350h,1,',edit.text)}
    need(present<=known.keys(),'Every current numeric DSPV table needs its original recipe')
    row_pattern=re.compile(r' DWORD (\d+),(\d+)\n QWORD (?:0|OFFSET boom_m\d+)\n')
    for tid in sorted(present):
        table=known[tid];uid=table['resolved_method']
        if uid not in model.inventory:continue
        need(not model.access(uid)&(2|8),'Only ordinary virtual/interface declarations may select the receiver')
        label=f'boom_batch_vtable{tid}';pattern=re.compile(r'(?m)^'+label+r' DWORD 056445350h,1,(\d+),0\n QWORD OFFSET boom_batch_vrows'+str(tid)+r',[^\n]+\n DWORD \d+,0\nboom_batch_vrows'+str(tid)+r' LABEL BYTE\n')
        matches=list(pattern.finditer(edit.text));need(len(matches)==1,'One exact current DSPV header required')
        match,=matches;count=int(match[1]);at=match.end();receivers=[]
        for _ in range(count):
            row=row_pattern.match(edit.text,at);need(row is not None,'Complete original DSPV receiver row required')
            receivers.append(int(row[1]));at=row.end()
        need(receivers==sorted(set(receivers))and(not receivers or receivers[-1]<typ),'Ordered old receiver prefix required')
        target,error=model.select(typ,uid,table['interface'])
        need(error in(0,13,14,15)and(target is not None)==(error==0),'Original target/error selection contract required')
        before=edit.text[match.start():at];after=before.replace(f'{label} DWORD 056445350h,1,{count},0',f'{label} DWORD 056445350h,1,{count+1},0',1)
        after+=f' DWORD {typ},{error}\n QWORD '+(f'OFFSET boom_m{target}'if target is not None else'0')+'\n'
        edit.replace(before,after,f'Ordinary source-selected receiver table {tid}')
        if target is not None:imports.add(f'boom_m{target}')
        facts.append(dict(table_id=tid,resolved_method=uid,interface=table['interface'],receiver=typ,target=target,error=error,old_rows=count,new_rows=count+1))
    need(facts,'One or more actual inherited dispatch tables required')
    edit.externs(imports)
    return facts
