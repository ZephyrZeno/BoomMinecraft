"""Qualify original unresolved invokedynamic sites and append canonical fail stops."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import zipfile

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('protocol_original_pending',ROOT/'scripts/original-pending-method-source.py')
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
A,B,C,D=M.A,M.B,M.C,M.D
require=A.require


def qualify(sources,current,delta,frontiers):
    require(delta['verified_unchanged_prefix_and_explicit_additions'],'Checked original Source delta required')
    require(frontiers and len({r['symbol']for r in frontiers})==len(frontiers)and
        {r['symbol']for r in frontiers}==set(delta['new_diagnostic_symbols']),'Exact newly unresolved original protocol inventory required')
    require(all(r['kind']=='invokedynamic'and r.get('method')is None and r.get('initialization')is None for r in frontiers),
        'Only original invokedynamic protocol frontiers admitted')
    wanted={r['class_id']for r in frontiers};inputs=[];cached={}
    for shard in sources.summary['shards']:
        if not wanted:break
        with zipfile.ZipFile(shard['zip']['path'])as archive:
            names={f'classes/{cid:06}.json':cid for cid in wanted};chosen=sorted(set(names)&set(archive.namelist()))
            if not chosen:continue
            A.checked(shard['zip']);inputs.append(shard['zip'])
            for name in chosen:
                owner=json.loads(archive.read(name));cid=names[name];host=sources.classes[cid]
                require(owner['class_id']==cid and owner['source_sha256']==host['origin']['sha256']and not host['origin'].get('generated'),
                    'Original protocol Class/cached compiler identity differs')
                cached[cid]=owner;wanted.remove(cid)
    require(not wanted,'All original protocol Classes need cached compiler provenance')
    facts=[]
    for row in frontiers:
        host=sources.classes[row['class_id']];raw=sources.raw(host);binding=row['binding'];uid=binding['caller_method'];cp=binding['constant']
        require(row['source_sha256']==host['origin']['sha256']and binding['caller_class']==host['id']and binding['opcode']==186 and
            binding['kind']=='invokedynamic'and binding['implemented']is False and binding['resolved_method']is None and
            row['symbol']==binding['label']==f"boom_batch_call_{host['id']}_{cp}_186",'Original unresolved protocol identity differs')
        method=dict(zip(host['method_ids'],raw.methods)).get(uid);require(method is not None,'Original protocol caller missing')
        code=raw.code(method);require(code is not None,'Original protocol caller Code required');sha=hashlib.sha256(code['bytes']).hexdigest()
        require(current['selected_methods'].get(str(uid))==dict(class_id=host['id'],name=method['name'],descriptor=method['descriptor'],
            code_sha256=sha,source_sha256=host['origin']['sha256']),'Selected original protocol caller/Code differs')
        compiled=next((m for m in cached[host['id']]['methods']if m['id']==uid),None)
        require(compiled is not None and compiled['code_sha256']==sha and binding in compiled['bindings'],
            'Unresolved binding differs from original cached caller')
        actual=raw.symbol(cp)['InvokeDynamic'];boot=actual['bootstrap']
        require(binding['descriptor']==actual['descriptor']and binding['protocol']==boot['owner']+'.'+boot['name']+boot['descriptor'],
            'Original invokedynamic bootstrap/descriptor differs')
        pcs=[op['pc']for op in C.I.stream(code['bytes'])if op['opcode']==186 and op['operand']['Constant']==cp]
        require(pcs,'Original protocol instruction is absent');_,backing=A.original_class(sources.summary,host);inputs+=backing
        facts.append(dict(symbol=row['symbol'],caller_UID=uid,PCs=pcs,Code_SHA256=sha,bootstrap=boot))
    return dict(rows=D.rows(frontiers),original_sites=facts,inputs=inputs,diagnostic_only=True,provided_methods_added=0,
        catchable_Java_exception_added=False,full_game_ready=False)


def append(previous,records):
    """Preserve all existing rows, helpers and procedures; add fail-stop entries."""
    require(records and len({r['symbol']for r in records})==len(records),'Unique nonempty diagnostic records required')
    require(all(r['kind']in ('invokedynamic','unselected_method')and r['category']==D.CATEGORIES[r['kind']]for r in records),
        'Only qualified protocol or unselected original Code diagnostics admitted')
    require(D.rows([{k:v for k,v in row.items()if k not in ('id','category')}for row in records])==records,'Canonical diagnostic identity/order required')
    for helper in (D.HELPER,*D.CONTEXT_HELPERS):
        require(previous.count(helper.read_text(encoding='utf8'))==1,'Canonical existing diagnostic helpers required')
    pool=re.findall(r'^boom_diagnostic_pool DWORD 044535450h,1,0,(\d+)$',previous,re.M);require(len(pool)==1,'One global diagnostic pool required');count=int(pool[0])
    head='boom_diagnostic_rows LABEL BYTE\n';first='boom_diagnostic_label1 LABEL BYTE\n'
    require(previous.count(head)==previous.count(first)==1,'Whole existing diagnostic row table required')
    table=previous.split(head,1)[1].split(first,1)[0]
    pattern=re.compile(r'boom_diagnostic_row(\d+) DWORD (\d+),\d+,\d+,\d+,\d+,\d+\n'
        r' QWORD OFFSET boom_diagnostic_label\1,OFFSET boom_diagnostic_source\1,(?:OFFSET boom_diagnostic_code\1|0)\n')
    rows=list(pattern.finditer(table))
    require(len(rows)==count and sum(len(m[0])for m in rows)==len(table)and all(int(m[1])==int(m[2])==i for i,m in enumerate(rows,1)),
        'Existing row count/order/width differs')
    require(count+len(records)<=0xffffffff,'Diagnostic row capacity exceeded')
    require(all('PUBLIC '+r['symbol']+'\n'not in previous and r['symbol']+' PROC\n'not in previous for r in records),'New diagnostic already has an owner')
    new=[dict(row,id=count+i)for i,row in enumerate(records,1)];canonical=D.body(new,context_rows=True);mark='boom_diagnostic_label'+str(count+1)+' LABEL BYTE\n'
    data=canonical.split(head,1)[1].split(mark,1)[0];poolhead='.data\nALIGN 8\nPUBLIC boom_diagnostic_pool\n'
    strings=mark+canonical.split(mark,1)[1].split(poolhead,1)[0]
    stubs=canonical[canonical.index('PUBLIC '+new[0]['symbol']+'\n'):].removesuffix('END\n');edits=[];candidate=previous
    def edit(before,after):
        nonlocal candidate
        require(candidate.count(before)==1,'Unique diagnostic append location required');candidate=candidate.replace(before,after,1);edits.append(dict(before=before,after=after))
    edit(first,data+first);edit(poolhead,strings+poolhead)
    edit('boom_diagnostic_pool DWORD 044535450h,1,0,'+str(count)+'\n','boom_diagnostic_pool DWORD 044535450h,1,0,'+str(count+len(new))+'\n')
    require(candidate.endswith('END\n'),'Whole diagnostic Source END required');edit('\nEND\n','\n.code\n'+stubs+'END\n')
    restored=candidate
    for row in reversed(edits):
        require(restored.count(row['after'])==1,'Exact append inverse required');restored=restored.replace(row['after'],row['before'],1)
    require(restored==previous,'Whole previous Source inverse differs')
    before,after=B.procedure_spans(previous),B.procedure_spans(candidate)
    require(set(after)==set(before)|{r['symbol']for r in records}and all(previous[a:b]==candidate[s:t]for name,(a,b)in before.items()for s,t in [after[name]]),
        'All previous procedures must remain exact')
    return dict(assembly=candidate,rows=new,previous_row_count=count,new_row_count=count+len(records),inverse_edits=edits,
        all_previous_procedures_exact=True,whole_Source_inverse=True,provided_methods_added=0,diagnostic_only=True,
        receiver_pruning=False,catchable_Java_exception_added=False,full_game_ready=False)
