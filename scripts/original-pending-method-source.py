"""Append original unselected virtual-target fail stops, never Java implementations."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import zipfile

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


T=load('pending_original_tables','original-dispatch-data-source.py')
D=load('pending_original_diagnostics','diagnostic-closure.py')
A,B,C=T.A,T.B,T.C
require=A.require


def qualify(sources,current,delta,dispatch):
    require(dispatch['verified'],'Verified original dispatch data required')
    replay=T.project(sources,current,delta)
    for key in ('sites','tables','target_Code_selection','unselected_target_UIDs'):
        require(replay[key]==dispatch[key],'Complete original pending target inventory differs')
    require(A.checked(dispatch['assembly']).read_bytes()==replay['assembly'].encode(),'Qualified dispatch assembly differs')
    wanted=set(replay['unselected_target_UIDs']);require(wanted,'Nonempty unselected target cohort required')
    owners={uid:owner for owner in sources.classes for uid in owner['method_ids']if uid in wanted}
    require(set(owners)==wanted,'All pending targets must have original Class ownership')
    pending={};inputs=list(replay['inputs'])+[dispatch['assembly']]
    class_ids={owner['id']for owner in owners.values()}
    for shard in sources.summary['shards']:
        if not class_ids:break
        with zipfile.ZipFile(shard['zip']['path'])as archive:
            names={f'classes/{cid:06}.json':cid for cid in class_ids}
            selected=sorted(set(archive.namelist())&set(names))
            if not selected:continue
            A.checked(shard['zip']);inputs.append(shard['zip'])
            for name in selected:
                cid=names[name];host=sources.classes[cid];cached=json.loads(archive.read(name))
                require(cached['class_id']==cid and cached['source_sha256']==host['origin']['sha256']and not host['origin'].get('generated'),
                        'Original pending Class identity differs')
                raw=sources.raw(host);original=dict(zip(host['method_ids'],raw.methods))
                for method in cached['methods']:
                    uid=method['id']
                    if uid not in wanted:continue
                    require(str(uid)not in current['selected_methods']and 'boom_m'+str(uid)not in current['selected_function_sha256'],
                            'Executable original method cannot be replaced by a diagnostic')
                    member=original[uid];code=raw.code(member)
                    require((method['name'],method['descriptor'])==(member['name'],member['descriptor'])and
                        code is not None and hashlib.sha256(code['bytes']).hexdigest()==method['code_sha256'],
                        'Pending method original Code/descriptor differs')
                    require(method['assembly_emitted']and method['operand_verified']and method['stage']=='assembly_emitted_unlinked'and
                        method['diagnostic']is None,'Only cached original Code awaiting selection is admitted')
                    _,backing=A.original_class(sources.summary,host);inputs+=backing
                    pending[uid]=dict(kind='unselected_method',symbol='boom_m'+str(uid),
                        reason='Lazy diagnostic table target is not selected',binding=None,class_id=cid,source_sha256=cached['source_sha256'],
                        method={key:method[key]for key in ('id','name','descriptor','code_sha256','stage','assembly_emitted','assembly_unit')})
                class_ids.remove(cid)
    require(not class_ids and set(pending)==wanted,'All original pending Code records required')
    return dict(rows=D.rows(list(pending.values())),inputs=inputs,original_Code_qualified=False,provided_methods_added=0,
        diagnostic_only=True,dispatch_rows_pruned=False,full_game_ready=False)


def append(previous,records):
    require(records and len({row['symbol']for row in records})==len(records),'Unique nonempty pending targets required')
    require(all(row['kind']=='unselected_method'and row['category']==1 for row in records),'Only explicit unselected Code diagnostics')
    require(D.rows([{k:v for k,v in row.items()if k not in ('id','category')}for row in records])==records,
            'Canonical original diagnostic row identity/order required')
    for helper in (D.HELPER,*D.CONTEXT_HELPERS):
        require(previous.count(helper.read_text(encoding='utf8'))==1,'Existing diagnostic helper must remain canonical')
    pool=re.findall(r'^boom_diagnostic_pool DWORD 044535450h,1,0,(\d+)$',previous,re.M)
    require(len(pool)==1,'One existing global diagnostic pool required');count=int(pool[0])
    head='boom_diagnostic_rows LABEL BYTE\n';first='boom_diagnostic_label1 LABEL BYTE\n'
    require(previous.count(head)==previous.count(first)==1,'Complete old diagnostic table required')
    begin=previous.index(head)+len(head);end=previous.index(first,begin);table=previous[begin:end]
    pattern=re.compile(r'boom_diagnostic_row(\d+) DWORD (\d+),\d+,\d+,\d+,\d+,\d+\n'
        r' QWORD OFFSET boom_diagnostic_label\1,OFFSET boom_diagnostic_source\1,(?:OFFSET boom_diagnostic_code\1|0)\n')
    oldrows=list(pattern.finditer(table))
    require(sum(len(m[0])for m in oldrows)==len(table)and len(oldrows)==count and
        all(int(m[1])==int(m[2])==i for i,m in enumerate(oldrows,1)),'Whole old row count/order/width differs')
    require(all('PUBLIC '+row['symbol']+'\n'not in previous and row['symbol']+' PROC\n'not in previous for row in records),
            'Diagnostic target already has an owner')
    newrows=[dict(row,id=count+i)for i,row in enumerate(records,1)]
    canonical=D.body(newrows,context_rows=True);mark='boom_diagnostic_label'+str(count+1)+' LABEL BYTE\n'
    rowtext=canonical.split(head,1)[1].split(mark,1)[0]
    strings=mark+canonical.split(mark,1)[1].split('.data\nALIGN 8\nPUBLIC boom_diagnostic_pool\n',1)[0]
    stubs=canonical[canonical.index('PUBLIC '+newrows[0]['symbol']+'\n'):].removesuffix('END\n')
    edits=[];candidate=previous
    def edit(before,after):
        nonlocal candidate
        require(candidate.count(before)==1,'Unique append location required');candidate=candidate.replace(before,after,1);edits.append((before,after))
    edit(first,rowtext+first)
    edit('.data\nALIGN 8\nPUBLIC boom_diagnostic_pool\n',strings+'.data\nALIGN 8\nPUBLIC boom_diagnostic_pool\n')
    edit('boom_diagnostic_pool DWORD 044535450h,1,0,'+str(count)+'\n',
        'boom_diagnostic_pool DWORD 044535450h,1,0,'+str(count+len(records))+'\n')
    require(candidate.endswith('END\n'),'Complete Source END required');edit('\nEND\n','\n.code\n'+stubs+'END\n')
    restored=candidate
    for before,after in reversed(edits):
        require(restored.count(after)==1,'Exact diagnostic append inverse required');restored=restored.replace(after,before,1)
    require(restored==previous,'Every previous Source byte must remain recoverable')
    before,after=B.procedure_spans(previous),B.procedure_spans(candidate)
    require(set(after)==set(before)|{row['symbol']for row in records}and
        all(previous[a:b]==candidate[s:t]for name,(a,b)in before.items()for s,t in [after[name]]),
        'Every previous diagnostic/helper PROC must remain exact')
    return dict(assembly=candidate,rows=newrows,previous_row_count=count,new_row_count=count+len(records),
        inverse_edits=[dict(before=a,after=b)for a,b in edits],all_previous_procedures_exact=True,whole_Source_inverse=True,
        provided_methods_added=0,diagnostic_only=True,receiver_pruning=False,full_game_ready=False)
