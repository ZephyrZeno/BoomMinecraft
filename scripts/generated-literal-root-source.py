"""Append one source-qualified generated-string bank to actual native roots.

Both the selected descriptor directory and full quiescent snapshot must agree.
All existing span stores and every non-snapshot procedure remain unchanged.
No root cell, Class state, Java field or entry result is pre-populated.
"""
import hashlib
import importlib.util
from pathlib import Path
import re

_scope = importlib.util.spec_from_file_location('literal_snapshot_scope',
                                               Path(__file__).with_name('assembly-root-scope.py'))
SCOPE = importlib.util.module_from_spec(_scope)
_scope.loader.exec_module(SCOPE)


def need(condition,message):
    if not condition:raise ValueError(message)


def project(previous,model,old_span_count):
    symbol=model['root_symbol'];cells=model['root_cells']
    need(model['schema']=='generated_original_String_literals_v1'and model['roots_registered']is False and
         model['root_registration_required']is True and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',symbol)and
         type(cells)is int and cells==2*len(model['unique_values'])and cells>0,
         'Exact unresolved generated String root-bank model required')
    need(symbol not in previous and type(old_span_count)is int and 0<old_span_count<4096,
         'New bank and explicit actual prior root-span count required')
    selected='boom_selected_provider_root_spans LABEL QWORD\n';endlabel='PUBLIC boom_selected_provider_root_span_count\n'
    need(previous.count(selected)==previous.count(endlabel)==1,'Unique complete selected span directory required')
    at=previous.index(selected)+len(selected);end=previous.index(endlabel,at);body=previous[at:end]
    rows=[]
    for line in body.splitlines():
        match=re.fullmatch(r' QWORD OFFSET (\w+),(\d+)',line);need(match is not None,'Exact selected span row required');rows.append((match[1],int(match[2])))
    counts=re.findall(r'(?m)^boom_selected_provider_root_span_count QWORD (\d+)$',previous)
    totals=re.findall(r'(?m)^boom_selected_provider_root_cell_count QWORD (\d+)$',previous)
    need(len(counts)==len(totals)==1 and int(counts[0])==len(rows)and
         int(totals[0])==sum(n for _,n in rows)and len({s for s,_ in rows})==len(rows),
         'Actual complete selected span counts and unique ownership required')
    name='boom_provider_native_roots_full_snapshot';matches=list(re.finditer(r'(?ms)^'+name+r' PROC FRAME\n.*?^'+name+r' ENDP(?=\n|$)',previous))
    need(len(matches)==1,'One complete full root snapshot procedure required');proc=matches[0][0]
    stack=re.findall(r' sub rsp,(\d+)\n \.allocstack (\d+)\n',proc)
    need(len(stack)==1 and stack[0][0]==stack[0][1],'Exact unwind-bound root snapshot frame required')
    frame=int(stack[0][0]);tail=f' lea rcx,[rsp+48]\n mov edx,{old_span_count}\n'
    need(proc.count(tail)==1 and proc.count(f' add rsp,{frame}\n ret\n')==1 and
         48+16*old_span_count<=frame<48+16*old_span_count+16,
         'Current complete root-stack directory and matching epilogue required')
    stores=[int(n)for n in re.findall(r' mov QWORD PTR \[rsp\+(\d+)\],(?:rax|\d+)\n',proc.split(tail)[0])if int(n)>=48]
    need(sorted(stores)==list(range(48,48+16*old_span_count,8)),
         'Every prior snapshot root pointer/count cell must be written exactly once')
    append_at=48+16*old_span_count
    allocation=SCOPE.snapshot_allocation(frame)
    need(proc.startswith(name+' PROC FRAME\n'+allocation),'Expected original root snapshot allocation and probes')
    newproc=proc.replace(allocation,SCOPE.snapshot_allocation(frame+16),1)
    newproc=newproc.replace(tail,f' lea rax,{symbol}\n mov QWORD PTR [rsp+{append_at}],rax\n mov QWORD PTR [rsp+{append_at+8}],{cells}\n'+tail.replace(f'mov edx,{old_span_count}',f'mov edx,{old_span_count+1}'),1)
    newproc=newproc.replace(f' add rsp,{frame}\n ret\n',f' add rsp,{frame+16}\n ret\n',1)
    edits=[(proc,newproc),(selected+body+endlabel,selected+body+f' QWORD OFFSET {symbol},{cells}\n'+endlabel),
           (f'boom_selected_provider_root_span_count QWORD {len(rows)}\n',f'boom_selected_provider_root_span_count QWORD {len(rows)+1}\n'),
           (f'boom_selected_provider_root_cell_count QWORD {int(totals[0])}\n',f'boom_selected_provider_root_cell_count QWORD {int(totals[0])+cells}\n')]
    casing='OPTION CASEMAP:NONE\n'if'OPTION CASEMAP:NONE\n'in previous else'option casemap:none\n'
    edits.append((casing,casing+f'EXTERN {symbol}:BYTE\n'))
    text=previous
    for before,after in edits:need(text.count(before)==1,'Unique root registration edit required');text=text.replace(before,after,1)
    proof=dict(verified=True,previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),projected_SHA256=hashlib.sha256(text.encode()).hexdigest(),edits=[dict(before=a,after=b)for a,b in edits],root_symbol=symbol,root_cells=cells,previous_span_count=old_span_count,span_count=old_span_count+1,previous_selected_span_count=len(rows),selected_span_count=len(rows)+1,selected_cell_count=int(totals[0])+cells,all_old_span_rows_and_stores_retained=True,original_Main_and_other_procedures_unchanged=True,oop_or_Class_state_seeded=False,actual_graph_installed=False)
    need(restore(text,proof)==previous,'Whole previous root entry source inverse required')
    return text,proof


def restore(text,proof):
    for edit in reversed(proof['edits']):
        need(text.count(edit['after'])==1,'Unique root snapshot inverse required');text=text.replace(edit['after'],edit['before'],1)
    need(hashlib.sha256(text.encode()).hexdigest()==proof['previous_SHA256'],'Previous full entry source differs')
    return text
