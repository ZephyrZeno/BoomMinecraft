"""Reuse source-identical original method fail stops without duplicating symbols."""
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('diagnostic_reuse_original',ROOT/'scripts/original-pending-method-source.py')
M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
require,D,B=M.require,M.D,M.B


def split(previous,records):
    require(records and len({r['symbol']for r in records})==len(records),'Unique qualified original pending records required')
    require(all(r['kind']=='unselected_method'and r['category']==1 for r in records),'Only original unselected-method records admitted')
    require(D.rows([{k:v for k,v in r.items()if k not in ('id','category')}for r in records])==records,'Canonical qualified record order required')
    procs=B.procedure_spans(previous);fresh=[];retained=[];head='boom_diagnostic_rows LABEL BYTE\n';poolhead='.data\nALIGN 8\nPUBLIC boom_diagnostic_pool\n'
    for record in records:
        symbol=record['symbol']
        if symbol not in procs:
            require('PUBLIC '+symbol+'\n'not in previous,'Pending target has a nonprocedure owner');fresh.append(record);continue
        a,b=procs[symbol];body=previous[a:b]
        match=re.fullmatch(re.escape(symbol)+r' PROC\n lea rdx,boom_diagnostic_row(\d+)\n lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n'+re.escape(symbol)+r' ENDP\n',body)
        require(match is not None and previous.count('PUBLIC '+symbol+'\n'+body)==1,'Existing target is not the canonical original fail stop')
        row=int(match[1]);entries=re.findall(r'^boom_diagnostic_row'+str(row)+r' DWORD (\d+),(\d+),(\d+),(\d+),(\d+),(\d+)$',previous,re.M)
        require(len(entries)==1,'Existing complete original method row required');values=tuple(map(int,entries[0]));category=values[1]
        require(category in (1,4)and values==(row,category,record['class_id'],record['method']['id'],0,0),'Existing original method identity/category differs')
        canonical=D.body([dict(record,id=row,category=category)],context_rows=True);mark='boom_diagnostic_label'+str(row)+' LABEL BYTE\n'
        rowtext=canonical.split(head,1)[1].split(mark,1)[0];strings=mark+canonical.split(mark,1)[1].split(poolhead,1)[0]
        require(previous.count(rowtext)==previous.count(strings)==1,'Existing original Class/Code digests or complete row differ')
        retained.append(dict(symbol=symbol,row=row,category=category,class_id=record['class_id'],method_id=record['method']['id'],
            original_Class_SHA256=record['source_sha256'],original_Code_SHA256=record['method']['code_sha256'],complete_row_and_strings_equal=True,exact_original_fail_stop=True))
    new=D.rows([{k:v for k,v in r.items()if k not in ('id','category')}for r in fresh])
    require({r['symbol']for r in new}|{r['symbol']for r in retained}=={r['symbol']for r in records},'Complete qualified pending cohort must be accounted for')
    return dict(new_records=new,retained_entries=retained,existing_procedures_modified=False,provided_methods_added=0,
        original_Code_qualified=False,diagnostic_only=True,receiver_pruning=False,full_game_ready=False)
