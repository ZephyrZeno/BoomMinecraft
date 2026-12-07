"""Retire source-identical constructor stops after real Java Code is supplied."""
from pathlib import Path
import hashlib,re
HELPER=Path(__file__).resolve().parents[1]/'native/diagnostic/unselected_constructor.asm.inc'

def require(value,message):
    if not value:raise ValueError(message)

def stub(row):
    name=row['symbol'];uid=row['UID']
    require(type(uid)is int and 0<=uid<=0xffffffff and name=='boom_m'+str(uid)
        and row['Java_implementation_supplied']is False,'Exact original pending identity required')
    return f'PUBLIC {name}\n{name} PROC\n mov edx,{uid}\n jmp boom_unselected_original_constructor_stop\n{name} ENDP\n'

def retire(previous,model,supplied_methods):
    require(model['verified']and model['diagnostic_only']and model['provided_Java_methods']==0,'Qualified pending model required')
    require(supplied_methods and len(set(supplied_methods))==len(supplied_methods)and all(re.fullmatch(r'boom_m\d+',name)for name in supplied_methods),'Unique supplied Java method entries required')
    rows=model['rows'];require(rows and len({r['symbol']for r in rows})==len(rows),'Unique pending model entries required')
    helper=HELPER.read_text(encoding='utf8');parts=['option casemap:none\n',helper,'\n'];bodies=[stub(row)for row in rows]
    require(''.join(parts+bodies+['END\n'])==previous,'Whole old pending Source must match its qualified model')
    supplied=set(supplied_methods);kept=[];removed=[];edits=[];offset=sum(map(len,parts))
    for row,body in zip(rows,bodies):
        if row['symbol']in supplied:
            removed.append(row);edits.append(dict(offset=offset,removed_Source=body,symbol=row['symbol']))
        else:kept.append(body);offset+=len(body)
    require(removed,'At least one fulfilled original constructor required')
    candidate=''.join(parts+kept+['END\n'])
    proof=dict(verified=True,retired=removed,edits=edits,retained_constructor_stops=len(rows)-len(removed),
        shared_helper_and_all_other_PROCs_exact=True,whole_Source_inverse=True,provided_Java_methods=0,
        previous_Source_SHA256=hashlib.sha256(previous.encode()).hexdigest(),new_Source_SHA256=hashlib.sha256(candidate.encode()).hexdigest(),Native_executed=False)
    require(restore(candidate,proof)==previous,'Whole pending Source inverse differs')
    return candidate,proof

def restore(text,proof):
    pieces=[];cursor=0
    for edit in proof['edits']:
        at=edit['offset'];require(cursor<=at<=len(text),'Pending inverse offset outside Source')
        pieces.extend((text[cursor:at],edit['removed_Source']));cursor=at
    pieces.append(text[cursor:]);return ''.join(pieces)
