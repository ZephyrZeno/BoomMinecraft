"""Extend a retained source field map for an ordinary generated subclass.

Only the exact source-proven inherited field's receiver table changes. All old
receiver offsets and executable procedures are retained through a complete
source inverse. Metadata publication and actual graph installation are separate.
"""
import importlib.util
from pathlib import Path
import re

spec=importlib.util.spec_from_file_location('named_field_source_edits',Path(__file__).with_name('normal-lambda-runtime-append-source.py'))
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
need=R.require


def project(unit,record,binding):
    need(record['definition_profile']=='ordinary-generated-named-Class-v1'and not record['hidden']and
         binding['kind']=='InstanceField','Ordinary inherited instance-field source required')
    fid=binding['field_id'];typ=record['type_id']
    fields=[f for f in record['inherited_fields']if
            (f['member']['owner'],f['member']['index'])==(binding['holder'],binding['declared_slot'])]
    need(len(fields)==1,'One exact inherited field declaration required');field,=fields
    need(field['offset']==binding['offset']and field['storage_bytes']==binding['storage_bytes']and
         field['reference']and field['storage_bytes']==8,'Exact inherited reference field layout required')
    edit=R.Edit(unit)
    count = extend_receiver(edit, fid, typ, field, [(binding['holder'], binding['offset'])])
    model=dict(field_id=fid,holder=binding['holder'],declared_slot=binding['declared_slot'],
        offset=field['offset'],storage_bytes=8,address_map_id=fid,protected_receiver=typ,
        previous_receiver_count=count,receiver_count=count+1,appended_receiver=typ,
        all_previous_receivers_and_offsets_retained=True,native_mapper_unchanged=True,
        actual_graph_installed=False,Class_defined=False)
    return edit.plan(**model),model


def extend_receiver(edit, fid, typ, field, required):
    """Retain every old receiver's own offset, including moving inherited scalars."""
    width, ref = field['storage_bytes'], int(field['reference'])
    need(width in (1, 2, 4, 8) and ref in (0, 1) and (not ref or width == 8) and
         field['offset'] >= 0 and field['offset'] % width == 0 and required,
         'Aligned receiver-specific storage required')
    shape = f'{width},{ref},0'
    header=re.compile(r'(?m)^boom_batch_field_record'+str(fid)+r' DWORD 0464D4150h,1,(\d+),'+shape+r'\n QWORD OFFSET boom_batch_field_rows'+str(fid)+r'\n')
    found=list(header.finditer(edit.text));need(len(found)==1,'Unique matching FMAP32 required')
    match,=found;count=int(match[1]);label=f'boom_batch_field_rows{fid} LABEL DWORD\n'
    need(edit.text.count(label)==1,'Unique retained receiver table required')
    at=edit.text.index(label)+len(label);end=edit.text.index('.code\n',at)
    before=edit.text[at:end];rows=[]
    for line in before.splitlines():
        row=re.fullmatch(r' DWORD (\d+),(\d+)',line);need(row is not None,'Exact source receiver/offset row required')
        rows.append(tuple(map(int,row.groups())))
    need(len(rows)==count and rows and [i for i,_ in rows]==sorted({i for i,_ in rows})and
         rows[-1][0]<typ and all(pair in rows for pair in required),
         'Complete retained ordered receiver table and original holder required')
    map_proc=f'boom_field_map{fid} PROC\n lea r8,boom_batch_field_record{fid}\n lea r9,boom_runtime_type_map\n jmp boom_field_address\nboom_field_map{fid} ENDP'
    need(edit.text.count(map_proc)==1,'Exact existing checked field-address mapper required')
    edit.replace(match[0],match[0].replace(f'h,1,{count},{shape}',f'h,1,{count+1},{shape}'), 'Inherited FMAP receiver count')
    edit.replace(label+before+'.code\n',label+before+f' DWORD {typ},{field["offset"]}\n.code\n','Source-proven generated subclass receiver append')
    return count
