"""Append real ordinary generated-method records to the STE frame ROM.

Raw Classfile names, Code, SourceFile and line tables come from the maintained
frame reader. Existing ROM rows and payload source remain exact. This adds no
managed roots, Java body, initialization or class publication.
"""
import importlib.util
from pathlib import Path
import re


def load(name):
    spec=importlib.util.spec_from_file_location('named_STE_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
R=load('normal-lambda-runtime-append-source');S=load('stack-trace-elements-source');F=load('stack-walk-general-source');need=R.require


def project(namespace,current_unit,trace_unit):
    g,=namespace['named_additions'];blob=R.checked(g['class_file']).read_bytes();raw=S.module('verify-translation-ir').Source(blob)
    need(raw.name==g['raw_class_name']and not g['hidden'],'Actual visible ordinary generated Class required')
    trace=R.checked(trace_unit['assembly']).read_text(encoding='utf8');parsed,_=F.trace_rows(trace,namespace['method_capacity']);traces=[]
    for method in g['methods']:
        row=parsed[method['id']];need(row is not None and row[3]and(row[0],row[1],row[2])==(g['type_id'],method['frame_flags'],method['code_length']),
            'Actual compiled Class/Code/visible Trace row required')
        traces.append(dict(id=method['id'],class_id=row[0],flags=row[1],code_length=row[2]))
    cls=dict(id=g['type_id'],name=raw.name,method_ids=[m['id']for m in g['methods']],origin=dict(sha256=g['source_sha256']))
    records=S.frames(cls,blob,traces);edit=R.Edit(current_unit)
    matches=re.findall(r'(?m)^boom_stack_trace_elements_pool DWORD 050455453h,1,(\d+),128$',edit.text)
    need(len(matches)==1,'One exact existing STE ROM header required');old_count=int(matches[0])
    label='ste_methods LABEL BYTE\n';start=edit.text.index(label)+len(label);at=start;old_ids=[]
    pattern=re.compile(r' DWORD (\d+),\d+,\d+,\d+\n QWORD [^\n]+\n DWORD \d+,\d+,\d+,0\n')
    for _ in range(old_count):
        match=pattern.match(edit.text,at);need(match is not None,'Every original sorted STE Row64 required');old_ids.append(int(match[1]));at=match.end()
    need(old_ids==sorted(set(old_ids))and old_ids[-1]<records[0]['uid'],'Disjoint actual append-only frame UIDs required')
    extra='';payload=''
    for row in records:
        prefix='named_ste_'+str(row['uid']);name=row['method_name'].encode('utf-16-le','surrogatepass')
        file=row['file_name'].encode('utf-16-le','surrogatepass')if row['file_name']is not None else None
        lines=row['lines'];line_ptr='OFFSET '+prefix+'_lines'if lines else'0';file_ptr='OFFSET '+prefix+'_file'if file is not None else'0'
        extra+=f' DWORD {row["uid"]},{row["class_id"]},{row["flags"]},{row["code_length"]}\n QWORD OFFSET boom_trace_method{row["uid"]},OFFSET {prefix}_name,{line_ptr},{file_ptr}\n DWORD {len(name)//2},{len(file or b"")//2},{len(lines)},0\n'
        if lines:payload+='ALIGN 4\n'+prefix+'_lines LABEL DWORD\n'+''.join(f' DWORD {entry["pc"]},{entry["line"]}\n'for entry in lines)
        for suffix,data in [('name',name),('file',file)]:
            if data is None:continue
            values=[int.from_bytes(data[i:i+2],'little')for i in range(0,len(data),2)]
            payload+='ALIGN 2\n'+prefix+'_'+suffix+' LABEL WORD\n'
            payload+=''.join(' WORD '+','.join(map(str,values[i:i+16]))+'\n'for i in range(0,len(values),16))or' WORD 0\n'
    anchor=edit.text[at:at+80];need(anchor,'Complete original STE row/payload boundary required')
    edit.replace(anchor,extra+anchor,'Real ordinary generated STE Row64 append')
    edit.replace(f'boom_stack_trace_elements_pool DWORD 050455453h,1,{old_count},128',
        f'boom_stack_trace_elements_pool DWORD 050455453h,1,{old_count+len(records)},128','STE record count')
    need(edit.text.endswith('END\n'),'Complete STE assembly unit required')
    edit.replace('\nEND\n','\n'+payload+'END\n','Original generated method names and source line payloads')
    edit.externs(f'boom_trace_method{r["uid"]}'for r in records)
    return edit.plan(old_rows=old_count,new_rows=old_count+len(records),original_rows_and_payload_source_retained=True),records
