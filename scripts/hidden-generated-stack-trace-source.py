"""Append original hidden-Class frame records, preserving their hidden flags."""
from pathlib import Path
import importlib.util,hashlib
def load(name):
    s=importlib.util.spec_from_file_location('hidden_STE_'+name,Path(__file__).with_name(name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
N=load('named-generated-stack-trace-source');H=load('normal-lambda-initializer-source');R,S,F,need=N.R,N.S,N.F,N.need

def hidden_records(namespace,trace_unit):
    slots=namespace['slots'];need(slots and [g['type_id']for g in slots]==list(range(namespace['old_type_capacity'],namespace['type_capacity'])),
                                 'Complete append-only hidden frame cohort required')
    trace=R.checked(trace_unit['assembly']).read_text(encoding='utf8');parsed,_=F.trace_rows(trace,namespace['method_capacity']);records=[]
    for g in slots:
        blob=R.checked(g['class_file']).read_bytes();raw=S.module('verify-translation-ir').Source(blob)
        need(g.get('definition_profile')=='lambdaform-mh-static-entry'and raw.name=='java/lang/invoke/LambdaForm$MH'and
             g['runtime_class_name']==raw.name.replace('/','.')+'/0x'+format(g['type_id'],'016x')and len(raw.methods)==len(g['methods']),
             'Exact original hidden frame declarations required')
        traces=[]
        for method,original in zip(g['methods'],raw.methods):
            code=raw.code(original);row=parsed[method['id']]
            need(row is not None and row[3]and (row[0],row[1],row[2])==(g['type_id'],method['frame_flags'],method['code_length'])and
                 code is not None and hashlib.sha256(code['bytes']).hexdigest()==method['code_sha256'],
                 'Actual complete hidden Trace/Code identity required')
            traces.append(dict(id=method['id'],class_id=row[0],flags=row[1],code_length=row[2]))
        cls=dict(id=g['type_id'],name=raw.name,method_ids=[m['id']for m in g['methods']],origin=dict(sha256=g['source_sha256']))
        records.extend(S.frames(cls,blob,traces))
    need([r['uid']for r in records]==sorted(set(r['uid']for r in records)),'Unique ordered hidden method frames required')
    return records

_before="""    g,=namespace['named_additions'];blob=R.checked(g['class_file']).read_bytes();raw=S.module('verify-translation-ir').Source(blob)
    need(raw.name==g['raw_class_name']and not g['hidden'],'Actual visible ordinary generated Class required')
    trace=R.checked(trace_unit['assembly']).read_text(encoding='utf8');parsed,_=F.trace_rows(trace,namespace['method_capacity']);traces=[]
    for method in g['methods']:
        row=parsed[method['id']];need(row is not None and row[3]and(row[0],row[1],row[2])==(g['type_id'],method['frame_flags'],method['code_length']),
            'Actual compiled Class/Code/visible Trace row required')
        traces.append(dict(id=method['id'],class_id=row[0],flags=row[1],code_length=row[2]))
    cls=dict(id=g['type_id'],name=raw.name,method_ids=[m['id']for m in g['methods']],origin=dict(sha256=g['source_sha256']))
    records=S.frames(cls,blob,traces);edit=R.Edit(current_unit)
"""
project,SOURCE_INVERSE=H.project(N.project,[(_before,"    records=hidden_records(namespace,trace_unit);edit=R.Edit(current_unit)\n")],dict(hidden_records=hidden_records))
