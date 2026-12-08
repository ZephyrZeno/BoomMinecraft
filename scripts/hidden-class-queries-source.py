"""Append source-proven empty Class queries for a complete hidden LF cohort.

Reuse the maintained query producer without pretending the cohort is an
ordinary named Class. Nest identity comes from the separately qualified MHRM.
"""
from pathlib import Path
import importlib.util
def load(name):
    s=importlib.util.spec_from_file_location('hidden_queries_'+name,Path(__file__).with_name(name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
Q=load('named-generated-class-queries-source');H=load('normal-lambda-initializer-source');need=Q.need

def cohort(namespace):
    slots=namespace['slots'];old,new=namespace['old_type_capacity'],namespace['type_capacity']
    need(isinstance(slots,list)and slots and new==old+len(slots)and [r['type_id']for r in slots]==list(range(old,new)),
         'Complete ordered hidden query cohort required')
    first=slots[0];raw=Q.R.module('verify-translation-ir').Source(Q.R.checked(first['class_file']).read_bytes())
    need(raw.name=='java/lang/invoke/LambdaForm$MH'and raw.parent=='java/lang/Object'and not raw.interfaces and
         all(r.get('definition_profile')=='lambdaform-mh-static-entry'and r['class_file']==first['class_file']and
             r['class_mirror']['flags']==3 and r['class_mirror']['loader']==r['class_mirror']['module']==0 and
             r['runtime_class_name']==raw.name.replace('/','.')+'/0x'+format(r['type_id'],'016x')for r in slots),
         'Exact independently named bootstrap hidden LF sources required')
    return slots,raw

project,SOURCE_INVERSE=H.project(Q.project_units,[
    ("g,=namespace['named_additions'];I=R.module('verify-translation-ir');raw=I.Source(R.checked(g['class_file']).read_bytes())",
     "records,raw=cohort(namespace);g=dict(records[0],raw_class_name=raw.name);count=len(records)"),
    ("need(new==old+1 and g['type_id']==old,'One complete ordinary type append required')",
     "need(new==old+count and g['type_id']==old,'Complete hidden type append required')"),
    ("e.replace(anchor,empty+anchor,'Raw ordinary Class has no lexical attribute')",
     "e.replace(anchor,empty*count+anchor,'Raw hidden Classes have no lexical attribute')"),
    ("e.replace(endlabel,' DWORD 1,0\\n QWORD 0\\n'+endlabel,'Source-proven absent ordinary Class attribute')",
     "e.replace(endlabel,(' DWORD 1,0\\n QWORD 0\\n'*count)+endlabel,'Source-proven absent hidden Class attributes')"),
    ("e.replace(ids_label,f' DWORD 1,{len(direct)}\\n QWORD {count}\\n'+ids_label,'Ordinary declared direct-interface row')",
     "e.replace(ids_label,(f' DWORD 1,{len(direct)}\\n QWORD {count}\\n'*len(records))+ids_label,'Hidden declared direct-interface rows')"),
    ('ordinary_Class_not_host_aliased=True','hidden_query_rows_not_host_aliased=True'),
    ('class_nest_identity_from_new_MHRM_self_row=True','hidden_nest_identity_from_qualified_MHRM=True')],dict(cohort=cohort))

def project_units(namespace,current_units):
    plans,model=project(namespace,{},current_units)
    model.update(hidden_Class_count=len(namespace['slots']),Source_inverse=SOURCE_INVERSE,
                 actual_graph_installed=False,Class_defined=False)
    return plans,model
