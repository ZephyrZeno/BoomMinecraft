"""Append every hidden Class query row without shadowing the cohort count.

Legacy source used ``count`` for the cohort, lexical row width, and interface
ID count. Keep these independent. Repairing a legacy cohort requires exact
reproduction from its recorded complete pre-cohort sources; no missing row is
silently treated as an absent attribute.
"""
from pathlib import Path
import importlib.util,json,re

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

Q=load('hidden_query_cohort_previous','hidden-class-queries-source.py')
H=Q.H;R=Q.Q.R;need=Q.need
changes=[(row['before'],row['after'])for row in Q.SOURCE_INVERSE['edits']]
changes=[(before,after.replace('count=len(records)','cohort_count=len(records)').replace('new==old+count','new==old+cohort_count').replace('empty*count+anchor','empty*cohort_count+anchor').replace("QWORD 0\\n'*count)","QWORD 0\\n'*cohort_count)"))for before,after in changes]
_project,SOURCE_INVERSE=H.project(Q.Q.project_units,changes,dict(cohort=Q.cohort))

def row_counts(text,role):
    """Decode all directory row boundaries, not just the declared capacity."""
    if role=='enclosing-method-service':start,end,width='encm_rows LABEL BYTE\n',None,3
    elif role=='declaring-class-service':start,end,width='dclr_rows LABEL BYTE\n',None,4
    elif role=='class-raw-annotations-service':start,end,width='boom_class_raw_annotations_rows LABEL BYTE\n','boom_class_raw_annotations_bytes LABEL BYTE\n',2
    elif role=='class-permitted-subclasses-service':start,end,width='boom_class_permitted_subclasses_rows LABEL BYTE\n','boom_class_permitted_subclasses_ids LABEL DWORD\n',2
    elif role=='class-interfaces-service':start,end,width='boom_class_interfaces_rows LABEL BYTE\n','boom_class_interfaces_ids LABEL DWORD\n',2
    else:raise ValueError('Unknown Class query role')
    need(text.count(start)==1,'Unique Class query directory required');body=text.split(start,1)[1]
    if end is not None:
        need(body.count(end)==1,'Unique Class query arena boundary required');lines=body.split(end,1)[0].splitlines()
    else:
        lines=[]
        for line in body.splitlines():
            if not line.startswith((' DWORD ',' QWORD ')):break
            lines.append(line)
    need(len(lines)%width==0,'Whole Class query directory rows required')
    return len(lines)//width

def project_units(namespace,current_units):
    units=current_units if isinstance(current_units,dict)else{u['role']:u for u in current_units}
    roles=['enclosing-method-service','declaring-class-service','class-raw-annotations-service','class-permitted-subclasses-service','class-interfaces-service']
    for role in roles:need(row_counts(R.checked(units[role]['assembly']).read_text(encoding='utf8'),role)==namespace['old_type_capacity'],'Complete pre-cohort Class query directory required')
    plans,model=_project(namespace,{},units)
    for plan in plans:need(row_counts(plan['text'],plan['role'])==namespace['type_capacity'],'Every hidden Class query row must be physically emitted')
    model.update(hidden_Class_count=len(namespace['slots']),Source_inverse=SOURCE_INVERSE,independent_cohort_count=True,all_five_complete_physical_directories=True,actual_graph_installed=False,Class_defined=False)
    return plans,model

def repair_previous(namespace,namespace_ref,recorded_projection,current_units):
    """Reproduce the exact old defect, then correct only its qualified cohort."""
    source=json.loads(R.checked(recorded_projection).read_bytes())
    need(source['verified']and source['namespace']==namespace_ref and source['hidden_classes']==len(namespace['slots']),'Exact recorded prior hidden query cohort required')
    units=current_units if isinstance(current_units,dict)else{u['role']:u for u in current_units};base={};expected={}
    for plan in source['units']:
        role=plan['role'];need(role in units and plan['assembly']['digest']==units[role]['assembly']['digest'],'Recorded query source bytes must equal the current actual source')
        R.checked(plan['assembly']);R.checked(plan['original_assembly']);R.checked(plan['replaced_object']);R.checked(units[role]['object'])
        R.checked(units[role]['assembly'])
        base[role]=dict(units[role],assembly=plan['original_assembly'],object=plan['replaced_object']);expected[role]=R.checked(plan['assembly']).read_text(encoding='utf8')
    need(len(base)==5,'All five recorded Class query directories required')
    legacy,_=Q.project_units(namespace,base)
    need({p['role']:p['text']for p in legacy}==expected,'Whole current defective query source must replay exactly before repair')
    corrected,model=project_units(namespace,base);changes=[]
    for plan in corrected:
        role=plan['role'];old=expected[role];new=plan['text']
        pattern=r'(?ms)^(\w+) PROC[^\n]*\n.*?^\1 ENDP\n'
        old_procs=[m.group()for m in re.finditer(pattern,old)];new_procs=[m.group()for m in re.finditer(pattern,new)]
        need(old_procs and old_procs==new_procs,'Query repair must not alter any executable procedure')
        count_before=row_counts(old,role);count_after=row_counts(new,role)
        need(count_before<=count_after==namespace['type_capacity'],'Only the source-proven missing cohort rows may be restored')
        changes.append(dict(role=role,physical_rows_before=count_before,physical_rows_after=count_after,restored_rows=count_after-count_before,all_procedures_equal=True))
        plan.update(original_assembly=units[role]['assembly'],replaced_object=units[role]['object'],complete_recorded_pre_cohort_source=base[role]['assembly'])
    return corrected,dict(verified=True,namespace=namespace_ref,recorded_projection=recorded_projection,whole_previous_defective_Source_replayed=True,complete_pre_cohort_sources_checked=True,corrected_model=model,changes=changes,Source_inverse=SOURCE_INVERSE,actual_graph_installed=False)
