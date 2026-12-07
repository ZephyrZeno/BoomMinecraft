"""Extend retained plain byte-array GET sites using the original six-shape gate.

Six receiver/result families stay fixed. Each extra source CP site is checked
as one replacement in the preserved six-shape validator before rendering; no
access mode, conversion, receiver family or Java implementation is added.
"""
from pathlib import Path
import importlib.util,copy,inspect,ast,hashlib
ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
OLD=load('GET_cohort_preserved_six_shape','varhandle-bytearray-get-source.py')
A=load('GET_cohort_source_pins','original-source-delta.py')
I=load('GET_cohort_Class','verify-translation-ir.py')
R=load('GET_cohort_annotations','verify-batch-frames.py')
check=OLD.check

def validate_model(model):
    check(type(model)is dict and type(model.get('sites'))is list and 6<=len(model['sites'])<=0x100000,'Retained six-shape product plus a bounded source-site cohort required')
    rows=model['sites'];check(len({r['label']for r in rows})==len(rows),'Unique complete source CP labels required')
    check({r['result_descriptor']for r in rows}==set(OLD.WIRES),'All six original result families must remain represented')
    base=[next(r for r in rows if r['result_descriptor']==result)for result in OLD.WIRES]
    OLD.validate_model(dict(model,sites=base))
    for row in rows:
        result=row['result_descriptor'];projection=[row if r['result_descriptor']==result else r for r in base]
        OLD.validate_model(dict(model,sites=projection))

def _renderer():
    before=inspect.getsource(OLD.render);a='check(len(rows)==6 and len(families)==6';b='check(len(rows)>=6 and len(families)==6'
    check(before.count(a)==1,'Preserved six-shape renderer changed');after=before.replace(a,b,1)
    check(after.replace(b,a,1)==before and ast.dump(ast.parse(after.replace(b,a,1)))==ast.dump(ast.parse(before)),'Whole renderer Source/AST inverse required')
    scope=dict(OLD.__dict__,validate_model=validate_model);exec(compile(after,str(Path(__file__))+'::cohort-render','exec'),scope)
    return scope['render'],dict(original=A.artifact(OLD.__file__),previous_SHA256=hashlib.sha256(before.encode()).hexdigest(),current_SHA256=hashlib.sha256(after.encode()).hexdigest(),before=a,after=b,whole_Source_and_AST_inverse=True)

def render(model,fragment):
    validate_model(model);renderer,_=_renderer();return renderer(model,fragment)

def extend(previous,fragment,old_sites,old_service,callers,holder,holder_blob,selection):
    """Caller records contain original Class dictionaries and exact Class bytes."""
    validate_model(previous);before=render(previous,fragment)
    check((before['sites'],before['service'])==(old_sites,old_service),'Whole actual retained GET Source replay required')
    check(callers and len({c['Class']['id']for c in callers})==len(callers),'Unique nonempty original caller cohort required')
    rows=[];facts=[];labels={r['label']for r in previous['sites']};by_result={f['result_descriptor']:f for f in previous['families']}
    for caller in callers:
        cls,blob=caller['Class'],caller['bytes'];projection=OLD.sites(cls,blob,holder,holder_blob,I=I,frames=R)
        for row in projection['sites']:
            check(row['label']not in labels,'Already retained CP sites may not be duplicated or replaced')
            selected=[]
            for use in row['occurrences']:
                member=selection['selected_methods'].get(str(use['UID']))
                if member is None:continue
                check(member==dict(class_id=cls['id'],name=use['name'],descriptor=use['descriptor'],code_sha256=use['Code_SHA256'],source_sha256=cls['origin']['sha256']),'Exact selected original caller Code required')
                selected.append(use)
            check(selected,'At least one selected original occurrence per new shared CP required')
            current=dict(row,result_type=by_result[row['result_descriptor']]['result_type']);rows.append(current);labels.add(row['label']);facts.append(dict(site=current,selected_occurrences=selected,original_native_declaration=projection['native_declaration'],original_annotation=projection['annotation'],original_Class=cls['origin']))
    check(rows,'A new original GET site cohort is required');current=copy.deepcopy(previous);current['sites']+=rows;validate_model(current);after=render(current,fragment)
    restored=copy.deepcopy(current);restored['sites']=restored['sites'][:-len(rows)];check(restored==previous and render(restored,fragment)==before,'Whole model/Source inverse required')
    # Rendering changes only site count, appended records/thunks and references
    # to the enlarged immutable site bank.
    check(after['imports']==before['imports']and after['exports']['service']==before['exports']['service'],'No new service dependency or implementation allowed')
    for row in previous['sites']:
        name=row['label'];old=before['sites'].split(name+' PROC FRAME\n',1)[1].split(name+' ENDP',1)[0];new=after['sites'].split(name+' PROC FRAME\n',1)[1].split(name+' ENDP',1)[0];check(old==new,'Every retained site procedure and bank offset must stay exact')
    _,inverse=_renderer()
    return current,after,dict(verified=True,new_original_sites=facts,previous_site_count=len(previous['sites']),current_site_count=len(current['sites']),old_site_records_and_offsets_exact=True,all_six_families_and_targets_exact=True,whole_model_and_Source_inverse=True,retained_site_PROCs_exact=True,renderer_Source=inverse,provided_original_Java_Code=0,new_access_modes=0,new_namespace_IDs=0,new_roots=0,Source_only=True,Native_executed=False,full_game_ready=False)
