"""Compose module-reference records with the existing ordinary metadata profile.

Frozen writers and validators are rebound through explicit function globals.
Earlier rules, records and Class bytes are retained; named-bootstrap mirror
authority stays mandatory. This is tooling, never a delivered game runtime.
"""
from pathlib import Path
import importlib.util,json,types

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('module_cohort_runtime_Source','normal-lambda-static-module-cohort-source.py')
MIRROR=load('module_cohort_preserved_mirrors','normal-lambda-static-mirror-runtime-source.py')
BASE=MIRROR.S
C,B,V=F.C,BASE.B,BASE.V
require=F.require


def clone(function,**bindings):
    return types.FunctionType(function.__code__,dict(function.__globals__,**bindings),function.__name__,function.__defaults__)


def semantics(blob,plan,record=None):
    require(F.domain(plan),'Qualified static/module Class program required')
    return(BASE.EV if plan['rule']==F.E.RULE else V).semantics(blob,plan,record)


record_semantics=clone(BASE.record_semantics,semantics=semantics)
record_layout=clone(BASE.record_layout,F=F)
validate_fields=clone(BASE.validate_fields,F=F)
_record=clone(BASE.record,F=F,verify_contract=F.verify_contract,generated_class=F.generated_class,
    instruction_origin=F.instruction_origin,record_layout=record_layout)
record=clone(MIRROR.record,S=types.SimpleNamespace(record=_record))


def validator(authority):
    return clone(MIRROR._record,F=F,record_semantics=record_semantics,validate_fields=validate_fields,mirror_authority=authority)


def normal_record(g,blob,cid,uid,fid,*,mirror_authority=None):
    return validator(mirror_authority)(g,blob,cid,uid,fid)


def propose(sources,namespace,selection,requests,host_mirrors,class_path):
    fn=clone(BASE._propose,F=F,RECORD=types.SimpleNamespace(record=record))
    result=fn(sources,namespace,selection,requests,host_mirrors,class_path)
    cid,uid,fid=(namespace[k]for k in('type_capacity','method_capacity','field_capacity'));validate=validator(sources.summary['class_literals']['index'])
    for g in result['records']:
        F.verify_contract(sources,g['contract']);validate(g,result['class_bytes'][cid],cid,uid,fid);cid+=1;uid+=3;fid+=len(g['layout']['fields'])
    require((cid,uid,fid)==tuple(result['proposed_capacities'][k]for k in('type_capacity','method_capacity','field_capacity')),
        'Complete actual public module identity tail required')
    return result


def namespace(*args):
    summary=json.loads(BASE.C.S.checked(args[5]['base']['batch_summary']).read_bytes())
    result=clone(BASE._namespace,normal_record=validator(summary['class_literals']['index']))(*args)
    fields=[f for g in result['new_normal_additions']for f in g['layout']['fields']]
    return dict(result,new_capture_fields=len(fields),new_reference_fields=sum(f['reference']for f in fields),new_scalar_fields=sum(not f['reference']for f in fields))


def project_units(summary,*args,**kwargs):
    return clone(BASE.project_units,normal_record=validator(summary['class_literals']['index']))(summary,*args,**kwargs)


def render(records,sources,failure_symbol):
    ASM=load('module_cohort_runtime_assembly','normal-lambda-static-module-cohort-assembly.py')
    writer,inverse=F.H.project(BASE.S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']), 'Complete original module static cohort required')")],dict(F=F,ASM=ASM))
    result=writer(records,sources,failure_symbol);result['renderer_source_inverse']=inverse;return result


member_layout=clone(BASE.member_layout,F=F)
_members=clone(BASE._members,PROFILE=F,member_layout=member_layout,V=types.SimpleNamespace(C=C,I=C.I,semantics=semantics))


def members(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    return clone(BASE.members,F=F,normal_record=validator(sources.summary['class_literals']['index']),_members=_members)(
        sources,records,namespace,assemblies,type_ids,nestmate_proof)


qualified_mirror_record=MIRROR.qualified_mirror_record
named_bootstrap=MIRROR.named_bootstrap
PROVENANCE=MIRROR.PROVENANCE
