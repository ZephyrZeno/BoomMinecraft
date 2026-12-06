"""Exact predicate Class, scalar layout and original mirror metadata checks."""
from pathlib import Path
import importlib.util
import json
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

F=load('int_predicate_runtime_contract','normal-lambda-int-predicate-cohort-source.py')
BASE=load('int_predicate_preserved_scalar_metadata','normal-lambda-static-cohort-runtime-source.py')
MIRROR=load('int_predicate_original_mirror_authority','normal-lambda-static-mirror-runtime-source.py')
C,B,V,EV=F.C,BASE.B,BASE.V,BASE.EV
require,clone=F.require,F.clone

def semantics(blob,plan,record=None):
    require(F.domain(plan),'Exact predicate program domain required')
    return EV.semantics(blob,plan,record)

def record_semantics(record,blob):
    require(record['origin']['generated']['generator']==F.RULE,'Exact predicate generator required')
    return semantics(blob,record['contract'],record)

record=clone(MIRROR.record,S=types.SimpleNamespace(record=F.record))
validate_fields=clone(BASE.validate_fields,F=F)
_normal_record=clone(MIRROR._record,F=F,record_semantics=record_semantics,validate_fields=validate_fields)

def validator(authority):return clone(_normal_record,mirror_authority=authority)

def normal_record(record,blob,cid,uid,fid,*,mirror_authority=None):
    return validator(mirror_authority)(record,blob,cid,uid,fid)

def namespace(*args):
    summary=json.loads(MIRROR.A.checked(args[5]['base']['batch_summary']).read_bytes())
    result=clone(BASE._namespace,normal_record=validator(summary['class_literals']['index']))(*args)
    fields=[field for g in result['new_normal_additions']for field in g['layout']['fields']]
    return dict(result,new_capture_fields=len(fields),new_reference_fields=sum(f['reference']for f in fields),new_scalar_fields=sum(not f['reference']for f in fields))

def project_units(summary,*args,**kwargs):
    return clone(BASE.project_units,normal_record=validator(summary['class_literals']['index']))(summary,*args,**kwargs)

def members(sources,records,ns,assemblies,type_ids,nestmate_proof):
    cid,uid,fid=(ns['old_'+key]for key in('type_capacity','method_capacity','field_capacity'))
    for g in records:
        F.verify_contract(sources,g['contract'])
        normal_record(g,B.checked(g['class_file']).read_bytes(),cid,uid,fid,mirror_authority=sources.summary['class_literals']['index'])
        cid+=1;uid+=3;fid+=len(g['layout']['fields'])
    require((cid,uid,fid)==tuple(ns[key]for key in('type_capacity','method_capacity','field_capacity')),'Complete predicate member and capture tail required')
    function=clone(BASE._members,PROFILE=F,member_layout=clone(BASE.member_layout,F=F),V=types.SimpleNamespace(C=C,I=C.I,semantics=semantics))
    return function(records,ns,assemblies,type_ids,nestmate_proof,reference_captures=True)

def render(records,sources,failure_symbol,selection,available_symbols):
    assembler=load('int_predicate_render_backend','normal-lambda-int-predicate-cohort-assembly.py')
    def body(record,inputs):return assembler.body(record,inputs,selection=selection,available_symbols=available_symbols)
    renderer,inverse=F.H.project(BASE.S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']),'Exact original integer predicate contract required')")],dict(F=F,ASM=types.SimpleNamespace(body=body)))
    return dict(renderer(records,sources,failure_symbol),renderer_Source_inverse=inverse,real_runtime_graph_admitted=False)

failure_storage=load('int_predicate_failure_bank','normal-lambda-reference-constructor-runtime-source.py').failure_storage
