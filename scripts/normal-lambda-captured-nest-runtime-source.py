"""Captured private-nest records, member tables and runtime Source callbacks."""
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('captured_nest_runtime_sites','normal-lambda-captured-nest-source.py')
C=F.C
B=load('captured_nest_runtime_metadata','post-hidden-normal-batch-runtime-source.py')
S=load('captured_nest_runtime_batch','normal-lambda-static-batch-source.py')
V=load('captured_nest_runtime_Class','verify-normal-lambda-shared-cp-source.py')
require=F.require


def record_semantics(record,blob):
    require(F.reference_contract(record['contract'])and record['origin']['generated']['generator']==record['contract']['rule'],
        'Retain the qualified original rule and actual generator identity')
    return V.semantics(blob,record['contract'],record)


record,RECORD_INVERSE=F.H.project(S.RECORD.record,[],dict(verify_contract=F.verify_contract,generated_class=F.generated_class))
normal_record,NORMAL_RECORD_INVERSE=F.H.project(B.normal_record,[],dict(record_semantics=record_semantics))
namespace,NAMESPACE_INVERSE=F.H.project(B.namespace,[],dict(normal_record=normal_record))
project_units,RUNTIME_INVERSE=F.H.project(B.project_units,[],dict(normal_record=normal_record))
_propose,PROPOSE_INVERSE=F.H.project(S.propose,[
    ('contracts.append(C.site(sources, sources.classes[host], constant))','contracts.append(F.site(sources, sources.classes[host], constant))')],
    dict(F=F,RECORD=types.SimpleNamespace(record=record)))


def propose(sources,namespace,selection,requests,host_mirrors,class_path):
    result=_propose(sources,namespace,selection,requests,host_mirrors,class_path)
    cid,uid,fid=(namespace[k]for k in('type_capacity','method_capacity','field_capacity'))
    for generated in result['records']:
        F.verify_contract(sources,generated['contract'])
        normal_record(generated,result['class_bytes'][cid],cid,uid,fid)
        cid+=1;uid+=3;fid+=len(generated['layout']['fields'])
    require((cid,uid,fid)==tuple(result['proposed_capacities'][k]for k in('type_capacity','method_capacity','field_capacity')),'Exact complete proposed reference tail')
    return result


def render(records,sources,failure_symbol):
    assembler=load('captured_nest_runtime_assembly','normal-lambda-captured-nest-assembly.py')
    renderer,inverse=F.H.project(S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']), 'Exact original captured-nest rule')")],dict(F=F,ASM=assembler))
    result=renderer(records,sources,failure_symbol);result['renderer_source_inverse']=inverse;return result


M=load('captured_nest_member_producer','normal-lambda-batch-members-source.py')
_members,MEMBER_INVERSE=F.H.project(M.model,[
    ("record['contract']['rule'] == V.C.RULE and record['contract']['implementation']['reference_kind'] == 6",
     "PROFILE.reference_contract(record['contract'])")],
    dict(PROFILE=F,V=types.SimpleNamespace(C=C,I=C.I,semantics=V.semantics)))


def members(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    cid,uid,fid=(namespace['old_'+k]for k in('type_capacity','method_capacity','field_capacity'))
    for record in records:
        F.verify_contract(sources,record['contract']);normal_record(record,B.checked(record['class_file']).read_bytes(),cid,uid,fid)
        cid+=1;uid+=3;fid+=len(record['layout']['fields'])
    require((cid,uid,fid)==tuple(namespace[k]for k in('type_capacity','method_capacity','field_capacity')),'Complete member and capture-field tail required')
    return _members(records,namespace,assemblies,type_ids,nestmate_proof,reference_captures=True)
