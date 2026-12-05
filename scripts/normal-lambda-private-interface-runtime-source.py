"""Private-interface records and normal metadata through explicit callbacks."""
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

F=load('private_interface_runtime_sites','normal-lambda-private-interface-source.py')
B=load('private_interface_runtime_metadata','post-hidden-normal-batch-runtime-source.py')
S=load('private_interface_runtime_batch','normal-lambda-static-batch-source.py')
V=load('private_interface_runtime_semantics','verify-normal-lambda-shared-cp-source.py')
require=F.require


def record_semantics(record,blob):
    plan=record['contract'];require(plan['rule']==F.RULE and record['origin']['generated']['generator']==F.RULE,
        'Retain actual private-interface generator identity')
    require(plan['implementation']['reference_kind']==9 and plan['implementation']['interface']is True and
        plan['private_access']['private_method_non_overridable']is True,'Explicit original private-interface declaration proof')
    return V.semantics(blob,plan,record)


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
    return result


def render(records,sources,failure_symbol):
    assembler=load('private_interface_runtime_assembly','normal-lambda-private-interface-assembly.py')
    renderer,inverse=F.H.project(S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']), 'Exact original private-interface rule')")],dict(F=F,ASM=assembler))
    result=renderer(records,sources,failure_symbol);result['renderer_source_inverse']=inverse;return result


M=load('private_interface_member_producer','normal-lambda-batch-members-source.py')
_members,MEMBER_INVERSE=F.H.project(M.model,[
    ("record['contract']['rule'] == V.C.RULE and record['contract']['implementation']['reference_kind'] == 6",
     "record['contract']['rule'] == PROFILE.RULE and record['contract']['implementation']['reference_kind'] == 9")],
    dict(PROFILE=F,V=types.SimpleNamespace(C=F.C,I=F.C.I,semantics=V.semantics)))


def members(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    cid,uid,fid=(namespace['old_'+k]for k in('type_capacity','method_capacity','field_capacity'))
    for record in records:
        F.verify_contract(sources,record['contract'])
        normal_record(record,B.checked(record['class_file']).read_bytes(),cid,uid,fid)
        cid+=1;uid+=3;fid+=len(record['layout']['fields'])
    require((cid,uid,fid)==tuple(namespace[k]for k in('type_capacity','method_capacity','field_capacity')),'Complete member tail required')
    return _members(records,namespace,assemblies,type_ids,nestmate_proof,reference_captures=True)
