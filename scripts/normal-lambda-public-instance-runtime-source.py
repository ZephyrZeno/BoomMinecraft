"""Explicit public-instance Class records, metadata and source-bound invocation recipes."""
from pathlib import Path
import importlib.util,re,types

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('public_instance_runtime_contract','normal-lambda-shared-cp-source.py')
C=F.C
H=load('public_instance_runtime_inverses','normal-lambda-initializer-source.py')
B=load('public_instance_runtime_metadata','post-hidden-normal-batch-runtime-source.py')
S=load('public_instance_runtime_static_renderer','normal-lambda-static-batch-source.py')
V=load('public_instance_runtime_Class','verify-normal-lambda-shared-cp-source.py')
ASM=load('public_instance_runtime_lowerer','normal-lambda-public-instance-assembly.py')
M=load('public_instance_runtime_members','normal-lambda-batch-members-source.py')
require=F.require
record,normal_record,namespace,project_units=F.record,B.normal_record,B.namespace,B.project_units


def propose(sources,previous,selection,requests,host_mirrors,class_path,available_symbols):
    require(requests and isinstance(available_symbols,set),'Explicit public-instance requests and selected available symbols')
    plans=[F.site(sources,sources.classes[host],cp)for host,cp in requests];plans.sort(key=lambda p:(p['host']['class_id'],p['constant']))
    require(len({p['binding_label']for p in plans})==len(plans)and all(ASM.domain(p)for p in plans),'Unique original public-instance contracts')
    existing={g['contract']['binding_label']for g in previous['all_normal_additions']if'contract'in g}
    require(not existing&{p['binding_label']for p in plans},'Existing factory cannot be reserved again')
    import zipfile,json
    hosts={p['host']['class_id']for p in plans}
    with zipfile.ZipFile(C.S.checked(sources.summary['class_literals']['index']))as archive:
        mirrors={row['type_id']:row for line in archive.open('types.jsonl')if(row:=json.loads(line))['type_id']in hosts}
    require(set(host_mirrors)==hosts and mirrors==host_mirrors,'Exact original host mirrors and loader/module identity')
    cid,uid,fid=(previous[key]for key in('type_capacity','method_capacity','field_capacity'));records=[];blobs={};targets=[];bindings={}
    for plan in plans:
        F.selected_callers(sources,plan,selection);route=ASM.binding(sources,plan,selection,available_symbols)
        generated,blob=record(sources,plan,type_id=cid,method_id=uid,field_id=fid,class_file=class_path(cid,plan),host_mirror=mirrors[plan['host']['class_id']])
        normal_record(generated,blob,cid,uid,fid)
        require(any(row['class_id']==plan['bootstrap_member']['class_id']and row['diagnostic']is None for row in selection['selected_classes']),'Original bootstrap initialization Source required')
        obj=S.selected(generated['object_constructor'],selection);targets.append(dict(type_id=cid,original_Object_constructor=obj,original_instance_invocation=route,abstract_declaration_selected_as_body=False))
        records.append(generated);blobs[cid]=blob;bindings[plan['binding_label']]=route;cid+=1;uid+=3;fid+=len(generated['layout']['fields'])
    return dict(records=records,class_bytes=blobs,original_targets=targets,instance_bindings=bindings,proposed_capacities=dict(type_capacity=cid,method_capacity=uid,field_capacity=fid),namespace_mutated=False,original_Code_modified=False,full_game_ready=False)


def render(records,sources,failure_symbol,selection,available_symbols):
    def body(g,inputs):
        route=ASM.binding(inputs,g['contract'],selection,available_symbols)
        return ASM.body(g,inputs,route,selection=selection,available_symbols=available_symbols)
    renderer,inverse=H.project(S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')","require(ASM.domain(record['contract']),'Only independently source-checked public-instance records')"),
    ],dict(ASM=types.SimpleNamespace(body=body,domain=ASM.domain)))
    result=renderer(records,sources,failure_symbol);result.update(renderer_Source_inverse=inverse,original_instance_Java_Code_unchanged=True,real_runtime_graph_admitted=False);return result


_members,MEMBER_INVERSE=H.project(M.model,[
    ("record['contract']['rule'] == V.C.RULE and record['contract']['implementation']['reference_kind'] == 6 and\n                    all(V.C.reference(t) for t in captures)","PROFILE.domain(record['contract']) and all(V.C.reference(t)for t in captures)"),
],dict(PROFILE=ASM,V=types.SimpleNamespace(C=C,I=C.I,semantics=V.semantics)))


def members(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    cid,uid,fid=(namespace['old_'+key]for key in('type_capacity','method_capacity','field_capacity'))
    for generated in records:
        F.verify_contract(sources,generated['contract']);normal_record(generated,B.checked(generated['class_file']).read_bytes(),cid,uid,fid);cid+=1;uid+=3;fid+=len(generated['layout']['fields'])
    require((cid,uid,fid)==tuple(namespace[key]for key in('type_capacity','method_capacity','field_capacity')),'Complete public-instance member tail')
    return _members(records,namespace,assemblies,type_ids,nestmate_proof,reference_captures=True)
