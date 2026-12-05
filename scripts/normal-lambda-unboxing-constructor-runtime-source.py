"""Exact-unboxing constructor records, independent semantics and metadata APIs."""
import hashlib
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

F=load('unboxing_runtime_original_source','normal-lambda-unboxing-constructor-source.py')
C=F.C
OLD=load('unboxing_runtime_old_initializer','normal-lambda-initializer-runtime-source.py')
B,S,V=OLD.B,OLD.S,OLD.V
require=F.require


def semantics(blob,plan,record=None):
    if plan['rule']!=F.RULE:return OLD.semantics(blob,plan,record)
    raw=C.I.Source(blob);name=plan['generated_name'];require(not plan['captures']and raw.name==name and raw.parent=='java/lang/Object'and
        raw.access==0x1030 and raw.interfaces==[plan['interface']['name']]and not raw.fields and not raw.attrs,'Exact zero-capture constructor Class required')
    require([(m['name'],m['descriptor'],m['access'])for m in raw.methods]==[
        ('<init>','()V',0x1002),('$capture',plan['factory_descriptor'],0x1009),(plan['sam_name'],plan['sam_descriptor'],0x1011)],'Exact constructor/factory/SAM declarations required')
    ctor=[('load',0),(183,'java/lang/Object','<init>','()V',False,None),(177,)]
    factory=[(187,name),(89,),(183,name,'<init>','()V',False,None),(176,)]
    impl=plan['implementation'];sam=[(187,impl['owner']),(89,)]
    for i,(erased,actual,adapter)in enumerate(zip(plan['sam_arguments'],plan['instantiated_arguments'],plan['constructor_adapters'])):
        sam.append(('load',i+1))
        if erased!=actual:sam.append((192,actual if actual.startswith('[')else actual[1:-1]))
        if adapter['unbox']is not None:
            m=adapter['unbox'];sam.append((182,m['owner'],m['name'],m['descriptor'],False,None))
    sam +=[(183,impl['owner'],impl['name'],impl['descriptor'],False,None),(176,)]
    require([V.steps(raw,m)for m in raw.methods]==[ctor,factory,sam],'Actual allocation/cast/unbox/constructor order differs')
    if record:
        require(len(record['methods'])==3,'Exact recorded method inventory required')
        for row,method in zip(record['methods'],raw.methods):
            code=raw.code(method)['bytes'];require(row['code_length']==len(code)and row['code_sha256']==hashlib.sha256(code).hexdigest(),'Actual recorded Code differs')
    return dict(verified=True,independent_generated_Class_semantics=True,methods=3,unboxing_indices=[a['index']for a in plan['constructor_adapters']if a['unbox']is not None],source_only=True,executed=False)


def record_semantics(record,blob):
    require(record['origin']['generated']['generator']==record['contract']['rule'],'Actual versioned generator identity required')
    return semantics(blob,record['contract'],record)


record,RECORD_INVERSE=F.BASE.project(S.RECORD.record,[],dict(verify_contract=F.verify_contract,generated_class=F.generated_class))
normal_record,NORMAL_RECORD_INVERSE=F.BASE.project(B.normal_record,[],dict(record_semantics=record_semantics))
namespace,NAMESPACE_INVERSE=F.BASE.project(B.namespace,[],dict(normal_record=normal_record))
project_units,RUNTIME_INVERSE=F.BASE.project(B.project_units,[],dict(normal_record=normal_record))
_propose,PROPOSE_INVERSE=F.BASE.project(S.propose,[
    ('contracts.append(C.site(sources, sources.classes[host], constant))','contracts.append(F.site(sources, sources.classes[host], constant))')],
    dict(F=F,RECORD=types.SimpleNamespace(record=record)))


def propose(sources,namespace,selection,requests,host_mirrors,class_path):
    result=_propose(sources,namespace,selection,requests,host_mirrors,class_path)
    for g,proof in zip(result['records'],result['original_targets']):
        plan=g['contract'];require(not plan['captures'],'This profile is zero-capture only');F.verify_contract(sources,plan)
        normal_record(g,result['class_bytes'][g['type_id']],g['type_id'],g['methods'][0]['id'],namespace['field_capacity'])
        if plan['rule']==F.RULE:
            proof['original_targets'] +=[S.selected(a['unbox'],selection)for a in plan['constructor_adapters']if a['unbox']is not None]
            state,=[row for row in selection['selected_classes']if row['class_id']==plan['implementation_member']['class_id']]
            require(state['diagnostic']is None,'Allocated original Class must have real initialization eligibility')
        elif plan['rule']==F.BASE.SCALAR_RULE:
            proof['original_targets'] +=[S.selected(m,selection)for m in(plan['scalar_adapter']['unbox'],plan['scalar_adapter']['box'])if m is not None]
    return result


def render(records,sources,failure_symbol):
    assembler=load('unboxing_runtime_assembly','normal-lambda-unboxing-constructor-assembly.py')
    renderer,inverse=F.BASE.project(S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']), 'Exact original constructor cohort rule')")],dict(F=F,ASM=assembler))
    result=renderer(records,sources,failure_symbol);result['renderer_source_inverse']=inverse;return result


M=load('unboxing_original_member_producer','normal-lambda-batch-members-source.py')
_members,MEMBER_INVERSE=F.BASE.project(M.model,[],dict(V=types.SimpleNamespace(I=C.I,C=C,semantics=semantics)))


def members(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    cid,uid,fid=(namespace['old_'+k]for k in('type_capacity','method_capacity','field_capacity'))
    require(not namespace['new_reference_fields'],'No captured fields in constructor cohort')
    for record in records:
        F.verify_contract(sources,record['contract']);normal_record(record,B.checked(record['class_file']).read_bytes(),cid,uid,fid);cid+=1;uid+=3
    require((cid,uid,fid)==tuple(namespace[k]for k in('type_capacity','method_capacity','field_capacity')),'Complete member tail required')
    return _members(records,namespace,assemblies,type_ids,nestmate_proof,reference_captures=False)
