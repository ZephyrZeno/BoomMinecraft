"""Source-qualified initializer records over the unchanged normal metadata ABI.

New finite Class programs have their own independent verifier. Original record,
namespace, root-bank and nineteen-role metadata producers keep their complete
functions, with explicit local callbacks; no published module globals change.
This build-time API does not admit a game graph or execute a game runtime.
"""
import copy
import hashlib
from pathlib import Path
import types

import importlib.util

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('initializer_runtime_original_sites','normal-lambda-initializer-source.py')
C=F.C
B=load('initializer_runtime_normal_metadata','post-hidden-normal-batch-runtime-source.py')
S=load('initializer_runtime_static_batch','normal-lambda-static-batch-source.py')
V=load('initializer_runtime_independent_Class','verify-normal-lambda-shared-cp-source.py')
require=F.require


def semantics(blob,plan,record=None):
    """Read instructions independently of the writer and native renderer."""
    if plan['rule']not in (F.CTOR_RULE,F.SCALAR_RULE):return V.semantics(blob,plan,record)
    raw=F.C.I.Source(blob);name=plan['generated_name']
    require(not plan['captures']and raw.name==name and raw.parent=='java/lang/Object'and raw.access==0x1030 and
        raw.interfaces==[plan['interface']['name']]and not raw.fields and not raw.attrs,'Exact zero-capture derived header required')
    require([(m['name'],m['descriptor'],m['access'])for m in raw.methods]==[
        ('<init>','()V',0x1002),('$capture',plan['factory_descriptor'],0x1009),(plan['sam_name'],plan['sam_descriptor'],0x1011)],
        'Exact generated constructor/factory/SAM inventory required')
    ctor=[('load',0),(183,'java/lang/Object','<init>','()V',False,None),(177,)]
    factory=[(187,name),(89,),(183,name,'<init>','()V',False,None),(176,)]
    impl=plan['implementation'];sam=[]
    if plan['rule']==F.CTOR_RULE:sam=[(187,impl['owner']),(89,)]
    for i,(erased,actual)in enumerate(zip(plan['sam_arguments'],plan['instantiated_arguments'])):
        sam.append(('load',i+1))
        if erased!=actual:sam.append((192,actual if actual.startswith('[')else actual[1:-1]))
    def invocation(op,member):return (op,member['owner'],member['name'],member['descriptor'],False,None)
    if plan['rule']==F.CTOR_RULE:sam.append(invocation(183,impl))
    else:
        adapter=plan['scalar_adapter'];sam +=[invocation(182,adapter['unbox']),invocation(184,impl)]
        if adapter['box']is not None:sam.append(invocation(184,adapter['box']))
    sam.append((176,))
    require([V.steps(raw,m)for m in raw.methods]==[ctor,factory,sam],'Actual allocation/cast/invocation/boxing program differs')
    if record:
        require(len(record['methods'])==3,'Exact recorded methods required')
        for row,method in zip(record['methods'],raw.methods):
            code=raw.code(method)['bytes']
            require(row['code_length']==len(code)and row['code_sha256']==hashlib.sha256(code).hexdigest(),'Recorded Class Code differs')
    return dict(verified=True,independent_generated_Class_semantics=True,methods=3,source_only=True,executed=False)


def record_semantics(record,blob):
    require(record['origin']['generated']['generator']==record['contract']['rule'],'Retain actual versioned generator identity')
    return semantics(blob,record['contract'],record)


record,RECORD_INVERSE=F.project(S.RECORD.record,[],dict(verify_contract=F.verify_contract,generated_class=F.generated_class))
normal_record,NORMAL_RECORD_INVERSE=F.project(B.normal_record,[],dict(record_semantics=record_semantics))
namespace,NAMESPACE_INVERSE=F.project(B.namespace,[],dict(normal_record=normal_record))
project_units,RUNTIME_INVERSE=F.project(B.project_units,[],dict(normal_record=normal_record))
_propose,PROPOSE_INVERSE=F.project(S.propose,[
    ('contracts.append(C.site(sources, sources.classes[host], constant))','contracts.append(F.site(sources, sources.classes[host], constant))')],
    dict(F=F,RECORD=types.SimpleNamespace(record=record)))


def propose(sources,namespace,selection,requests,host_mirrors,class_path):
    result=_propose(sources,namespace,selection,requests,host_mirrors,class_path)
    for generated,proof in zip(result['records'],result['original_targets']):
        plan=generated['contract'];require(not plan['captures'],'This initializer profile is zero-capture only')
        F.verify_contract(sources,plan)
        normal_record(generated,result['class_bytes'][generated['type_id']],generated['type_id'],generated['methods'][0]['id'],namespace['field_capacity'])
        if plan['rule']==F.SCALAR_RULE:
            proof['original_targets'] +=[S.selected(member,selection)for member in
                (plan['scalar_adapter']['unbox'],plan['scalar_adapter']['box'])if member is not None]
    return result


def render(records,sources,failure_symbol):
    assembler=load('initializer_runtime_actual_assembly','normal-lambda-initializer-assembly.py')
    renderer,inverse=F.project(S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']), 'Exact original initializer rule')")],dict(F=F,ASM=assembler))
    result=renderer(records,sources,failure_symbol);result['renderer_source_inverse']=inverse
    return result
