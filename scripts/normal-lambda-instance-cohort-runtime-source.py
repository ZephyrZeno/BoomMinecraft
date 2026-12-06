"""Public instance metadata with explicit canonical named-bootstrap mirror authority."""
from pathlib import Path
import importlib.util,json,re,types
ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
F=load('instance_cohort_runtime_contract','normal-lambda-instance-cohort-source.py')
R=load('instance_cohort_preserved_runtime','normal-lambda-public-instance-runtime-source.py')
MIRROR=load('instance_cohort_canonical_mirrors','normal-lambda-static-mirror-runtime-source.py')
ASM=load('instance_cohort_Runtime_ASM','normal-lambda-instance-cohort-assembly.py')
C,B,V=F.C,R.B,R.V;require=F.require
def clone(fn,**bindings):return types.FunctionType(fn.__code__,dict(fn.__globals__,**bindings),fn.__name__,fn.__defaults__)
record=clone(MIRROR.record,S=types.SimpleNamespace(record=R.record))
_old="""require((mirror['loader']==0 and mirror['module']==0)if mirror['flags']&1 else(mirror['loader']>0 and mirror['module']>0),
        'Explicit bootstrap or registered app mirror domain')"""
_record,RECORD_INVERSE=R.H.project(B.normal_record,[(_old,'qualified_mirror_record(record,mirror_authority)')],dict(qualified_mirror_record=MIRROR.qualified_mirror_record))
def validator(authority):return clone(_record,mirror_authority=authority)
def normal_record(g,blob,cid,uid,fid,*,mirror_authority=None):return validator(mirror_authority)(g,blob,cid,uid,fid)
def namespace(*args):
    summary=json.loads(MIRROR.A.checked(args[5]['base']['batch_summary']).read_bytes());result=clone(B.namespace,normal_record=validator(summary['class_literals']['index']))(*args)
    return dict(result,new_capture_fields=result['new_reference_fields'],new_scalar_fields=0)
def project_units(summary,*args,**kwargs):return clone(B.project_units,normal_record=validator(summary['class_literals']['index']))(summary,*args,**kwargs)
def members(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    return clone(R.members,F=F,normal_record=validator(sources.summary['class_literals']['index']))(sources,records,namespace,assemblies,type_ids,nestmate_proof)
def render(records,sources,failure_symbol,selection,available_symbols,qualification=None):
    def body(g,inputs):
        route=ASM.binding(inputs,g['contract'],selection,available_symbols,qualification)
        return ASM.body(g,inputs,route,selection=selection,available_symbols=available_symbols,qualification=qualification)
    renderer,inverse=R.H.project(R.S.render,[("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')","require(F.verify_contract(sources,record['contract']),'Complete original public instance contract required')")],dict(F=F,ASM=types.SimpleNamespace(body=body)))
    result=renderer(records,sources,failure_symbol);return dict(result,renderer_Source_inverse=inverse,original_instance_Java_Code_unchanged=True,real_runtime_graph_admitted=False)
def failure_storage(records,symbol):
    require(records and re.fullmatch(r'boom_[A-Za-z0-9_]+',symbol)and len({g['type_id']for g in records})==len(records),'Unique explicit Class failure storage required')
    text=f'option casemap:none\n.data?\nALIGN 8\nPUBLIC {symbol}\n{symbol} QWORD {len(records)} DUP(?)\n'
    for i,g in enumerate(records):
        alias='boom_lambda_failure_root'+str(g['type_id']);text+=f'PUBLIC {alias}\n{alias} EQU {symbol}+{8*i}\n'
    return text+'END\n'
PROVENANCE=MIRROR.PROVENANCE
