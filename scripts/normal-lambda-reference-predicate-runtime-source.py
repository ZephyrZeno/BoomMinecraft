"""Reference predicate metadata using independent Class and mirror validation."""
from pathlib import Path
import importlib.util
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

F=load('reference_predicate_runtime_contract','normal-lambda-reference-predicate-source.py')
OLD=load('reference_predicate_preserved_metadata','normal-lambda-int-predicate-cohort-runtime-source.py')
BASE,MIRROR,C,B,V,EV=OLD.BASE,OLD.MIRROR,F.C,OLD.B,OLD.V,OLD.EV
require,clone=F.require,F.clone

def semantics(blob,plan,record=None):
    require(F.domain(plan),'Exact reference-input predicate domain required')
    return EV.semantics(blob,plan,record)

def record_semantics(record,blob):
    require(record['origin']['generated']['generator']==F.RULE,'Exact reference-predicate generator required')
    return semantics(blob,record['contract'],record)

record=clone(MIRROR.record,S=types.SimpleNamespace(record=F.record))
validate_fields=clone(BASE.validate_fields,F=F)
_normal_record=clone(MIRROR._record,F=F,record_semantics=record_semantics,validate_fields=validate_fields)
def validator(authority):return clone(_normal_record,mirror_authority=authority)
def normal_record(record,blob,cid,uid,fid,*,mirror_authority=None):return validator(mirror_authority)(record,blob,cid,uid,fid)
namespace=clone(OLD.namespace,validator=validator)
project_units=clone(OLD.project_units,validator=validator)
members=clone(OLD.members,F=F,normal_record=normal_record,semantics=semantics)

def render(records,sources,failure_symbol,selection,available_symbols):
    assembler=load('reference_predicate_renderer','normal-lambda-reference-predicate-assembly.py')
    def body(record,inputs):return assembler.body(record,inputs,selection=selection,available_symbols=available_symbols)
    renderer,inverse=F.H.project(BASE.S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']),'Exact original reference predicate contract required')")],dict(F=F,ASM=types.SimpleNamespace(body=body)))
    return dict(renderer(records,sources,failure_symbol),renderer_Source_inverse=inverse,real_runtime_graph_admitted=False)

failure_storage=OLD.failure_storage
