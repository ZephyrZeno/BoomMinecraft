"""Reuse complete image coupling for the original typed MH family."""
from pathlib import Path
import importlib.util,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('reference_typed_image_contract','derived-lambdaform-reference-typed-source.py')
T=load('reference_typed_image_types','derived-lambdaform-reference-typed-support-source.py')
BASE=load('reference_typed_shared_image','derived-lambdaform-bound-typed-integration-source.py')
R,S,Q,H,require=BASE.R,BASE.S,BASE.Q,F.H,F.require
original,ORIGINAL_SOURCE_INVERSE=H.project(BASE.original,[
    ("F.schema_for(proof['entry_shape'])","F.SCHEMA"),
    ("'java/lang/invoke/LambdaForm$BMH'","'java/lang/invoke/LambdaForm$MH'"),
    ("row['typed_bound_dataflow_source']","row['typed_reference_dataflow_source']")
],dict(F=F))
plan=types.FunctionType(BASE.plan.__code__,dict(BASE.plan.__globals__,original=original),BASE.plan.__name__)


def hidden_records(namespace,trace_unit):
    original(namespace);return S.hidden_records(namespace,trace_unit)


project_frames=types.FunctionType(S.project.__code__,dict(S.project.__globals__,hidden_records=hidden_records),S.project.__name__)


def cohort(namespace):
    original(namespace);return Q.Q.cohort(namespace)


_queries=types.FunctionType(Q._project.__code__,dict(Q._project.__globals__,cohort=cohort),Q._project.__name__)
_query_units,QUERY_SOURCE_INVERSE=H.project(Q.project_units,[],dict(_project=_queries))


def project_queries(namespace,current_units):
    plans,model=_query_units(namespace,current_units)
    model.update(typed_reference_Source_inputs=[F.A.artifact(m.__file__)for m in(F,T,BASE,R,S,Q,Q.Q,H)]+[F.A.artifact(__file__)],
        original_projected_emitter_code_unchanged=True,all_five_physical_directories_checked=True)
    return plans,model


review_sites=types.FunctionType(BASE.review_sites.__code__,dict(BASE.review_sites.__globals__,F=F,T=T,original=original),BASE.review_sites.__name__)
