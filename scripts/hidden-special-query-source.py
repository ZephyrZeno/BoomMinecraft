"""Append every Class-query row for a proved typed DMH special cohort."""
from pathlib import Path
import importlib.util,types

ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('special_query_contract','derived-lambdaform-special-source.py')
Q=load('special_query_physical_rows','hidden-class-query-cohort-source.py')
H=F.H
_cohort,COHORT_SOURCE_INVERSE=H.project(Q.Q.cohort,[
    ("raw.name=='java/lang/invoke/LambdaForm$MH'","raw.name=='java/lang/invoke/LambdaForm$DMH'"),
    ("r.get('definition_profile')=='lambdaform-mh-static-entry'","r.get('definition_profile')=='lambdaform-dmh-special'"),
],{})


def cohort(namespace):
    proof=F.N.read(namespace['definition_source']);slots,raw=_cohort(namespace)
    F.require(proof['verified']and proof['schema']==F.SCHEMA and proof['entry_shape']==F.entry_shape(raw)and
              F.N.checked(proof['class_file']).read_bytes()==F.N.checked(namespace['class_file']).read_bytes()and
              all(slot['special_entry_source']==namespace['definition_source']for slot in slots),
              'Complete original typed special Class proof required for Class queries')
    return slots,raw


# The maintained emitter is already a Source projection. Bind its actual code;
# inspect.getsource on that dynamic function would re-read its compile filename,
# not the verified projected text, and could silently restore the old cohort.
_project=types.FunctionType(Q._project.__code__,dict(Q._project.__globals__,cohort=cohort),Q._project.__name__,Q._project.__defaults__)
QUERY_SOURCE_INVERSE=dict(Q.SOURCE_INVERSE,projected_emitter_code_unchanged=True,only_cohort_global_rebound=True)
_project_units,PHYSICAL_SOURCE_INVERSE=H.project(Q.project_units,[],dict(_project=_project))


def project_units(namespace,current_units):
    plans,model=_project_units(namespace,current_units)
    model.update(special_cohort_source_inverse=COHORT_SOURCE_INVERSE,special_query_source_inverse=QUERY_SOURCE_INVERSE,
                 all_five_physical_directory_checks_retained=True,
                 special_Source_inputs=[F.A.artifact(module.__file__)for module in(F,Q,Q.Q,H)]+[F.A.artifact(__file__)])
    return plans,model
