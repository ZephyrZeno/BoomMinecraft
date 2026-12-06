"""Lower original public module references with full Context and actual PCs.

The declaring Class is initialized at SAM invocation and its normal original
Java entry is called. Generated Class checkcasts retain their actual PCs.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('module_cohort_assembly_Source','normal-lambda-static-module-cohort-source.py')
OLD=load('module_cohort_preserved_assembly','normal-lambda-static-cohort-assembly.py')
R=OLD.REFERENCE


def boundary(sources,host,target,member,interface,args,result):
    return F.M._public_static_boundary(sources,host,target,member,args,result,interface)


_body,BODY_INVERSE=F.H.project(R.body,[
    ("check(original['rule'] == F.C.RULE and F.domain(original),",
     "check(F.module_domain(original),"),
    ('boundary = B.SOURCE.ordinary_static_boundary(sources, host, target,',
     'boundary = module_boundary(sources, host, target,')],dict(F=F,module_boundary=boundary))


def body(generated,sources):
    if not F.module_domain(generated['contract']):return OLD.body(generated,sources)
    text,proof=_body(generated,sources)
    F.require(proof['full_incoming_kind_and_pending_guard']and proof['first_Context32_preserved_through_cleanup'],
        'Whole ordinary public-module Context envelope required')
    return text,dict(proof,capability='public-module-static-reference-full-Context32-v1',
        recorded_rule=generated['contract']['rule'],module_body_Source_inverse=BODY_INVERSE,
        original_public_module_boundary=generated['contract']['module_access'],
        original_reference_loader_constraints=generated['contract']['reference_loader_constraints'],
        implementation_result_cast_from=generated['contract']['implementation_result'],
        implementation_result_cast_to=generated['contract']['instantiated_result'],
        original_target_execution_proven=False)
