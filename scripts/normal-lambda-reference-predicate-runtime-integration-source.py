"""Project new reference predicates while preserving the published scalar prefix."""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
R=load('reference_predicate_current_runtime','normal-lambda-reference-predicate-runtime-source.py')
PREFIX=load('reference_predicate_retained_scalar_metadata','normal-lambda-retained-int-predicate-fields-source.py')
F,C,B,V,MIRROR,BASE,EV=R.F,R.C,R.B,R.V,R.MIRROR,R.BASE,R.EV

def project_units(*args,**kwargs):
    helper=B.D.R.module('normal-lambda-primitive-runtime-source')
    original=helper.checked_layout
    try:
        helper.checked_layout=PREFIX.checked_layout
        return R.project_units(*args,**kwargs)
    finally:
        helper.checked_layout=original
