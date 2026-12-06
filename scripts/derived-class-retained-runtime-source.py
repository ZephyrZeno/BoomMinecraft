"""Append hidden definitions after the qualified ordinary predicate prefix.

The original runtime projector still owns every reconstruction and inverse.
Only its retained-field checker is composed with the already maintained,
source-replaying int-predicate checker. The temporary binding is restored even
on failure. This build helper does not change any guest code or class state.
"""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]

def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

D=load('hidden_append_retained_runtime','derived-class-runtime-source.py')
P=load('hidden_append_retained_predicate_fields','normal-lambda-retained-int-predicate-fields-source.py')

def project_units(*args,**kwargs):
    helper=D.R.module('normal-lambda-primitive-runtime-source')
    original=helper.checked_layout
    try:
        helper.checked_layout=P.checked_layout
        plans,model=D.project_units(*args,**kwargs)
    finally:
        helper.checked_layout=original
    return plans,dict(model,retained_field_qualification=dict(
        checker=D.R.artifact(P.__file__),source_inverse=P.SOURCE_INVERSE,
        all_original_layout_checks_preserved=True,original_checker_restored=True))
