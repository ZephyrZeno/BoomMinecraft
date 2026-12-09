"""Append normal Lambda frame ROM rows with their actual hidden Trace flags."""
from pathlib import Path
import importlib.util


def load(name):
    spec=importlib.util.spec_from_file_location('normal_STE_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


N=load('normal-lambda-after-named-runtime-source')
T=load('named-generated-stack-trace-source')
_project,SOURCE_INVERSE=N.F.H.project(T.project,[
    ("g,=namespace['named_additions'];blob=R.checked(g['class_file']).read_bytes();raw=S.module('verify-translation-ir').Source(blob)",
     "g,=namespace['new_normal_additions'];g=dict(g,source_sha256=g['origin']['sha256']);blob=R.checked(g['class_file']).read_bytes();raw=S.module('verify-translation-ir').Source(blob)"),
    ("need(raw.name==g['raw_class_name']and not g['hidden'],'Actual visible ordinary generated Class required')",
     "need(raw.name==g['contract']['generated_name']and g['class_mirror']['flags']&2,'Actual hidden normal Lambda Class required')")],{})


def project(namespace,current_unit,trace_unit,authority):
    g,=namespace['new_normal_additions']
    N.validator(authority)(g,N.A.checked(g['class_file']).read_bytes(),namespace['old_type_capacity'],
        namespace['old_method_capacity'],namespace['old_field_capacity'])
    plan,records=_project(namespace,current_unit,trace_unit)
    plan['detail'].update(normal_Lambda=True,actual_hidden_Trace_flags_retained=True,Source_inverse=SOURCE_INVERSE)
    return plan,records
