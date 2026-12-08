"""Exact same-host private REF5 Lambda, with the original hidden-nest context.

This is a separate versioned rule. Published REF7 normalization, public virtual
dispatch, access/module/loader checks and CallerSensitive rejection stay intact.
No class identity, runtime admission or represented Java execution is granted.
"""
import importlib.util
from pathlib import Path


def load(name):
    spec=importlib.util.spec_from_file_location('own_virtual_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


BASE=load('normal-lambda-private-own-source');X=load('normal-lambda-initializer-source')
RULE='normal-lambda-own-private-virtual-reference-z-v1'
POLICY=dict(BASE.POLICY,schema='explicit-own-private-REF5-v1',original_handle_kind=5,
    historical_REF7_rule_unchanged=True,handle_normalization_required=False)
site,SITE_INVERSE=X.project(BASE.private_site,[
    ("implementation['reference_kind']==7,'own_private_REF7_handle_required'",
     "implementation['reference_kind']==5,'own_private_REF5_handle_required'")],dict(RULE=RULE))
_serialize,WRITER_INVERSE=X.project(BASE._private_generated_class,[
    ("plan['implementation']['reference_kind']==7", "plan['implementation']['reference_kind']==5")],{})


def generated_class(plan):
    BASE.require(plan['rule']==RULE and plan['implementation']['reference_kind']==5 and
        plan['private_access']['hidden_nestmate']and plan['private_access']['private_method_non_overridable'],
        'Exact independently checked own-private REF5 contract required')
    return _serialize(plan)
