"""Original reference-only static and captured private-nest Lambda contracts.

Existing source rules and Class writers retain their output. This profile
combines them without admitting public virtual dispatch or scalar adaptation.
Private access still requires the original reciprocal nest and loader/module
identity. Runtime and machine admission are separate.
"""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


H=load('captured_nest_original_source','normal-lambda-initializer-source.py')
C=H.C
require=C.require
PROFILE='original-reference-static-and-captured-private-nest-v1'


def reference_contract(plan):
    return (plan['rule']in(C.RULE,H.PRIVATE_NEST_RULE)
        and all(C.reference(t)for t in plan['captures']+plan['sam_arguments']+plan['instantiated_arguments']+plan['implementation_arguments'])
        and C.reference(plan['sam_result'])and C.reference(plan['instantiated_result'])and C.reference(plan['implementation_result'])
        and len(plan['captures'])<=15 and len(plan['implementation_arguments'])<=16
        and ((plan['rule']==C.RULE and plan['implementation']['reference_kind']==6)
             or(plan['rule']==H.PRIVATE_NEST_RULE and plan['implementation']['reference_kind']==5
                and plan['implementation_member']['access']&7==2 and plan['module_access']['hidden_NESTMATE_required']
                and plan['module_access']['private_non_overridable'])))


def site(sources,host,constant):
    plan=H.site(sources,host,constant)
    require(reference_contract(plan),'Only original static or private-nest reference programs within the normal value argv are admitted')
    return plan


def verify_contract(sources,plan):
    require(site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,'Complete original captured-nest contract differs')
    return True


def generated_class(plan):
    require(reference_contract(plan),'Qualified reference-only captured-nest Class required')
    return H.generated_class(plan)
