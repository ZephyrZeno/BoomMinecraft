"""Additive zero-capture Lambda source rule: SAM(reference,int)void, REF6/REF9.

The existing exact-primitive REF6 validator/writer is reused unchanged. A narrow
Source inverse extends the public-interface validator/writer to the same exact
int argument, retaining original module/access/loader/annotation checks. No
existing rule or machine capability is widened. This module only renders Source.
"""
import hashlib
import importlib.util
import inspect
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value;spec.loader.exec_module(value);return value


STATIC=load('ri_void_original_primitive_source',ROOT/'scripts/normal-lambda-exact-primitive-source.py')
INSTANCE=load('ri_void_original_public_instance_source',ROOT/'scripts/normal-lambda-instance-source.py')
C=STATIC.C
S,I,P=C.S,C.I,C.P
require,reference=C.require,C.reference
RULE='normal-lambda-zero-capture-reference-int-void-v1'


def source_variant(function,replacements,extra=None):
    """Copy a fixed repo function with explicit, fully reversible Source edits."""
    original=inspect.getsource(function);text=original;edits=[]
    for before,after in replacements:
        require(text.count(before)==1,'unique_maintained_Source_adapter_seam')
        at=text.index(before);edits.append(dict(offset=at,before=before,after=after));text=text[:at]+after+text[at+len(before):]
    restored=text
    for edit in reversed(edits):
        at=edit['offset'];require(restored[at:at+len(edit['after'])]==edit['after'],'maintained_Source_inverse_offset')
        restored=restored[:at]+edit['before']+restored[at+len(edit['after']):]
    require(restored==original,'complete_maintained_function_Source_inverse')
    scope=dict(function.__globals__);scope.update(extra or {})
    exec(compile(text,'<'+RULE+':'+function.__name__+'>','exec'),scope)
    return scope[function.__name__],dict(function=function.__name__,original_Source_SHA256=hashlib.sha256(original.encode()).hexdigest(),
        adapted_Source_SHA256=hashlib.sha256(text.encode()).hexdigest(),whole_Source_inverse=True,edits=edits)


def parameter_boundary(captures,sam,dynamic,target):
    require(captures==[] and len(sam)==len(dynamic)==len(target)==2,'zero_capture_two_argument_boundary')
    require(reference(sam[0]) and reference(dynamic[0]) and reference(target[0])
            and sam[1]==dynamic[1]==target[1]=='I' and sam==dynamic,'reference_plus_exact_int_SAM_only')


_instance_site,_site_inverse=source_variant(INSTANCE.instance_site,[
    ("require(all(reference(v) for v in captures+sam_args+dynamic_args+target_args),'reference_parameters_only')",
     'parameter_boundary(captures,sam_args,dynamic_args,target_args)'),
    ('sources.assignable(loader,t,u) for u,t in zip(sam_args,dynamic_args)',
     'STATIC.adaptable(sources,loader,t,u) for u,t in zip(sam_args,dynamic_args)'),
    ('sources.assignable(loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])',
     'STATIC.adaptable(sources,loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])'),
    ('reference_loader_constraints(sources,cls,target_cls,target_args,target_result)',
     'reference_loader_constraints(sources,cls,target_cls,[t for t in target_args if reference(t)],target_result)')],
    dict(STATIC=STATIC,parameter_boundary=parameter_boundary,RULE=RULE))

_instance_writer,_writer_inverse=source_variant(INSTANCE.generated_class,[
    ('def load(code,index):code.extend([0x19,index])',
     "def load(code,index,descriptor='Ljava/lang/Object;'):code.extend([0x19 if reference(descriptor) else 0x15,index])"),
    ('load(sam,i+1)','load(sam,i+1,erased)')])


def domain(plan):
    parameter_boundary(plan['captures'],plan['sam_arguments'],plan['instantiated_arguments'],plan['implementation_arguments'])
    require(plan['implementation']['reference_kind'] in (6,9),'ordinary_static_or_public_interface_only')
    require(plan['sam_result']==plan['instantiated_result']==plan['implementation_result']=='V','exact_void_result_only')
    require(plan['rule'] in (STATIC.RULE,RULE),'explicit_checked_Source_rule_required')
    return True


def site(sources,host,constant):
    raw=sources.raw(host);_,(bootstrap,_)=raw.cp[constant];_,args=raw.bootstraps[bootstrap]
    implementation=C.handle(raw,args[1]);kind=implementation['reference_kind']
    require(kind in (6,9),'ordinary_static_or_public_interface_only')
    plan=STATIC.primitive_site(sources,host,constant) if kind==6 else _instance_site(sources,host,constant)
    domain(plan)
    return dict(plan,additive_capability=RULE,zero_capture_reference_int_void=True,
        native_or_machine_admitted=False,old_Source_and_machine_guards_changed=False)


def generated_class(plan):
    domain(plan)
    return STATIC.generated_class(plan) if plan['implementation']['reference_kind']==6 else _instance_writer(plan)


def capture_layout(captures):
    require(captures==[],'zero_captures_required');return STATIC.capture_layout(captures)


def adapter_proof():
    return dict(rule=RULE,REF6_validator_and_Class_writer_unchanged=True,
        REF9_validator_Source_inverse=_site_inverse,REF9_writer_Source_inverse=_writer_inverse,
        captures=0,SAM_argument_kinds=['reference','exact_I'],result='V',implementation_handle_kinds=[6,9],
        boxing_or_numeric_conversion=False,all_other_scalars_deferred=True,
        original_member_module_loader_ordinary_annotation_checks_retained=True,
        Source_only=True,assembled_or_executed=False)
