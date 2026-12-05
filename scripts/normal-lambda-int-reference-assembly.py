"""Exact int captures with reference SAM/results through maintained ASM bounds.

The original Class writer, field widths, reference prefix, normal static entry,
Context/cleanup guards and actual three-method PC mapping remain authoritative.
This adds the reference-argument family; previous domains retain their output.
"""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


B=load('int_reference_existing_boundaries','normal-lambda-ref-z-static-assembly.py')
check=B.check


def domain(plan):
    return (plan.get('rule')==B.SOURCE.RULE and plan['implementation']['reference_kind']==6
        and bool(plan['captures'])and any(t=='I'for t in plan['captures'])
        and all(B.reference(t)or t=='I'for t in plan['captures'])
        and all(B.reference(t)for t in plan['sam_arguments']+plan['instantiated_arguments'])
        and all(B.reference(plan[k])for k in('sam_result','instantiated_result','implementation_result')))


def body(g,sources,binding=None):
    plan=g['contract']
    if not domain(plan):return B.BASE.body(g,sources,binding)
    check(binding is None,'Static original normal entry only');spans=B.marshal_bounds(plan)
    actual=B.SOURCE.primitive_site(sources,sources.classes[plan['host']['class_id']],plan['constant']);check(actual==plan,'Complete exact original int/reference contract')
    blob=Path(g['class_file']['path']).read_bytes();B.VERIFY.semantics(blob,plan,g)
    check(B.SOURCE.S.artifact(g['class_file']['path'])==g['class_file'],'Exact generated Class digest')
    obj=sources.lookup('bootstrap','java/lang/Object');check(g['object_constructor']==B.SOURCE.source_member(sources,obj,'<init>','()V'),'Exact original Object constructor')
    template,inverse=B._pending_template(g,sources)
    def template_once(record,inputs):
        check(record is g and inputs is sources,'Only this source-checked record');return template
    scope=dict(B.BASE.__dict__,_ref_z_domain=domain,_ref_z_template=template_once)
    exec(compile(B._projected,str(Path(__file__).resolve()),'exec'),scope)
    text,proof=scope['primitive_body'](g,sources);text,PCs=B._all_method_PCs(g,text)
    return text,dict(proof,capability='static-exact-int-captures-reference-SAM-result-v1',
        published_body_Source_inverse=B.SOURCE_INVERSE,new_template_inverse=inverse,actual_three_method_PC_mapping=PCs,
        checked_marshal_spans=spans,source_rule_extended=False,old_machine_domains_delegated_unchanged=True,
        int_field_storage_bytes=4,primitive_widening=False,boxing=False,exact_original_static_normal_entry=True,
        new_frame_pending_only_failure_returns_zero=True,actual_runtime_or_machine_admission=False)
