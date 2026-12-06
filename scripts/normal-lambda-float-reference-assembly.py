"""Exact float captures with reference SAM/results through full Context bounds.

Raw float values remain four-byte field bits and low32 QWORD argument cells.
Original Class/Code/access identity, normal Java calls, cleanup and PCs are
replayed through the published generic template. Old domains keep their path.
"""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


B=load('float_reference_published_boundaries','normal-lambda-ref-z-static-assembly.py')
check=B.check


def domain(plan):
    return (plan.get('rule')==B.SOURCE.RULE and plan['implementation']['reference_kind']==6
        and any(t=='F'for t in plan['captures'])
        and all(B.reference(t)or t in('I','F')for t in plan['captures'])
        and all(B.reference(t)for t in plan['sam_arguments']+plan['instantiated_arguments'])
        and all(B.reference(plan[k])for k in('sam_result','instantiated_result','implementation_result')))


def body(g,sources,binding=None):
    plan=g['contract'];check(domain(plan),'Exact float capture/reference SAM family required')
    check(binding is None,'Original static normal Java entry required')
    actual=B.SOURCE.primitive_site(sources,sources.classes[plan['host']['class_id']],plan['constant'])
    check(actual==plan,'Complete original float/reference source contract')
    blob=B.SOURCE.S.checked(g['class_file']).read_bytes();independent=B.VERIFY.semantics(blob,plan,g)
    obj=sources.lookup('bootstrap','java/lang/Object')
    check(g['object_constructor']==B.SOURCE.source_member(sources,obj,'<init>','()V'),'Original Object constructor required')
    spans=B.marshal_bounds(plan);template,pending=B._pending_template(g,sources)
    def template_once(record,inputs):
        check(record is g and inputs is sources,'Only this independently verified float record')
        return template
    scope=dict(B.BASE.__dict__,_ref_z_domain=domain,_ref_z_template=template_once)
    exec(compile(B._projected,str(Path(__file__).resolve()),'exec'),scope)
    text,proof=scope['primitive_body'](g,sources);text,PCs=B._all_method_PCs(g,text)
    return text,dict(proof,capability='static-exact-float-captures-reference-SAM-result-v1',
        published_body_Source_inverse=B.SOURCE_INVERSE,new_template_inverse=pending,
        independent_actual_Class=independent,actual_three_method_PC_mapping=PCs,
        checked_marshal_spans=spans,source_rule_extended=False,
        float_field_storage_bytes=4,float_argument_upper_bits_zero=True,
        float_capture_bits_preserved_without_arithmetic=True,primitive_widening=False,boxing=False,
        full_incoming_kind_and_pending_guard=True,first_Context32_preserved_through_cleanup=True,
        failure_returns_zero=True,exact_original_static_normal_entry=True,
        old_machine_domains_unchanged=True,original_Java_Code_changed=False,
        actual_runtime_or_machine_admission=False)
