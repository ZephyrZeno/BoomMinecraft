"""Source-qualified static reference-input predicates with exact boolean output.

Original Class, Code, access, loader and module checks remain in the preserved
validator. The separate domain admits reference captures/arguments and Z output,
and records real SAM-interface initializers instead of dropping their dependency.
"""
from pathlib import Path
import importlib.util
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

OLD=load('reference_predicate_preserved_occurrences','normal-lambda-int-predicate-cohort-source.py')
E,H,X,RECORD,C,S,I=OLD.E,OLD.H,OLD.X,OLD.RECORD,OLD.C,OLD.S,OLD.I
require,reference,clone=OLD.require,OLD.reference,OLD.clone
RULE='normal-lambda-static-reference-predicate-v1'

def parameter_boundary(captures,sam,dynamic,target):
    require(sam and all(reference(t)for t in captures+sam+dynamic+target),
        'Reference predicate parameters and captures must all be references')

_site,SOURCE_INVERSE=H.project(E.primitive_site,[
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(bool(occurrences),'Complete original reference-predicate occurrences required')"),
    ("require(not initializers,'SAM_interface_initializer_deferred')",
     "require(len(initializers)==len(set(initializers)),'Unique original SAM-interface initializer identities required')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,required_interface_initializers=initializers,binding_label=')],
    dict(RULE=RULE,parameter_boundary=parameter_boundary))

def domain(plan):
    return(plan.get('rule')==RULE and plan['implementation']['reference_kind']==6
        and bool(plan['sam_arguments'])and len(plan['sam_arguments'])<=15
        and all(reference(t)for t in plan['captures']+plan['sam_arguments']+plan['instantiated_arguments']+plan['implementation_arguments'])
        and len(plan['captures'])<=15 and len(plan['implementation_arguments'])<=16
        and plan['sam_result']==plan['instantiated_result']==plan['implementation_result']=='Z')

instructions=clone(OLD.instructions,RULE=RULE)

def site(sources,host,constant):
    plan=_site(sources,host,constant)
    require(domain(plan),'Exact reference-input static boolean predicate required')
    require(instructions(plan)==X.occurrences(sources,host,constant),'Every original reference-predicate caller required')
    return plan

def verify_contract(sources,plan):
    require(site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,
        'Original reference-predicate bootstrap/Code/access/module contract differs')
    return True

instruction_origin=clone(OLD.instruction_origin,instructions=instructions)
verify_instruction_origin=clone(OLD.verify_instruction_origin,verify_contract=verify_contract,instruction_origin=instruction_origin,instructions=instructions)
selected_callers,CALLER_SOURCE_INVERSE=H.project(OLD.selected_callers,[
    ("state['initializer']==row['method']",
     "state['source_sha256']==plan['host']['origin']['sha256'] and state['initializer']==dict(method=row['method'],code_sha256=row['code_sha256'],assembly_emitted=True)")],
    dict(verify_contract=verify_contract,instructions=instructions))

def generated_class(plan):
    require(domain(plan),'Exact reference predicate Class domain required');instructions(plan)
    return E.generated_class(plan)

def capture_layout(plan):
    require(domain(plan),'Reference predicate capture layout required')
    return E.capture_layout(plan['captures'])

def _record_layout(plan,fields):return dict(capture_layout(plan),fields=fields)

def record(sources,plan,**kwargs):
    function=clone(RECORD.record,F=types.SimpleNamespace(capture_layout=capture_layout),record_layout=_record_layout,
        verify_contract=verify_contract,generated_class=generated_class,instruction_origin=instruction_origin)
    return function(sources,plan,**kwargs)
