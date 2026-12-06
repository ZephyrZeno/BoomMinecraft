"""Source-qualified static int-to-boolean Lambdas with complete CP provenance.

The exact primitive validator and Class writer remain unchanged apart from a
separate rule and preserving all original occurrences of a shared constant.
Reference/int captures retain their actual widths; the SAM is exactly (I)Z.
This module does not assemble, link, execute, allocate IDs or admit a runtime.
"""
from pathlib import Path
import copy
import importlib.util
import re
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

E=load('int_predicate_original_exact_primitive','normal-lambda-exact-primitive-source.py')
H=load('int_predicate_preserved_Source_adapter','normal-lambda-initializer-source.py')
X=load('int_predicate_complete_occurrences','normal-lambda-shared-cp-source.py')
RECORD=load('int_predicate_preserved_record_layout','normal-lambda-static-cohort-runtime-source.py')
C,S,I=E.C,E.S,E.I
require,reference=E.require,E.reference
RULE='normal-lambda-static-int-predicate-cohort-v1'

def clone(function,**extra):
    return types.FunctionType(function.__code__,dict(function.__globals__,**extra),function.__name__,function.__defaults__,function.__closure__)

_site,SOURCE_INVERSE=H.project(E.primitive_site,[
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(bool(occurrences),'Complete original int-predicate CP occurrences required')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,binding_label=')],dict(RULE=RULE))

def domain(plan):
    return(plan.get('rule')==RULE and plan['implementation']['reference_kind']==6
        and all(reference(t)or t=='I'for t in plan['captures'])
        and plan['sam_arguments']==plan['instantiated_arguments']==['I']
        and plan['sam_result']==plan['instantiated_result']==plan['implementation_result']=='Z'
        and len(plan['captures'])<=15 and len(plan['implementation_arguments'])<=16)

def instructions(plan):
    rows=plan.get('source_instructions')
    require(plan.get('rule')==RULE and isinstance(rows,list)and rows and rows[0]==plan['source_instruction'],
            'Complete predicate occurrence list and exact primary required')
    require(len({(r['method'],r['pc'])for r in rows})==len(rows),'Duplicate original predicate occurrence')
    require(all(set(row)=={'method','name','descriptor','pc','code_sha256'}and
        type(row['method'])is int and type(row['pc'])is int and row['pc']>=0 and
        re.fullmatch('[0-9a-f]{64}',row['code_sha256'])for row in rows),'Exact original predicate method/Code/PC required')
    return rows

def site(sources,host,constant):
    plan=_site(sources,host,constant)
    require(domain(plan),'Exact static SAM(I)Z with reference/int captures within16 value cells required')
    require(instructions(plan)==X.occurrences(sources,host,constant),'Every original predicate CP occurrence required')
    return plan

def verify_contract(sources,plan):
    require(site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,
            'Original predicate Class/bootstrap/Code/loader/module contract differs')
    return True

def instruction_origin(plan):
    rows=instructions(plan);first=rows[0]
    value=dict(host_method=first['method'],host_Code_sha256=first['code_sha256'],site=plan['constant'],pc=first['pc'])
    if len(rows)>1:value['host_instructions']=copy.deepcopy(rows)
    return value

def verify_instruction_origin(sources,plan,origin):
    verify_contract(sources,plan);expected=instruction_origin(plan)
    require(all(origin.get(k)==v for k,v in expected.items())and('host_instructions'in origin)==(len(instructions(plan))>1),
            'Generated predicate origin must retain every original caller')
    return dict(verified=True,original_occurrence_count=len(instructions(plan)),one_factory_binding=plan['binding_label'])

def selected_callers(sources,plan,selection):
    verify_contract(sources,plan);result=[]
    states={row['class_id']:row for row in selection['selected_classes']}
    for row in instructions(plan):
        expected=dict(class_id=plan['host']['class_id'],name=row['name'],descriptor=row['descriptor'],
                      source_sha256=plan['host']['origin']['sha256'],code_sha256=row['code_sha256'])
        functions=selection['selected_function_sha256']
        if row['name']=='<clinit>':
            state=states.get(plan['host']['class_id'])
            require(state is not None and state['diagnostic']is None and state['initializer']==row['method']
                    and functions.get('boom_batch_initialize_'+str(state['class_id']))
                    and functions.get('boom_m'+str(row['method'])+'_body'),'Every original predicate clinit body and Class state required')
        else:
            require(selection['selected_methods'].get(str(row['method']))==expected
                    and functions.get('boom_m'+str(row['method']))and functions.get('boom_m'+str(row['method'])+'_body'),
                    'Every original predicate caller normal entry/body required')
        result.append(dict(source_instruction=copy.deepcopy(row),selected_original_method=expected,original_Code_qualified=True))
    return result

def generated_class(plan):
    require(domain(plan),'Exact predicate descriptor domain required');instructions(plan)
    return E.generated_class(plan)

def capture_layout(plan):
    require(domain(plan),'Exact predicate layout domain required')
    return E.capture_layout(plan['captures'])

def _record_layout(plan,fields):return dict(capture_layout(plan),fields=fields)

def record(sources,plan,**kwargs):
    function=clone(RECORD.record,F=types.SimpleNamespace(capture_layout=capture_layout),
        record_layout=_record_layout,verify_contract=verify_contract,generated_class=generated_class,instruction_origin=instruction_origin)
    return function(sources,plan,**kwargs)
