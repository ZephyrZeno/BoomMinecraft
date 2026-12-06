"""Lower reference-input Z-returning predicates without changing old domains."""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

F=load('reference_predicate_assembly_contract','normal-lambda-reference-predicate-source.py')
R=load('reference_predicate_assembly_semantics','normal-lambda-reference-predicate-runtime-source.py')
OLD=load('reference_predicate_preserved_guarded_lowering','normal-lambda-int-predicate-cohort-assembly.py')
PENDING,BASE=OLD.PENDING,OLD.BASE
require=F.require
guard="""check(all(reference(t) or t=='I' for t in plan['captures']) and plan['sam_arguments']==plan['instantiated_arguments']==['I']
        and plan['sam_result']==plan['instantiated_result']==plan['implementation_result']=='Z',
        'Active machine capability is reference/int captures and exact SAM(I)Z; other primitive writer shapes remain source-only')"""
_body,BODY_SOURCE_INVERSE=F.H.project(BASE.primitive_body,[
    ("plan['rule']==RULE","plan['rule']==F.RULE"),
    (guard,"check(F.domain(plan),'Exact reference-input boolean predicate machine domain required')"),
    ('text=_primitive_template(g,sources)','text=guarded_template(g,sources)')],dict(F=F))
binding=F.clone(OLD.binding,F=F)
_render=F.clone(OLD.body,F=F,R=R,binding=binding,_body=_body,BODY_SOURCE_INVERSE=BODY_SOURCE_INVERSE)

def body(record,sources,*,selection,available_symbols):
    text,proof=_render(record,sources,selection=selection,available_symbols=available_symbols)
    require(proof.pop('exact_I_argument_low32')is True,'Preserved renderer proof seam required')
    return text,dict(proof,reference_argument_values_preserved=True,reference_casts_independently_checked=True,
        original_interface_initializers=record['contract']['required_interface_initializers'])
