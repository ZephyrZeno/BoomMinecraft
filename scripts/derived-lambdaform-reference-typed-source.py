"""Verify typed MH compositions, including double arguments and results.

The raw MH declaration keeps its original qualifier; BMH eligibility is not
broadened. Original Code, fields and call sites remain compiler inputs.
"""
from pathlib import Path
import importlib.util,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


BASE=load('reference_typed_shared_flow','derived-lambdaform-bound-typed-source.py')
R,L,C,N,M,F,A,H,P=BASE.R,BASE.L,BASE.C,BASE.N,BASE.M,BASE.F,BASE.A,BASE.H,BASE.P
require,PROFILE,mixed_occupancy=BASE.require,BASE.PROFILE,BASE.mixed_occupancy
OBJECT,signature,object_parameters=BASE.OBJECT,BASE.signature,BASE.object_parameters
SCHEMA='source_bound_MH_exact_Object_int_dataflow_v1'
OWNER = 'java/lang/invoke/LambdaForm$MH'
DOUBLE_SCHEMA = 'source_bound_MH_terminal_double_v1'
DOUBLE_ARGUMENT_SCHEMA = 'source_bound_MH_double_arguments_v1'
uses_double, double_shape = BASE.uses_double, BASE.double_shape
_double_entry, DOUBLE_FLOW_INVERSE = BASE.double_flow(OWNER)


def entry_shape(raw):
    if raw.methods and uses_double(raw.methods[0]['descriptor']):
        require(getattr(raw, 'name', None) == OWNER, 'Expected an original MH definition')
        return _double_entry(raw)
    return BASE.entry_shape(raw)


def schema_for(shape):
    if 'D' in shape['parameter_descriptors']:
        return DOUBLE_ARGUMENT_SCHEMA
    return DOUBLE_SCHEMA if shape['entry_result_descriptor'] == 'D' else SCHEMA


_qualify=types.FunctionType(R.qualify.__code__,dict(R.__dict__,entry_shape=entry_shape,SCHEMA=SCHEMA,__file__=__file__),R.qualify.__name__)


def qualify(sources,parent,capture):
    proof=_qualify(sources,parent,capture);raw=C.I.Source(N.checked(proof['class_file']).read_bytes())
    require(not raw.code(raw.methods[1])['handlers'],'Separate ClassData initializer handler qualification required')
    shape = proof['entry_shape']
    inverse = DOUBLE_FLOW_INVERSE if double_shape(shape) else BASE.DATAFLOW_SOURCE_INVERSE
    proof.update(schema=schema_for(shape), entry_result_descriptor=shape['entry_result_descriptor'],
        input_parameter_descriptors=shape['parameter_descriptors'],signature_domains=len(shape['invoke_sites']),
        synthetic_reference_result=False,ordered_call_expressions_preserved=True,
        shared_dataflow_Source_inverse=inverse,original_MH_qualifier_code_unchanged=True)
    proof['inputs'] += [A.artifact(m.__file__)for m in(BASE,R,P,H,P.MIX)]
    for ref in proof['inputs']:A.checked(ref)
    return proof


_reserve=types.FunctionType(BASE._reserve.__code__,dict(BASE._reserve.__globals__,qualify=qualify),BASE._reserve.__name__,BASE._reserve.__defaults__)
_reserve.__kwdefaults__=BASE._reserve.__kwdefaults__


def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    old=N.read(previous);result=_reserve(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['typed_reference_dataflow_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['typed_reference_dataflow_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Source-qualified typed MH composition after the complete retained ledger',named_additions=[],
        new_named_classes=0,new_named_methods=0,new_named_fields=0,shared_reservation_Source_inverse=BASE.RESERVATION_SOURCE_INVERSE)
    require(result['all_named_additions']==old['all_named_additions'],'All prior named identities must remain exact')
    mixed_occupancy(result);return result
