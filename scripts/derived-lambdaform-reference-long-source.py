"""Qualify original MH Object/int/long flow with exact JVM category-2 slots.

This is an offline source contract. The existing bytecode compiler emits Code;
neither captured object addresses nor a host interpreter execute game logic.
The established Object/int contract remains unchanged.
"""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


BASE = load('reference_long_retained', 'derived-lambdaform-reference-typed-source.py')
R, L, C, N, M, F, A, H, P = (getattr(BASE, name) for name in
                             ('R', 'L', 'C', 'N', 'M', 'F', 'A', 'H', 'P'))
require, PROFILE, mixed_occupancy = BASE.require, BASE.PROFILE, BASE.mixed_occupancy
OBJECT = BASE.OBJECT
SCHEMA = 'source_bound_MH_exact_Object_int_long_dataflow_v1'
FLOW = load('reference_long_flow', 'derived-lambdaform-long-flow.py')
KINDS, WIDTHS = FLOW.KINDS, FLOW.WIDTHS
signature, object_parameters, entry_shape = FLOW.signature, FLOW.object_parameters, FLOW.entry_shape


_qualify = types.FunctionType(R.qualify.__code__, dict(
    R.__dict__, entry_shape=entry_shape, SCHEMA=SCHEMA, __file__=__file__), R.qualify.__name__)


def qualify(sources, parent, capture):
    proof = _qualify(sources, parent, capture)
    raw = C.I.Source(N.checked(proof['class_file']).read_bytes())
    require(not raw.code(raw.methods[1])['handlers'],
            'Separate ClassData initializer handler qualification required')
    shape = proof['entry_shape']
    proof.update(entry_result_descriptor=shape['entry_result_descriptor'],
                 input_parameter_descriptors=shape['parameter_descriptors'],
                 signature_domains=len(shape['invoke_sites']),
                 synthetic_reference_result=False, ordered_call_expressions_preserved=True,
                 long_values_are_GC_references=False, category2_slots_source_checked=True)
    proof['inputs'] += [A.artifact(module.__file__) for module in (BASE, FLOW, FLOW.BASE, R, P, H, P.MIX)]
    for ref in proof['inputs']:
        A.checked(ref)
    return proof


_reserve = types.FunctionType(BASE._reserve.__code__, dict(
    BASE._reserve.__globals__, qualify=qualify), BASE._reserve.__name__,
    BASE._reserve.__defaults__)
_reserve.__kwdefaults__ = BASE._reserve.__kwdefaults__


def reserve(sources, parent, previous, capture, definition_source, context, *, capacity=8):
    result = _reserve(sources, parent, previous, capture, definition_source, context,
                      capacity=capacity)
    for slot in result['slots']:
        slot['typed_reference_dataflow_source'] = slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['typed_reference_dataflow_source'] = result['templates'][-1].pop(
        'leaf_integer_getter_source')
    result.update(scope='Original long-parameter MH dataflow after complete retained ledger',
                  named_additions=[], new_named_classes=0, new_named_methods=0,
                  new_named_fields=0, long_contract_source=A.artifact(__file__))
    require(result['all_named_additions'] == N.read(previous)['all_named_additions'],
            'All previous named identities must remain exact')
    mixed_occupancy(result)
    return result
