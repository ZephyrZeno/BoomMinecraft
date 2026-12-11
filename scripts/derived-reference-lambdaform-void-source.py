"""Qualify original reference-backed LF compositions with a real void result.

Discover all fields, call domains, PCs, GC maps and ordered call expressions.
The existing Object-result rules stay unchanged; the bytecode backend, not
this source binder, translates the original Code.
"""
from pathlib import Path
import importlib.util
import re
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('void_reference_existing_domains', 'derived-reference-lambdaform-multidomain-source.py')
R, L, C, N, M, F, A, H, P = BASE.R, BASE.L, BASE.C, BASE.N, BASE.M, BASE.F, BASE.A, BASE.H, BASE.P
require, PROFILE, mixed_occupancy = BASE.require, BASE.PROFILE, BASE.mixed_occupancy
SCHEMA = 'source_bound_reference_LambdaForm_void_dataflow_v1'


def object_parameters(descriptor):
    match = re.fullmatch(r'\(((?:Ljava/lang/Object;){1,31})\)(Ljava/lang/Object;|V)', descriptor)
    require(match is not None, 'Bounded original Object inputs and Object/void call result required')
    return len(match[1]) // len('Ljava/lang/Object;')


changes = [(r['before'], r['after']) for r in BASE.DATAFLOW_SOURCE_INVERSE['edits']]
changes += [
    ("require(raw.methods, 'Original concrete reference entry required')",
     "require(raw.methods and raw.methods[0]['descriptor'].endswith(')V'), 'Original concrete void reference entry required')"),
    ("stack=[];fields={};casts=[];sites={};maps=[];result=None;used_parameters=set()",
     "stack=[];fields={};casts=[];sites={};maps=[];result=None;used_parameters=set();effects=[]"),
    ("stack.append(dict(type='java/lang/Object',expression=dict(invoke_constant=constant,receiver=receiver['expression'],arguments=[a['expression']for a in args])))",
     "effect=dict(invoke_constant=constant,receiver=receiver['expression'],arguments=[a['expression']for a in args]);effects.append(effect)\n            if member['descriptor'].endswith(')Ljava/lang/Object;'):\n                stack.append(dict(type='java/lang/Object',expression=effect))"),
    ("elif opcode==176:\n            result=pop()['expression'];require(not stack and position==len(program)-1,'One complete terminal Object return required')",
     "elif opcode==177:\n            require(not stack and position==len(program)-1,'One complete terminal void return with no discarded value required');result=dict(void_effects=effects)"),
    ("require(result is not None and fields and sites,'Reference field-backed LF and explicit signature CP domains required')",
     "require(result is not None and effects and fields and sites and any(row['member']['descriptor'].endswith(')V')for row in sites.values()),'Reference-backed void LF and an actual void invocation required')"),
]
entry_shape, DATAFLOW_SOURCE_INVERSE = H.project(BASE.BASE.entry_shape, changes, dict(object_parameters=object_parameters))


def qualify(sources, parent, capture):
    original = types.FunctionType(R.qualify.__code__, dict(R.__dict__, entry_shape=entry_shape,
        SCHEMA=SCHEMA, __file__=__file__), R.qualify.__name__)
    proof = original(sources, parent, capture)
    proof.update(entry_result_is_void=True, synthetic_reference_result=False,
        ordered_call_expressions_preserved=True, signature_domains=len(proof['entry_shape']['invoke_sites']),
        dataflow_Source_inverse=DATAFLOW_SOURCE_INVERSE)
    proof['inputs'] += [A.artifact(m.__file__) for m in (BASE, BASE.BASE, R, P, H, P.MIX)]
    for ref in proof['inputs']:
        A.checked(ref)
    return proof


_reserve, RESERVATION_SOURCE_INVERSE = H.project(L.reserve, [], dict(qualify=qualify,
    PROFILE=PROFILE, M=types.SimpleNamespace(occupancy=mixed_occupancy)))


def reserve(sources, parent, previous, capture, definition_source, context, *, capacity=8):
    old = N.read(previous)
    result = _reserve(sources, parent, previous, capture, definition_source, context, capacity=capacity)
    for slot in result['slots']:
        slot['void_reference_dataflow_source'] = slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['void_reference_dataflow_source'] = result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Complete original void reference LF after the whole mixed ledger', named_additions=[],
        new_named_classes=0, new_named_methods=0, new_named_fields=0, reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result.get('all_named_additions', []) == old.get('all_named_additions', []), 'All prior named identities remain exact')
    mixed_occupancy(result)
    return result
