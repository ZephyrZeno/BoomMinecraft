"""Qualify original DMH static long-result Code without widening int rules.

This source contract does not publish a hidden Class or admit a runtime image.
Full kind2 keys, compiler bindings and whole-image admission remain separate.
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('static_long_retained_int_source', 'derived-lambdaform-static-key-source.py')
V, H, L, C, N, F = BASE.V, BASE.H, BASE.L, BASE.C, BASE.N, BASE.F
A, require = L.A, BASE.require
PROFILE = 'lambdaform-dmh-static-long'
SCHEMA = 'source_bound_LambdaForm_static_long_entry_v1'
OBJECT = 'Ljava/lang/Object;'


def entry_parameters(descriptor):
    parameters, result = C.P.signature(descriptor)
    require(result == 'J' and 1 <= len(parameters) <= 32 and
            parameters[0] == OBJECT and
            all(value in (OBJECT, 'I', 'J', 'F', 'D') for value in parameters),
            'Static long entry requires its Object MethodHandle, exact typed parameters and J result')
    return parameters


def entry_arity(descriptor):
    return len(entry_parameters(descriptor))


entry_shape, ENTRY_SOURCE_INVERSE = H.project(BASE.entry_shape, [
    ('==[192,184,172]', '==[192,184,173]'),
    ('control cast and int return required', 'control cast and long return required'),
    ("+'Ljava/lang/invoke/MemberName;)I'", "+'Ljava/lang/invoke/MemberName;)J'")],
    dict(entry_parameters=entry_parameters))

_qualify, QUALIFIER_SOURCE_INVERSE = H.project(V.qualify,
    [(row['before'], row['after']) for row in BASE.QUALIFIER_SOURCE_INVERSE['edits']],
    dict(entry_shape=entry_shape, PROFILE=PROFILE, SCHEMA=SCHEMA))


def checked_code(raw):
    """Validate JVM slot capacities, contiguous Code and the category2 result."""
    require(len(raw.methods) == 2, 'Complete static entry and initializer pair required')
    parameters = entry_parameters(raw.methods[0]['descriptor'])
    entry = raw.code(raw.methods[0])
    initializer = raw.code(raw.methods[1])
    require(entry is not None and initializer is not None and
            not entry['handlers'] and not initializer['handlers'],
            'Straight-line static long entry and initializer without handlers required')
    program = list(C.I.stream(entry['bytes']))
    shape = entry_shape(raw.methods[0]['descriptor'], program)
    require(program[-1]['next'] == len(entry['bytes']), 'Complete original static long Code required')
    required_stack = max(2, 1 + sum(2 if kind in ('J', 'D') else 1
                                  for kind in parameters[1:]))
    require(entry['max_locals'] >= shape['member_local'] + 1 and
            entry['max_stack'] >= required_stack,
            'Complete category2 long result, argument stack and saved MemberName local required')
    require(initializer['max_stack'] >= 1, 'Original ClassData initializer stack required')
    return dict(shape, result_descriptor='J', result_JVM_slots=2,
                result_operand_values=1, result_is_GC_reference=False,
                required_max_stack=required_stack,
                required_max_locals=shape['member_local'] + 1)


def qualify(sources, parent, capture):
    request = N.read(capture)
    observation_ref = request['actual_observation']
    observation = N.read(observation_ref)
    receipt_ref = request['actual_observation_proof']
    receipt = N.read(receipt_ref)
    require(receipt['verified'] and receipt['actual_build'] == parent and
            receipt['result'] == observation_ref,
            'Actual parent and original observation receipt required')
    for name in ('classfile', 'name', 'offset', 'length', 'definition_flags',
                 'initialize', 'lookup_class', 'class_data', 'loader_argument',
                 'protection_domain'):
        require(request[name] == observation[name],
                'Static long request differs from its original observation: ' + name)
    proof = _qualify(sources, parent, capture)
    raw = C.I.Source(N.checked(request['classfile']).read_bytes())
    shape = checked_code(raw)
    proof.pop('int_result_is_GC_reference')
    inputs = [parent, capture, observation_ref, receipt_ref, receipt['execution'],
              request['classfile']]
    for module in (BASE, V, H, L, C, N, F):
        ref = A.artifact(module.__file__)
        if ref not in inputs:
            inputs.append(ref)
    inputs.append(A.artifact(__file__))
    for ref in inputs:
        A.checked(ref)
    proof.update(entry_shape=shape, result_descriptor='J',
                 long_result_is_GC_reference=False, inputs=inputs,
                 original_observation_preserved=True,
                 compiled=False, linked=False, full_game_ready=False)
    return proof
