"""Validate an observed static LambdaForm returning a managed Object reference."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location('static_reference_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('derived-lambdaform-static-key-source')
R = load('lookup-hidden-request-source')
V, H, L, C, N, F = BASE.V, BASE.H, BASE.L, BASE.C, BASE.N, BASE.F
A, require = L.A, BASE.require
OBJECT = 'Ljava/lang/Object;'
PROFILE = 'lambdaform-dmh-static-reference'
SCHEMA = 'source_bound_LambdaForm_static_reference_entry_v1'


def entry_parameters(descriptor):
    parameters, result = C.P.signature(descriptor)
    require(result == OBJECT and 1 <= len(parameters) <= 32 and parameters[0] == OBJECT
            and all(t in (OBJECT, 'I', 'J', 'F', 'D') for t in parameters),
            'An Object MethodHandle and the original typed arguments and Object return are required')
    return parameters


def entry_arity(descriptor):
    return len(entry_parameters(descriptor))


_shape, ENTRY_SOURCE_INVERSE = H.project(BASE.entry_shape, [
    ('==[192,184,172]', '==[192,184,176]'),
    ('control cast and int return required', 'control cast and reference return required'),
    ("+'Ljava/lang/invoke/MemberName;)I'", "+'Ljava/lang/invoke/MemberName;)Ljava/lang/Object;'")],
    dict(entry_parameters=entry_parameters))


def entry_shape(descriptor, program):
    shape = _shape(descriptor, program)
    return dict(shape, result_descriptor=OBJECT, result_JVM_slots=1,
                result_operand_values=1, result_is_GC_reference=True)


_qualify, QUALIFIER_SOURCE_INVERSE = H.project(V.qualify,
    [(row['before'], row['after']) for row in BASE.QUALIFIER_SOURCE_INVERSE['edits']],
    dict(entry_shape=entry_shape, PROFILE=PROFILE, SCHEMA=SCHEMA))


def checked_code(raw):
    require(len(raw.methods) == 2 and [m['name'] for m in raw.methods] == ['invokeStatic', '<clinit>'],
            'Original static method and ClassData initializer required')
    entry, init = [raw.code(m) for m in raw.methods]
    require(entry and init and not entry['handlers'] and not init['handlers'] and init['max_stack'] >= 1,
            'Complete straight-line entry and ClassData initializer required')
    program = list(C.I.stream(entry['bytes']))
    descriptor = raw.methods[0]['descriptor']
    shape = entry_shape(descriptor, program)
    # The MethodHandle parameter is replaced by a single MemberName control.
    # Category-2 parameters retain both JVM slots.
    required_stack = shape['member_local']
    require(program[-1]['next'] == len(entry['bytes']) and entry['max_stack'] >= required_stack and
            entry['max_locals'] >= shape['member_local'] + 1,
            'Complete original Code, typed stack and saved MemberName local required')
    return dict(shape, required_max_stack=required_stack, required_max_locals=shape['member_local'] + 1)


def qualify(sources, parent, capture):
    io = SimpleNamespace(read=N.read, checked=N.checked, artifact=A.artifact)
    observed, inputs = R.verify_record(io, parent, capture)
    proof = _qualify(sources, observed, capture)
    proof.pop('int_result_is_GC_reference')
    shape = checked_code(C.I.Source(N.checked(proof['class_file']).read_bytes()))
    inputs += [A.artifact(m.__file__) for m in (BASE, V, H, L, C, N, F, C.I, A)]
    inputs.append(A.artifact(__file__))
    return dict(proof, target_build=parent, entry_shape=shape, result_descriptor=OBJECT,
                result_is_GC_reference=True, inputs=inputs, compiled=False, linked=False)
