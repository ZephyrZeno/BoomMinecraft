"""Qualify complete original void field LambdaForms without rewriting Code.

Keep the Object-result rule unchanged. The independent reference/long dataflow
accepts a terminal return only with an empty stack; no synthetic null result,
discarded put operation or invented Java native body is introduced.
"""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('ordinary_void_existing_field', 'derived-lambdaform-ordinary-field-source.py')
P, L, C, N, A, F, H = BASE.P, BASE.L, BASE.C, BASE.N, BASE.A, BASE.F, BASE.H
require, PROFILE, mixed_occupancy = BASE.require, BASE.PROFILE, BASE.mixed_occupancy
SCHEMA = 'source_bound_LambdaForm_ordinary_void_field_dataflow_v1'
descriptor_types = BASE.descriptor_types
entry_shape, DATAFLOW_SOURCE_INVERSE = H.project(BASE.entry_shape, [
    ("result_type == 'Ljava/lang/Object;'", "result_type == 'V'"),
    ("'Original static all-Object entry and Object result required'", "'Original static all-Object entry and void result required'"),
    ("elif opcode == 176:\n            result = pop('Ljava/lang/Object;')['expression']\n            require(not stack and ordinal == len(program) - 1, 'One terminal Object return required')",
     "elif opcode == 177:\n            require(not stack and ordinal == len(program) - 1, 'One terminal void return with an empty stack required')\n            result = dict(void=True)"),
], {})


def qualify(sources, parent, capture):
    original = types.FunctionType(BASE.qualify.__code__, dict(BASE.__dict__, entry_shape=entry_shape,
        SCHEMA=SCHEMA, __file__=__file__), BASE.qualify.__name__)
    proof = original(sources, parent, capture)
    require(any(r['opcode'] == 182 and descriptor_types(r['member']['descriptor'])[1] == 'V'
                for r in proof['method_bindings']), 'An actual ordinary void virtual side effect is required')
    proof.update(entry_result_is_void=True, synthetic_reference_result=False,
                 complete_void_side_effect_preserved=True, dataflow_Source_inverse=DATAFLOW_SOURCE_INVERSE)
    proof['inputs'] += [A.artifact(BASE.__file__), A.artifact(H.__file__)]
    for ref in proof['inputs']:
        A.checked(ref)
    return proof


_reserve, RESERVATION_SOURCE_INVERSE = H.project(L.reserve, [], dict(qualify=qualify, PROFILE=PROFILE,
    M=types.SimpleNamespace(occupancy=mixed_occupancy)))


def reserve(sources, parent, previous, capture, definition_source, context, *, capacity=8):
    old = N.read(previous)
    result = _reserve(sources, parent, previous, capture, definition_source, context, capacity=capacity)
    for slot in result['slots']:
        slot['ordinary_void_field_source'] = slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['ordinary_void_field_source'] = result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Complete original void field LF after the whole mixed ledger', named_additions=[],
                  new_named_classes=0, new_named_methods=0, new_named_fields=0,
                  reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result.get('all_named_additions', []) == old.get('all_named_additions', []), 'Every prior named identity must remain exact')
    mixed_occupancy(result)
    return result
