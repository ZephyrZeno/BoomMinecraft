"""ClassData support for original void field Code; no signature adaptation."""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('ordinary_void_support_contract', 'derived-lambdaform-ordinary-field-void-source.py')
BASE = load('ordinary_void_support_previous', 'derived-lambdaform-ordinary-field-support-source.py')
B, L, H = BASE.B, BASE.L, BASE.H
require = F.require


def entry_descriptor(descriptor):
    parameters, result = F.descriptor_types(descriptor)
    require(parameters and len(parameters) <= 31 and all(p == 'Ljava/lang/Object;' for p in parameters) and result == 'V',
            'Original bounded all-Object entry and void result required')
    return [4591] * len(parameters)


changes = [(r['before'], r['after']) for r in BASE.VALIDATOR_SOURCE_INVERSE['edits']]
changes.append(("_mh_mixed_descriptor(invoke['descriptor'])", "entry_descriptor(invoke['descriptor'])"))
_validate, VALIDATOR_SOURCE_INVERSE = H.project(B._validated_slots, changes, dict(entry_descriptor=entry_descriptor))
_base_validate = types.FunctionType(BASE.validate.__code__, dict(BASE.__dict__, F=F, _validate=_validate), BASE.validate.__name__)


def validate(sources, namespace, carrier, definition_source):
    proof = F.N.read(definition_source)
    require(proof['entry_result_is_void'] and not proof['synthetic_reference_result'], 'Source-qualified real void entry required')
    for slot in carrier['slots']:
        entry_descriptor(slot['methods'][0]['descriptor'])
        require(slot['methods'][0]['reference_maps'][-1]['operand_values'] == [], 'Void return has no operand GC roots')
    return _base_validate(sources, namespace, carrier, definition_source)


_assembly, INITIALIZER_SOURCE_INVERSE = H.project(L.assembly, [], dict(F=F, validate=validate,
    VALIDATOR_INVERSE=VALIDATOR_SOURCE_INVERSE))


def assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol):
    result = _assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol)
    result.pop('int_result_is_GC_reference')
    result.update(validator_source=F.A.artifact(__file__), entry_result_is_void=True,
                  reference_result_is_GC_reference=False, synthetic_reference_result=False,
                  complete_void_side_effect_preserved=True, initializer_adapter_Source=INITIALIZER_SOURCE_INVERSE)
    return result
