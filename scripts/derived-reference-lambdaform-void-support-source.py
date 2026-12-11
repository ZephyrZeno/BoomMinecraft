"""Validate Object/void invokeBasic CPs independently without adapting Code."""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('void_reference_support_contract', 'derived-reference-lambdaform-void-source.py')
BASE = load('void_reference_support_previous', 'derived-reference-lambdaform-multidomain-support-source.py')
B, L, H, require = BASE.B, BASE.L, BASE.H, F.require


def argument_types(descriptor, *, allow_zero_user=False):
    return [4591] * F.object_parameters(descriptor)


_validated, VALIDATOR_SOURCE_INVERSE = H.project(B._validated_slots, [
    ("(dmh or delegate) and site['invocation_descriptor'].endswith(')V')",
     "(dmh or delegate or static_entry) and site['invocation_descriptor'].endswith(')V')"),
], dict(_mh_mixed_descriptor=argument_types))
validate_sites, SITE_SOURCE_INVERSE = H.project(BASE.validate_sites, [
    ("len(expected)>1", "len(expected)>=1"),
    ("return_type_id=4591", "return_type_id=109944 if original['invocation_descriptor'].endswith(')V') else 4591"),
], dict(F=F))
_base_validate = types.FunctionType(BASE.validate.__code__, dict(BASE.__dict__, F=F,
    validate_sites=validate_sites, B=types.SimpleNamespace(_validated_slots=_validated)), BASE.validate.__name__)


def validate(sources, namespace, carrier, definition_source):
    proof = F.N.read(definition_source)
    require(proof['entry_result_is_void'] and not proof['synthetic_reference_result'], 'Source-qualified real void entry required')
    for slot in carrier['slots']:
        require(slot['methods'][0]['descriptor'].endswith(')V') and
                slot['methods'][0]['reference_maps'][-1]['operand_values'] == [], 'Void entry returns no GC operand')
    return _base_validate(sources, namespace, carrier, definition_source)


_assembly, INITIALIZER_SOURCE_INVERSE = H.project(L.assembly, [], dict(F=F, validate=validate,
    VALIDATOR_INVERSE=VALIDATOR_SOURCE_INVERSE))


def assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol):
    result = _assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol)
    for key in ('no_polymorphic_call_sites', 'int_result_is_GC_reference', 'validator_Source_inverse'):
        result.pop(key)
    proof = F.N.read(definition_source)
    result.update(validator_source=F.A.artifact(__file__), maintained_validator_source=F.A.artifact(B.__file__),
        initializer_adapter_Source=INITIALIZER_SOURCE_INVERSE, call_site_Source_inverse=SITE_SOURCE_INVERSE,
        validator_Source_inverse=VALIDATOR_SOURCE_INVERSE, mode2_reference_calls_per_entry=len(proof['entry_shape']['invoke_PCs']),
        reference_signature_domains=proof['signature_domains'], entry_result_is_void=True,
        reference_result_is_GC_reference=False, synthetic_reference_result=False, ordered_call_expressions_preserved=True)
    return result
