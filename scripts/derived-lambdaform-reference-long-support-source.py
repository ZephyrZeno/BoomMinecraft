"""Bind exact Object/int/long call vectors to retained ASM services."""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('reference_long_support_contract', 'derived-lambdaform-reference-long-source.py')
BASE = load('reference_long_support_retained', 'derived-lambdaform-bound-typed-support-source.py')
B, L, H, require = BASE.B, BASE.L, BASE.H, F.require
TYPE_IDS = dict(Object=4591, I=109940, J=109941, V=109944)
LONG_ID = TYPE_IDS['J']


def check_current_types(assembly, type_capacity):
    result = BASE.check_current_types(assembly, type_capacity)
    require({key: result['canonical_type_ids'][key] for key in TYPE_IDS} == TYPE_IDS,
            'Maintained long support identities must match the complete current BSPC')
    return dict(result, exact_long_sort=7, long_arguments_are_GC_references=False,
                long_results_are_GC_references=False)


def argument_types(descriptor, *, allow_zero_user=False):
    parameters, _ = F.signature(descriptor, allow_zero_user=allow_zero_user)
    return [TYPE_IDS['Object' if parameter == F.OBJECT else parameter]
            for parameter in parameters]


def return_type_id(descriptor):
    _, result = F.signature(descriptor, allow_zero_user=True)
    return TYPE_IDS['Object' if result == F.OBJECT else result]


_old_return = ("expected_return = 109940 if special and site['invocation_descriptor'].endswith(')I') "
               "else 109944 if (dmh or delegate) and site['invocation_descriptor'].endswith(')V') else 4591")
_validated, VALIDATOR_SOURCE_INVERSE = H.project(B._validated_slots, [
    (_old_return, "expected_return = return_type_id(site['invocation_descriptor']) if static_entry else (" +
     _old_return.split(' = ', 1)[1] + ')'),
], dict(_mh_mixed_descriptor=argument_types, return_type_id=return_type_id))
validate_sites = types.FunctionType(BASE.validate_sites.__code__, dict(
    BASE.validate_sites.__globals__, F=F, argument_types=argument_types,
    return_type_id=return_type_id), BASE.validate_sites.__name__)
_validate = types.FunctionType(BASE._validate.__code__, dict(
    BASE._validate.__globals__, F=F, validate_sites=validate_sites,
    B=types.SimpleNamespace(_validated_slots=_validated)), BASE._validate.__name__)


def validate(sources, namespace, carrier, definition_source):
    return _validate(sources, namespace, carrier, definition_source)


_assembly, INITIALIZER_SOURCE_INVERSE = H.project(L.assembly, [], dict(
    F=F, validate=validate, VALIDATOR_INVERSE=VALIDATOR_SOURCE_INVERSE))


def assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol):
    result = _assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol)
    for key in ('no_polymorphic_call_sites', 'int_result_is_GC_reference', 'validator_Source_inverse'):
        result.pop(key)
    proof = F.N.read(definition_source)
    result.update(validator_source=F.A.artifact(__file__),
                  maintained_validator_source=F.A.artifact(B.__file__),
                  initializer_adapter_Source=INITIALIZER_SOURCE_INVERSE,
                  validator_Source_inverse=VALIDATOR_SOURCE_INVERSE,
                  call_site_Source_inverse=BASE.SITE_SOURCE_INVERSE,
                  entry_result_descriptor=proof['entry_result_descriptor'],
                  primitive_arguments_are_GC_references=False,
                  reference_result_is_GC_reference=proof['entry_result_descriptor'] == F.OBJECT,
                  synthetic_reference_result=False, ordered_call_expressions_preserved=True,
                  category2_local_and_logical_operand_maps_checked=True,
                  shared_typed_support_source=F.A.artifact(BASE.__file__))
    return result
