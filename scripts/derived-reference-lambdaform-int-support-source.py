"""Bind exact int-return invokeBasic domains to the retained ASM services.

No Java body is replaced. Object intermediates remain roots; I results do not.
Canonical IDs are the fixed original-image identities used by the maintained
support source. The preparer checks them against the current complete BSPC.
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


F = load('int_reference_support_contract', 'derived-reference-lambdaform-int-source.py')
BASE = load('int_reference_support_previous', 'derived-reference-lambdaform-multidomain-support-source.py')
B, L, H, require = BASE.B, BASE.L, BASE.H, F.require
TYPE_IDS = dict(Object=4591, I=109940, V=109944)


def check_current_types(assembly, type_capacity):
    """Check the complete retained BSPC table, not a guessed integer ID."""
    match = re.fullmatch(
        r'option casemap:none\n.const\nALIGN 8\nPUBLIC boom_mhn_basic_signature_pool\n'
        r'boom_mhn_basic_signature_pool DWORD 043505342h,1,128,(\d+)\n'
        r' QWORD 0([0-9a-f]+)h,0([0-9a-f]+)h\n'
        r' QWORD OFFSET boom_mhn_basic_signature_type_sorts\n'
        r' DWORD ([0-9,]+)\n QWORD 0,0,0,0\n'
        r'boom_mhn_basic_signature_type_sorts LABEL BYTE\n'
        r'((?: BYTE [0-9,]+\n)+)END\n', assembly)
    require(match is not None, 'Complete canonical BSPC Source required')
    words = list(map(int, match[4].split(',')))
    require(int(match[1]) == type_capacity and len(words) == 14 and words[:2] == [type_capacity, 255],
            'Current BSPC capacity and complete canonical identities required')
    ids = dict(zip(['Object', 'MemberName', 'NativeEntryPoint', *'ZBCSIJFDV'], words[2:]))
    sorts = bytes(int(value) for line in match[5].splitlines() for value in line.strip()[5:].split(','))
    require(len(sorts) == type_capacity and len(set(ids.values())) == len(ids) and
            all(0 <= value < type_capacity for value in ids.values()), 'Complete distinct canonical sort table required')
    require(all(sorts[ids[key]] == 1 for key in ('Object', 'MemberName', 'NativeEntryPoint')) and
            all(sorts[ids[key]] == index + 2 for index, key in enumerate('ZBCSIJFDV')),
            'Canonical primitive/reference sorts differ')
    primitives = [ids[key] for key in 'ZBCSIJFDV']
    require(all(value in (0, 1) or 2 <= value <= 10 and index == primitives[value - 2]
                for index, value in enumerate(sorts)), 'Primitive sort alias in current BSPC')
    require({key: ids[key] for key in TYPE_IDS} == TYPE_IDS,
            'Fixed maintained support IDs differ from current original-image canonical types')
    return dict(canonical_type_ids=ids, type_capacity=type_capacity,
                source_epoch=int(match[2], 16), namespace_token=int(match[3], 16),
                exact_int_sort=sorts[ids['I']], int_result_is_GC_reference=False)


def argument_types(descriptor, *, allow_zero_user=False):
    return [TYPE_IDS['Object']] * F.object_parameters(descriptor, allow_zero_user=allow_zero_user)


def return_type_id(descriptor):
    F.object_parameters(descriptor, allow_zero_user=True)
    return TYPE_IDS['I'] if descriptor.endswith(')I') else TYPE_IDS['Object']


_validated, VALIDATOR_SOURCE_INVERSE = H.project(B._validated_slots, [
    ("109940 if special and site['invocation_descriptor'].endswith(')I')",
     "109940 if (special or static_entry) and site['invocation_descriptor'].endswith(')I')"),
], dict(_mh_mixed_descriptor=argument_types))
validate_sites, SITE_SOURCE_INVERSE = H.project(BASE.validate_sites, [
    ('len(expected)>1', 'len(expected)>=1'),
    ("F.object_parameters(original['invocation_descriptor'])",
     "F.object_parameters(original['invocation_descriptor'],allow_zero_user=True)"),
    ('return_type_id=4591', "return_type_id=return_type_id(original['invocation_descriptor'])"),
], dict(F=F, return_type_id=return_type_id))
_base_validate = types.FunctionType(BASE.validate.__code__, dict(BASE.__dict__, F=F,
    validate_sites=validate_sites, B=types.SimpleNamespace(_validated_slots=_validated)), BASE.validate.__name__)


def validate(sources, namespace, carrier, definition_source):
    proof = F.N.read(definition_source)
    require(proof['entry_result_descriptor'] == 'I' and not proof['int_result_is_GC_reference'] and
            not proof['synthetic_reference_result'], 'Source-qualified actual int result required')
    for slot in carrier['slots']:
        require(slot['methods'][0]['descriptor'].endswith(')I') and
                slot['methods'][0]['reference_maps'][-1]['operand_values'] == [],
                'Primitive return must not be an operand GC reference')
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
                  validator_Source_inverse=VALIDATOR_SOURCE_INVERSE,
                  mode2_reference_calls_per_entry=len(proof['entry_shape']['invoke_PCs']),
                  reference_signature_domains=proof['signature_domains'], entry_result_descriptor='I',
                  int_result_is_GC_reference=False, reference_result_is_GC_reference=False,
                  synthetic_reference_result=False, ordered_call_expressions_preserved=True)
    return result
