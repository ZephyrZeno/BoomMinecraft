"""Verify Object/int linkToSpecial arguments with an exact double result."""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('special_double_' + name,
                                                  Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('method-handle-link-special-source')
H = load('normal-lambda-initializer-source')
SCHEMA = 'source_bound_link_special_double_signature_v1'
HANDLER, require = S.HANDLER, S.require
DOUBLE_ONLY = ("(ids['Object'], ids['I'], ids['V'])", "(ids['D'],)")


# Retain the complete kind-3 packet, digest, epoch and receiver checks.
_validate, VALIDATOR_SOURCE_INVERSE = H.project(S.validate_model, [
    DOUBLE_ONLY,
    ('Exact Object/int receiver/user and Object/int/void return signature required',
     'Exact Object receiver, Object/int arguments and double result required')],
    dict(SCHEMA=SCHEMA))


def validate_model(model):
    ids = model['canonical_type_ids']
    require(set(ids) == {'Object', 'I', 'D', 'V', 'MemberName'}
            and type(model['type_capacity']) is int
            and all(type(i) is int and 0 <= i < model['type_capacity'] for i in ids.values())
            and len(set(ids.values())) == len(ids), 'Distinct canonical Special types required')
    raw = _validate(model)
    users = ''.join('I' if i == ids['I'] else 'Ljava/lang/Object;'
                    for i in model['user_parameter_type_IDs'])
    require(model['descriptor'] == '(' + users + 'Ljava/lang/invoke/MemberName;)D',
            'Original special descriptor must match the full key')
    return raw


_project, PROJECTOR_SOURCE_INVERSE = H.project(S.project_site, [
    DOUBLE_ONLY,
    ("('Object', 'I', 'V', 'MemberName')", "('Object', 'I', 'D', 'V', 'MemberName')"),
    ('Special seam supports exact Object/int user slots to Object, int or void',
     'Expected Object/int user slots and an exact double result')],
    dict(SCHEMA=SCHEMA, validate_model=validate_model))


def project_site(caller, raw_class, method_handle, raw_handle, constant, opcode,
                 selected_methods, bspc, sorts, **kwargs):
    model = _project(caller, raw_class, method_handle, raw_handle, constant, opcode,
                     selected_methods, bspc, sorts, **kwargs)
    require(len(sorts) == model['type_capacity'] and sorts[model['full_return_type_ID']] == 9,
            'Original double sort required')
    return model
