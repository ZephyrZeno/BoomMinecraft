"""Verify linkToSpecial signatures for 64-bit primitive arguments and results."""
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
LONG_SCHEMA = 'source_bound_link_special_long_signature_v1'
HANDLER, require = S.HANDLER, S.require
DOUBLE_TYPES = [
    ("(ids['Object'], ids['I']) for i in user", "(ids['Object'], ids['I'], ids['D']) for i in user"),
    ("(ids['Object'], ids['I'], ids['V'])", "(ids['Object'], ids['I'], ids['V'], ids['D'])"),
]


# Retain the complete kind-3 packet, digest, epoch and receiver checks.
_validate, VALIDATOR_SOURCE_INVERSE = H.project(S.validate_model, DOUBLE_TYPES + [
    # BSGN records the raw argument count and the JVM slot count separately.
    ('3,len(full),len(full),', "3,len(full),len(full)+full.count(ids['D']),"),
    ('Exact Object/int receiver/user and Object/int/void return signature required',
     'Exact Object receiver, Object/int/double arguments and Object/int/void/double result required')],
    dict(SCHEMA=SCHEMA))


def _validate_double(model):
    ids = model['canonical_type_ids']
    require(set(ids) == {'Object', 'I', 'D', 'V', 'MemberName'}
            and type(model['type_capacity']) is int
            and all(type(i) is int and 0 <= i < model['type_capacity'] for i in ids.values())
            and len(set(ids.values())) == len(ids), 'Distinct canonical Special types required')
    raw = _validate(model)
    descriptors = {ids['Object']: 'Ljava/lang/Object;', ids['I']: 'I', ids['D']: 'D', ids['V']: 'V'}
    parameters = model['user_parameter_type_IDs']
    result = descriptors[model['full_return_type_ID']]
    require(ids['D'] in parameters or result == 'D', 'Double argument or result required')
    users = ''.join(descriptors[i] for i in parameters)
    require(model['descriptor'] == '(' + users + 'Ljava/lang/invoke/MemberName;)' + result,
            'Original special descriptor must match the full key')
    return raw


_project, PROJECTOR_SOURCE_INVERSE = H.project(S.project_site, DOUBLE_TYPES + [
    ("('Object', 'I', 'V', 'MemberName')", "('Object', 'I', 'D', 'V', 'MemberName')"),
    ('Special seam supports exact Object/int user slots to Object, int or void',
     'Expected Object/int/double user slots with original return type')],
    dict(SCHEMA=SCHEMA, validate_model=_validate_double))


def project_site(caller, raw_class, method_handle, raw_handle, constant, opcode,
                 selected_methods, bspc, sorts, **kwargs):
    model = _project(caller, raw_class, method_handle, raw_handle, constant, opcode,
                     selected_methods, bspc, sorts, **kwargs)
    require(len(sorts) == model['type_capacity'] and sorts[model['canonical_type_ids']['D']] == 9,
            'Original double sort required')
    return model


# Keep the original double schema stable when old keys are rebased. New keys
# containing a long can also carry doubles, with distinct JVM basic types.
LONG_TYPES = [
    ("(ids['Object'], ids['I']) for i in user", "(ids['Object'], ids['I'], ids['J'], ids['D']) for i in user"),
    ("(ids['Object'], ids['I'], ids['V'])", "(ids['Object'], ids['I'], ids['J'], ids['D'], ids['V'])"),
]
_validate_long, LONG_VALIDATOR_SOURCE_INVERSE = H.project(S.validate_model, LONG_TYPES + [
    ('3,len(full),len(full),', "3,len(full),len(full)+full.count(ids['J'])+full.count(ids['D']),"),
    ('Exact Object/int receiver/user and Object/int/void return signature required',
     'Expected an Object receiver and exact Object/int/long/double parameters or return')],
    dict(SCHEMA=LONG_SCHEMA))


def validate_model(model):
    """Check the original descriptor and the complete serialized kind-3 key."""
    if model.get('schema') != LONG_SCHEMA:
        return _validate_double(model)
    ids = model['canonical_type_ids']
    require(set(ids) == {'Object', 'I', 'J', 'D', 'V', 'MemberName'}
            and type(model['type_capacity']) is int
            and all(type(i) is int and 0 <= i < model['type_capacity'] for i in ids.values())
            and len(set(ids.values())) == len(ids), 'Distinct canonical Special types required')
    raw = _validate_long(model)
    user = model['user_parameter_type_IDs']
    result = model['full_return_type_ID']
    require(ids['J'] in user or result == ids['J'], 'Missing long argument or result')
    descriptors = {ids['Object']: 'Ljava/lang/Object;', **{ids[d]: d for d in 'IJDV'}}
    users = ''.join(descriptors[i] for i in user)
    require(model['descriptor'] == '(' + users + 'Ljava/lang/invoke/MemberName;)' + descriptors[result],
            'The signature must preserve every original parameter and the MemberName tail')
    require(model['parameter_slots'] == len(user) + user.count(ids['J']) + user.count(ids['D']) + 1,
            'The Java slot count must include both halves of every 64-bit value')
    return raw


_project_long, LONG_PROJECTOR_SOURCE_INVERSE = H.project(S.project_site, LONG_TYPES + [
    ("('Object', 'I', 'V', 'MemberName')", "('Object', 'I', 'J', 'D', 'V', 'MemberName')"),
    ('Special seam supports exact Object/int user slots to Object, int or void',
     'Expected exact Object/int/long/double user types or return')],
    dict(SCHEMA=LONG_SCHEMA, validate_model=validate_model))


def project_long_site(caller, raw_class, method_handle, raw_handle, constant, opcode,
                      selected_methods, bspc, sorts, **kwargs):
    model = _project_long(caller, raw_class, method_handle, raw_handle, constant, opcode,
                          selected_methods, bspc, sorts, **kwargs)
    ids = model['canonical_type_ids']
    require(len(sorts) == model['type_capacity'] and sorts[ids['J']] == 7 and sorts[ids['D']] == 9,
            'Expected distinct canonical long and double sorts')
    return model
