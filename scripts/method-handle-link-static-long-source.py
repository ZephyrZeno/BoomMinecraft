"""Complete kind2 keys for original static calls with an exact long result.

These readonly keys query existing published records. They do not manufacture
MemberNames, resolved targets or successful cache records.
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('static_long_original_key', 'method-handle-link-static-key-source.py')
S, H, require, symbol, HANDLER = BASE.S, BASE.H, BASE.require, BASE.symbol, BASE.HANDLER
SCHEMA = 'source_bound_link_static_long_signature_v1'


def edits(proof):
    return [(row['before'], row['after']) for row in proof['edits']]


_validated, VALIDATOR_SOURCE_INVERSE = H.project(S.validate_model,
    edits(BASE.VALIDATOR_SOURCE_INVERSE) + [
        ("(ids['Object'], ids['I'], ids['V'])", "(ids['J'],)"),
        ('Exact Object/int receiver/user and Object/int/void return signature required',
         'Exact typed static arguments and a long return signature required')],
    dict(SCHEMA=SCHEMA))


def validate_model(model):
    ids = model['canonical_type_ids']
    require('J' in ids and len({ids[name] for name in ('Object', 'I', 'J', 'V', 'MemberName')}) == 5,
            'Distinct complete reference, int, long, void and MemberName identities required')
    return _validated(model)


_project, PROJECTOR_SOURCE_INVERSE = H.project(S.project_site,
    edits(BASE.PROJECTOR_SOURCE_INVERSE) + [
        ("(ids['Object'], ids['I'], ids['V'])", "(ids['J'],)"),
        ('Static key seam supports exact Object/int/long/float/double user slots to Object, int or void',
         'Static long seam supports exact typed user slots and an exact long result')],
    dict(SCHEMA=SCHEMA, validate_model=validate_model))


def project_site(caller, raw_class, method_handle, raw_handle, constant, opcode,
                 selected_methods, bspc, sorts, **kwargs):
    # This follows the generic original-CP checks and the production canonicalizer.
    # The long result must retain its category2 primitive sort before publication.
    model = _project(caller, raw_class, method_handle, raw_handle, constant, opcode,
                     selected_methods, bspc, sorts, **kwargs)
    ids = bspc['canonical_type_ids']
    require(sorts[ids['J']] == 7 and model['full_return_type_ID'] == ids['J'],
            'Original category2 long return sort required')
    validate_model(model)
    return model


key_assembly, KEY_SOURCE_INVERSE = H.project(S.key_assembly, [], dict(validate_model=validate_model))
wrapper_assembly, WRAPPER_SOURCE_INVERSE = H.project(S.wrapper_assembly, [], dict(validate_model=validate_model))
batch_assembly, BATCH_SOURCE_INVERSE = H.project(S.batch_assembly, [],
    dict(key_assembly=key_assembly, wrapper_assembly=wrapper_assembly))
