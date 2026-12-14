"""Rebase both retained MethodHandle.linkToStatic tables on type growth."""
import copy
import hashlib
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'retained_static_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REVIEW = _load('lookup-hidden-signature-review-source')
LONG = _load('method-handle-link-static-long-source')
REBASE = REVIEW.REBASE
KINDS = ('static_long_signatures', 'static_reference_signatures')
require = REBASE.require


def project(kind, carrier, assembly, old, old_sorts, new, new_sorts, canonicalize):
    """Validate the old keys, replay the ABI and keep the publisher's carrier untouched."""
    require(kind in KINDS, 'Unknown static signature carrier')
    api = LONG if kind == KINDS[0] else REVIEW.K
    output = copy.deepcopy(carrier)
    sites = [s for slot in output['slots'] for s in slot['call_sites']]
    keys = {site['key_symbol']: api.validate_model(site['key_model']) for site in sites}
    require(sites and len(keys) == len(sites), 'Unique key per retained static call site required')
    text, inverse = REBASE.project(assembly, keys, old, old_sorts, new, new_sorts, canonicalize=canonicalize)
    blocks = REBASE._blocks(text)
    for site in sites:
        symbol = site['key_symbol']
        raw = blocks[symbol][0]
        before = site['key_model']
        require(before['type_capacity'] == old['type_capacity'], 'Stale static type capacity')
        after = dict(before, type_capacity=new['type_capacity'], canonical_BSGN_hex=raw.hex(),
                     canonical_BSGN_SHA256=hashlib.sha256(raw).hexdigest())
        require(api.validate_model(after) == raw, 'Rebuilt static signature differs')
        if kind == KINDS[1]:
            REVIEW.final_key(before, after, new)
        site['key_model'] = after
    return text, output, inverse


def verify_selection(proofs, namespace, units, objects):
    """A previous implementation with a stale embedded capacity cannot be retained."""
    require(set(proofs) == set(KINDS), 'Both static signature families required')
    selected = []
    for kind in KINDS:
        proof = proofs[kind]
        require(proof['verified'] is True and proof['namespace'] == namespace and len(proof['units']) == 1,
                'Current single-owner signature proof required')
        plan = proof['units'][0]
        matches = [u for u in units if u['role'] == plan['role']]
        require(len(matches) == 1 and plan['role'] not in selected, 'Distinct unique static owner required')
        unit = matches[0]
        require(unit['complete_COFF_equal'] is True and unit['previous'] == plan['replaced_object'] and
                unit['assembly']['digest'] == plan['assembly']['digest'] and
                objects.count(unit['object']) == 1 and unit['previous'] not in objects,
                'Both final signature objects must replace their original owners')
        selected.append(plan['role'])
    return selected
