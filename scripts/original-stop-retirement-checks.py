"""Validate fulfilled constructor and ordinary diagnostics before pair assembly.

The caller supplies exports from a separately verified original-Code object.
A constructor may never have had a diagnostic. Only symbols actually present in
the corresponding parent bank can be removed. Rebuild the full candidate and
check the inverse before qualifying the exact procedure delta for assembly.
"""
import hashlib
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'stop_check_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CTOR = _load('original-constructor-pending-retirement-source')
ORDINARY = _load('original-diagnostic-retirement-source')
CTOR_BANK = 'original-constructor-pending-stops'
ORDINARY_BANK = 'remaining-original-diagnostics'


def linked_banks(build_ref, pe, *, read):
    """Locate both diagnostic objects in this image, including unchanged ones."""
    build = read(build_ref)
    if not (build['verified'] and pe['verified'] and pe['complete_named_relocation_closure']
            and pe['actual_build'] == build_ref and pe['EXE'] == build['EXE']
            and pe['linked_object_count'] == len(build['objects'])):
        raise ValueError('Expected the verified PE for this build')
    roles = {CTOR_BANK, ORDINARY_BANK}
    banks = {}
    for ref in pe['records']:
        role = Path(ref['path']).stem
        if role not in roles:
            continue
        record = read(ref)
        obj = record['object']
        material = record['materialization']
        if not (role not in banks and record['verified'] and record['EXE'] == build['EXE']
                and material['verified'] and material['role'] == role
                and material['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
                and build['objects'].count(obj) == 1):
            raise ValueError('Missing or conflicting materialized diagnostic bank')
        banks[role] = obj
    if banks.keys() != roles:
        raise ValueError('Both diagnostic banks are required')
    for unit in build['changed_units']:
        if unit['role'] in roles and banks[unit['role']] != unit['object']:
            raise ValueError('Replaced diagnostic bank differs from the linked object')
    paths = {obj['path'].casefold() for obj in banks.values()}
    if len(paths) != len(roles) or sum(o['path'].casefold() in paths for o in build['objects']) != len(roles):
        raise ValueError('Diagnostic bank paths must be unique')
    return {obj['path']: role for role, obj in banks.items()}


def _digest(text):
    return hashlib.sha256(text.encode('utf8')).hexdigest()


def qualify(role, before, after, proof, code_exports, *, parent_model=None, remaining_rows=None):
    """Replay a nonempty removal against the original bank and the new Code exports."""
    exports = set(code_exports)
    if not exports or len(exports) != len(code_exports):
        raise ValueError('Unique original Code exports required')
    if role == CTOR_BANK:
        if parent_model is None or remaining_rows is None:
            raise ValueError('Both constructor inventories required')
        rows = parent_model['rows']
        removed = [row['symbol'] for row in rows if row['symbol'] in exports]
        if remaining_rows != [row for row in rows if row['symbol'] not in exports]:
            raise ValueError('Retained constructor rows differ')
        writer = CTOR
        candidate, replay = writer.retire(before, parent_model, removed)
    elif role == ORDINARY_BANK:
        removed = sorted(exports.intersection(m[1] for m in ORDINARY.STUB.finditer(before)))
        writer = ORDINARY
        candidate, replay = writer.retire(before, removed, factories=set(), allowed_missing=set())
    else:
        raise ValueError('Unknown diagnostic bank')
    if not removed or candidate != after or proof != replay or writer.restore(after, replay) != before:
        raise ValueError('Complete source retirement replay and inverse required')
    return dict(role=role, removed=sorted(removed), before=_digest(before), after=_digest(after))


def verify_procedures(check, role, before, after, previous, current):
    """Bind the actual assembler inputs and require the exact set of deleted PROCs."""
    if (role not in (CTOR_BANK, ORDINARY_BANK) or check['role'] != role or
            check['before'] != _digest(before) or check['after'] != _digest(after)):
        raise ValueError('Retirement does not cover these assembly inputs')
    removed = set(check['removed'])
    if (not removed or previous.keys() - current.keys() != removed or
            any(previous.get(name) != body for name, body in current.items())):
        raise ValueError('Only qualified diagnostic procedures may disappear')
    return removed
