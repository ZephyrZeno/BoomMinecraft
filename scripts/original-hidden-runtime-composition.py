"""Join an ordinary method batch with a hidden-class expansion.

The expansion must consume the ordinary method and stack-frame directories.
Check both intermediate owners before flattening the two steps for the linker.
"""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location(
    'original_hidden_selection', Path(__file__).with_name('runtime-component-selection-source.py'))
selection = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selection)
require = selection.require
SHARED = ('mhn-call-target-directory', 'StackTraceElement-original-frame-ROM')


def _index(units):
    result = {}
    for unit in units:
        role = unit['role']
        require(role and role not in result and unit['complete_COFF_equal'] is True,
                'Each role needs one verified object')
        result[role] = unit
    return result


def _select(objects, units):
    plan = selection.compose(objects, units, required_units=units)
    require(not plan['unchanged_roles'], 'A staged output already belongs to its input image')
    return plan


def compose(parent, build, pe, owners, ordinary, expansion, units):
    """Return one ordered object vector, retaining both intermediate identities."""
    require(ordinary['actual_parent'] == expansion['actual_parent'] == parent
            and ordinary['actual_PE'] == pe and ordinary['namespace'] == build['namespace']
            and expansion['namespace'] != build['namespace'], 'Candidates belong to different images')
    for candidate in (ordinary, expansion):
        require(candidate['verified'] is True and candidate['linked'] is False
                and candidate['executed'] is False, 'Expected uninstalled, verified candidates')
    require(ordinary['all_imports_resolved'] is True, 'Unresolved ordinary method dependency')
    first, second = _index(ordinary['units']), _index(units)
    require(first.keys() & second.keys() == set(SHARED), 'Unexpected overlap between batches')
    require(units[:len(expansion['new_units'])] == expansion['new_units'] and expansion['new_units'],
            'Generated code and metadata must match the verified candidate')
    for role, unit in first.items():
        if unit.get('previous'):
            require(role in owners and unit['previous'] == owners[role]['object']
                    and unit['original_assembly'] == owners[role]['assembly'],
                    'Stale ordinary method owner')
        else:
            require(role not in owners, 'An addition would shadow an existing component')
    for role in SHARED:
        before, after = first[role], second[role]
        require(before.get('previous') and after.get('previous') == before['object']
                and after.get('original_assembly') == before['assembly'],
                'Both shared directories must include the ordinary method records')
        for item in (before, after):
            require(item['assembly']['digest'] == item['canonical_assembly']['digest']
                    and selection.key(item['object']) != selection.key(item['canonical_object']),
                    'Shared directory lacks independent paired assembly')
    # Add the new class objects first, in the order fixed by the expansion plan.
    added = [u for u in units if not u.get('previous')]
    replaced = [u for u in units if u.get('previous')]
    stage = _select(build['objects'], added + ordinary['units'])
    final = _select(stage['objects'], replaced)
    merged = []
    for unit in units:
        role = unit['role']
        if role in SHARED:
            unit = dict(unit, previous=first[role]['previous'],
                        original_assembly=first[role]['original_assembly'],
                        intermediate_object=unit['previous'],
                        intermediate_assembly=unit['original_assembly'])
        merged.append(unit)
    merged.extend(u for role, u in first.items() if role not in SHARED)
    plan = _select(build['objects'], merged)
    require(plan['objects'] == final['objects'], 'One-step selection changed the staged object order')
    staged = {selection.key(u['object']) for u in first.values()}
    require(not any(selection.key(u['object']) in staged for u in units),
            'A generated object aliases an ordinary method artifact')
    return plan
