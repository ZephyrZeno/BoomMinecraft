"""Reconcile changed hidden-class components with the linked Java stack checks.

The metadata writer uses original units. The linker needs their guarded
predecessors in the same positions and exactly one shared helper at the end.
"""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('hidden_stack_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STACK = load('assemble-java-stack-budget')
SELECT = load('runtime-component-selection-source')
require = STACK.require


def logical_objects(prior, selection):
    raw = prior['raw_objects']
    helper = prior['objects'][-1]
    require(prior['verified'] and len(prior['objects']) == len(raw) + 1
            and prior['changes'][-1]['index'] is None and prior['changes'][-1]['object'] == helper,
            'A verified stack helper must follow the original object sequence')
    units = selection['selected_units']
    rebuilt = SELECT.compose(raw + [helper], units, required_units=units)
    require(selection == rebuilt and not any(u.get('previous') == helper for u in units),
            'The component plan must select the exact original inputs and preserve the helper')
    objects = selection['objects']
    require(objects[len(raw)] == helper and objects.count(helper) == 1, 'Misplaced stack helper')
    return objects[:len(raw)] + objects[len(raw)+1:]


def link_units(prior, selection, plan, pairs):
    """Bind each source pair to its reassembled counterpart without changing owner identities."""
    raw = logical_objects(prior, selection)
    final = plan['objects']
    helper = prior['objects'][-1]
    require(len(final) == len(raw) + 1 and final[-1] == helper and final.count(helper) == 1,
            'Expected one retained stack helper')
    by_index = {row['index']: row for row in plan['changes']}
    previous = {row['index']: row for row in prior['changes']}
    require(len(by_index) == len(plan['changes']) and by_index.get(None) == previous[None]
            and set(previous) <= set(by_index) and all(i is None or type(i) is int and 0 <= i < len(raw)
                                                       for i in by_index),
            'Missing, duplicate or out-of-range guards')
    owners = {unit['object']['path']: unit for unit in selection['selected_units']}
    require(len(owners) == len(selection['selected_units']), 'Two roles share a changed object')
    guarded = {}
    for i, source in enumerate(raw):
        old = i < len(prior['raw_objects'])
        if old and prior['raw_objects'][i] == source:
            require(final[i] == prior['objects'][i] and by_index.get(i) == previous.get(i),
                    'An unchanged object lost its original policy or position')
            continue
        unit = owners.get(source['path'])
        require(unit and unit['object'] == source and unit['complete_COFF_equal']
                and unit.get('previous') == (prior['raw_objects'][i] if old else None),
                'A component is missing its exact source pair or predecessor')
        row = dict(unit)
        if old:
            row.update(raw_previous=unit['previous'], previous=prior['objects'][i])
        if i in by_index:
            policy = by_index[i]['policy']
            pair = pairs.get(i)
            require(pair and pair['raw'] == source and pair['object'] == by_index[i]['object'] == final[i]
                    and pair['assembly']['digest']['sha256'] == pair['projected_sha256'] == policy['projected_sha256']
                    and pair['normalized_sha256'] == pair['paired_sha256']
                    and pair['object'] != pair['canonical_object'] and policy['sites'] > 0,
                    'Rebuilt guards need their own independently paired object')
            if old and i in previous:
                require(policy['sites'] == previous[i]['policy']['sites'],
                        'Metadata updates cannot change the existing method population')
            row.update(raw_object=source, raw_assembly=unit['assembly'], policy=policy,
                       assembly=pair['assembly'], canonical_assembly=pair['assembly'],
                       object=pair['object'], canonical_object=pair['canonical_object'])
        else:
            require(final[i] == source and i not in pairs, 'An unguarded component was replaced')
        guarded[unit['role']] = row
    require(len(guarded) == len(owners) and set(pairs) == {i for i in by_index if i is not None
            and (i >= len(prior['raw_objects']) or raw[i] != prior['raw_objects'][i])},
            'Expected exactly one pair per freshly guarded component')
    require(sum(row['policy']['sites'] for row in by_index.values()) == plan['sites'],
            'Incorrect total number of stack checks')
    return [guarded[u['role']] for u in selection['selected_units']]
