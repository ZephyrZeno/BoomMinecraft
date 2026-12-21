"""Select qualified physical COFF inputs while preserving Java stack guards.

Each replacement names its exact predecessor in the linked image. A component
may come from a verified object cache or from a direct assembly pair. Its
producer is responsible for checking the object against the original source.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SELECT = _load('runtime-component-selection-source')
STACK = _load('java-stack-budget-source')
require = SELECT.require


def _validate_policy(policy, digest):
    sites = policy['sites']
    registers = policy['registers']
    require(type(sites) is int and sites > 0 and policy['helper_sha256'] == digest
            and policy['fast_depth'] == STACK.FAST_DEPTH and policy['max_depth'] == STACK.MAX_DEPTH
            and policy['min_remaining'] == STACK.MIN_REMAINING, 'Wrong stack helper or limits')
    require(isinstance(registers, dict) and set(registers) <= {'rcx', 'rbx'}
            and all(type(n) is int and n >= 0 for n in registers.values())
            and sum(registers.values()) == sites, 'Invalid stack register inventory')
    return sites


def compose(previous, components, *, required_roles, additions):
    """Keep predecessor slots, append new roles in declared order, then the helper."""
    objects = previous['objects']
    roles = {row['role']: row for row in components}
    require(previous['verified'] is True and len(objects) > 1 and previous['changes'],
            'Missing verified physical inputs')
    require(len(roles) == len(components) == len(required_roles) and set(roles) == set(required_roles),
            'Missing, duplicated or unexpected component')
    require(len(additions) == len(set(additions)) and set(additions) ==
            {role for role, row in roles.items() if row.get('previous') is None},
            'Unowned additions or missing predecessor')
    helper = previous['changes'][-1]
    digest = sha256(STACK.STACK_CHECK).hexdigest()
    require(helper == dict(index=None, policy=dict(sites=0, projected_sha256=digest), object=objects[-1]),
            'Final shared stack helper differs')
    index = {SELECT.key(obj): i for i, obj in enumerate(objects)}
    require(len(index) == len(objects), 'Duplicate linked input')
    count = 0
    changes = {}
    for row in previous['changes'][:-1]:
        slot = row['index']
        require(type(slot) is int and 0 <= slot < len(objects) - 1 and slot not in changes
                and objects[slot] == row['object'], 'Wrong or repeated predecessor guard slot')
        changes[slot] = row
        count += _validate_policy(row['policy'], digest)
    require(count == previous['sites'], 'Predecessor guard total differs')

    slots = {}
    for row in components:
        old = row.get('previous')
        require(SELECT.key(row['object']) not in index, 'New output aliases an old input')
        if old is None:
            continue
        slot = index.get(SELECT.key(old))
        require(slot is not None and slot < len(objects) - 1 and old == objects[slot] and slot not in slots,
                'Expected a unique exact linked predecessor')
        slots[slot] = row
    for i, name in enumerate(additions, len(objects) - 1):
        slots[i] = roles[name]

    ordered = [slots[i] for i in sorted(slots)]
    selected = SELECT.compose(objects[:-1], ordered, required_units=ordered)
    require(not selected['unchanged_roles'] and selected['added_roles'] == list(additions),
            'Incorrect physical link order')
    for slot, row in slots.items():
        require(selected['objects'][slot] == row['object'], 'Unexpected selected slot')
        old_guard = changes.get(slot)
        policy = row.get('policy')
        if slot < len(objects) - 1:
            require((policy is None) == (old_guard is None), 'Guard coverage changed on an existing slot')
        if policy is None:
            continue
        sites = _validate_policy(policy, digest)
        if old_guard:
            require(old_guard['policy']['sites'] == sites
                    and old_guard['policy']['registers'] == policy['registers'],
                    'Retained method checks changed')
        else:
            count += sites
        changes[slot] = dict(index=slot, policy=policy, object=row['object'])
    return dict(selection=selected, objects=selected['objects'] + [objects[-1]],
                changes=[changes[i] for i in sorted(changes)] + [helper], sites=count)
