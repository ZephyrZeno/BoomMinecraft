"""Compose owned assembly components, including mandatory runtime metadata.

Pure link planning: artifact/Source/COFF qualification is the caller's job.
No current owner is silently ignored and a required component cannot be lost
because an optional component list omitted it.
"""
import copy


def require(value, message):
    if not value:
        raise ValueError(message)


def key(ref):
    require(isinstance(ref, dict) and isinstance(ref.get('path'), str) and ref['path'], 'Explicit artifact path required')
    require(isinstance(ref.get('digest'), dict) and type(ref['digest'].get('size')) is int
            and ref['digest']['size'] >= 0 and isinstance(ref['digest'].get('sha256'), str)
            and len(ref['digest']['sha256']) == 64, 'Complete artifact identity required')
    return ref['path'].casefold()


def compose(current_objects, offered_units, *, required_units):
    objects = copy.deepcopy(current_objects)
    paths = [key(ref) for ref in objects]
    require(len(set(paths)) == len(paths), 'Unique current object owners required')
    selected = {}
    for unit in [*offered_units, *required_units]:
        role = unit['role']; require(isinstance(role, str) and role, 'Named component role required')
        key(unit['object'])
        if unit.get('previous'):
            require(key(unit['previous']) != key(unit['object']), 'Outputs must not overwrite the previous object')
        if role in selected:
            require(all(selected[role].get(k) == unit.get(k) for k in ('object', 'previous')),
                    'Conflicting optional/required component: '+role)
        else:
            selected[role] = copy.deepcopy(unit)
    replaced, added, unchanged = [], [], []
    for unit in selected.values():
        new = unit['object']; new_key = key(new); previous = unit.get('previous')
        existing = next((ref for ref in objects if key(ref) == new_key), None)
        if existing is not None:
            require(existing == new and (not previous or key(previous) not in [key(ref) for ref in objects]),
                    'Installed component identity or predecessor differs')
            unchanged.append(unit['role']); continue
        if previous:
            matches = [i for i, ref in enumerate(objects) if key(ref) == key(previous)]
            require(len(matches) == 1 and objects[matches[0]] == previous, 'Exact current predecessor required: '+unit['role'])
            objects[matches[0]] = copy.deepcopy(new); replaced.append(unit['role'])
        else:
            objects.append(copy.deepcopy(new)); added.append(unit['role'])
    require(len({key(ref) for ref in objects}) == len(objects), 'Component outputs alias another object')
    for unit in required_units:
        require(objects.count(unit['object']) == 1, 'Required runtime component is not installed exactly once')
    return dict(verified=True, objects=objects, selected_units=list(selected.values()),
                required_roles=[unit['role'] for unit in required_units], replaced_roles=replaced,
                added_roles=added, unchanged_roles=unchanged, required_components_present=True,
                assembler_linker_or_game_executed=False)
