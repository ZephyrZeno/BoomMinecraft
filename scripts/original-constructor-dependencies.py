"""Find original method edges that appear when a class becomes available.

The constructor table can start pointing at a Java method before that method
has a body. Return a compiler request for each newly referenced pending method.
Never turn a pending entry into a ready constructor here.
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def requests(model, projection, selection, assembly):
    """The strict caller may only use previously emitted targets."""
    groups = partition(model, projection, selection, assembly)
    require(not groups['requires_replay'], 'Constructor dependency needs an independent backend replay')
    return groups['requests']


def partition(model, projection, selection, assembly):
    """Keep original constructors rejected by the cached backend visible."""
    rows = model['records']
    require(projection['verified'] is True and projection['original_constructor_rows'] == len(rows),
            'Expected the complete constructor projection')
    marker = 'boom_provider_constructor_selected_sites LABEL QWORD\n'
    require(assembly.count(marker) == 1, 'Expected one constructor directory')
    lines = assembly.split(marker, 1)[1].split('\n', len(rows))
    require(len(lines) == len(rows) + 1, 'Truncated constructor directory')
    changed = projection['changed_indices']
    ready = set(projection['added_ready_indices'])
    require(all(type(i) is int and 0 <= i < len(rows) for i in changed)
            and len(changed) == len(set(changed)) and ready <= set(changed),
            'Invalid constructor transition indices')
    pending = set(projection['pending_method_UIDs'])
    classes = {item['class_id']: item['source_sha256'] for item in selection['selected_classes']}
    require(len(classes) == len(selection['selected_classes']), 'Ambiguous constructor class')
    result = dict(requests=[], requires_replay=[])
    seen = set()
    for i in changed:
        row = rows[i]
        owner, uid = row['owner'], row['method']
        require(row['available'] and owner in classes and uid not in seen
                and classes[owner] == row['source_sha256'], 'Changed constructor has no unique selected class')
        seen.add(uid)
        method = selection['selected_methods'].get(str(uid))
        if i in ready:
            require(lines[i] == f' QWORD OFFSET provider_cinvoke_site{i},0' and uid not in pending
                    and method == dict(name='<init>', class_id=owner, descriptor=row['descriptor'],
                                       code_sha256=row['code_sha256'], source_sha256=classes[owner]),
                    'Ready constructor lacks its original method')
            continue
        require(lines[i] == f' QWORD 0,OFFSET boom_m{uid}' and method is None
                and uid in pending and type(row['target_emitted']) is bool and row['code_sha256'],
                'Constructor dependency does not identify a pending original method')
        group = 'requests' if row['target_emitted'] else 'requires_replay'
        result[group].append(dict(class_id=owner, method_id=uid, class_sha256=classes[owner],
                                  code_sha256=row['code_sha256'], name='<init>', descriptor=row['descriptor']))
    return result
