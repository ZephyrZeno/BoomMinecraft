"""Carry an existing pending-method list across verified native-only relinks.

The inherited list describes one provider inventory. It cannot be used as a
count of unimplemented Java methods or as proof of complete game coverage.
"""


def require(value, message):
    if not value:
        raise ValueError(message)


def changed_methods(io, source):
    if source.get('Java_IDs_and_roots_unchanged'):
        method = source['method']
        require(source['only_changed_operation'] == method['name'] == 'open0'
                and source['facts']['native'] == method and method['operation'] == 0
                and source['old_source_inverse_exact'], 'Expected a reversible regular open extension')
        return {method['method']}
    require('source_delta' in source, 'Native changes must include a source delta')
    delta = source['source_delta']
    additions = delta['source_map_additions']['selected_runtime_provider_natives']
    ids = {row['method'] for row in additions.values()}
    require(delta['verified_unchanged_prefix_and_explicit_additions']
            and not delta['new_method_ids'] and not delta['new_diagnostic_symbols']
            and set(delta['changed_top_level_keys']) == {'selected_runtime_provider_natives', 'unprovided_diagnostic_symbols'}
            and {k: n for k, n in delta['source_map_added_counts'].items() if n}
            == {'selected_runtime_provider_natives': len(ids)}
            and len(ids) == source['new_native_implementations'] == len(additions) == 1
            and set(delta['removed_diagnostic_symbols']) == {'boom_m'+str(uid) for uid in ids},
            'Expected a single native selection with its matching diagnostic removed')
    uid, = ids
    require(str(uid) in additions and additions[str(uid)]['qualified_Source'] == source['native_Source']
            and io.read(source['native_Source'])['native']['method'] == uid,
            'The selected native and its evidence must agree')
    return ids


def replay(io, images):
    """Consume exactly one generation in newest-to-oldest image order."""
    require(images, 'Missing image history')
    require(all(ref not in images[i+1:] for i, ref in enumerate(images)), 'Cycle in native relinks')
    owner = io.read(images[-1])
    pending = owner.get('pending_original_provider_methods')
    require(owner['verified'] and not owner.get('diagnostic_only') and isinstance(pending, list)
            and all(type(uid) is int and uid > 0 for uid in pending) and len(set(pending)) == len(pending),
            'Expected the original provider inventory')
    inputs = list(images)
    changed = set()
    for image, parent in zip(images, images[1:]):
        row = io.read(image)
        require(row['verified'] and not row.get('diagnostic_only') and row['parent'] == parent
                and row['namespace'] == owner['namespace'] and not row['added_object_count'],
                'Native relink must retain the namespace and follow the exact parent chain')
        proof = row['native_Source']
        source = io.read(proof)
        require(source['verified'] and source['actual_parent'] == parent and source['namespace'] == row['namespace'],
                'The native change must belong to this relink')
        changed.update(changed_methods(io, source))
        inputs.extend([proof, *source['inputs']])
        if source.get('native_Source'):
            inputs.append(source['native_Source'])
        require(row.get('pending_original_provider_methods', pending) == pending,
                'A later image supplied a different inventory')
    require(not changed.intersection(pending), 'A pending method changed. Recompute its provider inventory')
    return dict(origin=images[-1], pending_original_provider_methods=list(pending),
                changed_methods=sorted(changed), inputs=inputs)
