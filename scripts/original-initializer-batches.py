"""Combine consecutive original class storage changes for verification in the latest PE."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('initializer_rows', Path(__file__).with_name('original-initializer-linked-source.py'))
LINK = module_from_spec(spec)
spec.loader.exec_module(LINK)
require = LINK.require


def plan(batches, constructors, static_model):
    """Check each batch boundary before indexing the combined tail in the current field directory.

    A constructor can also become callable for an older class in the same batch.
    Its method must be present, but only newly allocated class records belong
    in the storage check. The full constructor directory is checked separately.
    """
    states, roots, ready, procedures = [], [], [], {}
    class_ids, seen_indices = set(), set()
    records = constructors['records']
    start = None
    for batch in batches:
        storage, code = batch['storage'], batch['procedures']
        ids = [state['class_id'] for state in batch['states']]
        require(ids and ids == storage['added_class_ids'] and len(set(ids)) == len(ids)
                and class_ids.isdisjoint(ids), 'Missing, reordered or repeated class storage')
        before, after = storage['ordinary_roots_before'], storage['ordinary_roots_after']
        require(type(before) is int and type(after) is int and before >= 0, 'Invalid root interval')
        if start is None:
            start = before
        require(before == start + len(roots), 'Class root intervals overlap or leave a gap')
        local = []
        for state in batch['states']:
            cid = state['class_id']
            require(f'boom_batch_initialize_{cid}' in code, 'Initializer belongs to a different batch')
            init = state['initializer']
            if init is not None:
                require(f"boom_m{init['method']}_body" in code, 'Missing local initializer body')
            local.extend(f"boom_s{cid}_{field['index']}" for field in state['fields'] if field['reference'])
            local.append(f'boom_batch_class_failure_root{cid}')
        require(local == storage['root_symbols'] and after == before + len(local),
                'Wrong reference or class failure roots in one batch')
        require(procedures.keys().isdisjoint(code), 'Repeated procedure across batches')
        for index in batch['ready_indices']:
            require(type(index) is int and 0 <= index < len(records) and index not in seen_indices,
                    'Repeated or invalid constructor slot')
            row = records[index]
            require(row['available'] and f"boom_m{row['method']}" in code,
                    'Constructor entry missing from its batch')
            seen_indices.add(index)
            if row['owner'] in ids:
                ready.append(index)
        class_ids.update(ids)
        procedures.update(code)
        states.extend(batch['states'])
        roots.extend(local)

    require(states and start + len(roots) == static_model['root_cells'],
            'Class batches must end at the current root count')
    # A retained row must never reuse a new reference cell, even under another symbol.
    for row in static_model['rows']:
        if row['holder'] not in class_ids and row['reference']:
            require(0 <= row['root_index'] < start, 'Retained field aliases a new root')
    storage = dict(added_class_ids=[s['class_id'] for s in states], root_symbols=roots,
                   ordinary_roots_before=start, ordinary_roots_after=start + len(roots))
    return LINK.plan(states, storage, constructors, ready, static_model, procedures,
                     initializer_procedures=procedures)
