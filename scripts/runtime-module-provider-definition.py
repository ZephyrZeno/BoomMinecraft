"""Extend class recognition for an already registered JRT service provider.

Only definition and archive data change. The type registry, query, loader,
protection domain and Java implementations must already belong to the image.
"""
import hashlib
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location(
    'provider_matcher_validation', Path(__file__).with_name('named-generated-class-loading-source.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
require = M.need


def _positions(definition):
    return {row['class_id']: i for i, row in enumerate(definition['rows'])}


def append(definition, book, packed, blob, archive, query, row, item, raw):
    """Join an original definition projection to a qualified query and reindex both directories."""
    old = M.validate_matcher(book, packed, blob)
    M.validate_definition(definition, book, old)
    require(archive['Source_epoch'] == query['Source_epoch'] == definition['Source_epoch']
            and query['type_capacity'] == definition['type_capacity']
            and query['name_capacity'] == definition['name_capacity']
            and query['verified'] and not query['coverage_changed'], 'Incompatible registry or query')
    cid = row['class_id']
    candidates = [entry for entry in query['rows'] if entry['class_id'] == cid]
    require(len(candidates) == 1 and cid in query['candidate_class_ids'] and cid not in old,
            'Expected one registered provider without a definition')
    target = candidates[0]
    digest = hashlib.sha256(raw).hexdigest()
    source = M.N.I.Source(raw)
    require(item['class_id'] == cid == row['PD_alias_owner']
            and target['loader'] == item['loader'] == row['defining_loader'] == 1
            and target['name_id'] == row['name_id'] and target['module'] == row['module'] > 0
            and target['name'] == item['name'] == row['name'] == source.name
            and target['original_Class_SHA256'] == row['original_Class_SHA256'] == item['original_sha256'] == digest
            and item['length'] == len(raw) and item['source_id'] == query['source_id']
            and item['FNV64'] == M.B.fnv64(raw), 'Wrong original platform Class')
    require(row['policy'] == 1 and row['original_Class_access'] == source.access and not source.access & 0xa200
            and not row['definition_state_initialized'] and not row['original_interface'],
            'Only uninitialized ordinary provider definitions are supported')
    previous = _positions(definition)
    deps = row['dependencies']
    require(deps and row['parent'] == deps[0] and len(deps) == len(set(deps)) == row['dependency_count']
            and all(d in previous for d in deps), 'Missing or repeated provider dependencies')
    parents = [definition['rows'][previous[d]] for d in deps]
    require(all(parent['defining_loader'] == 0 for parent in parents)
            and [parent['name'] for parent in parents] == [source.parent, *source.interfaces]
            and query['service_class_id'] in deps[1:], 'Wrong bootstrap parent or service interface')

    data = blob + bytes(-len(blob) % 8)
    classes = sorted([*book['classes'], dict(item, offset=len(data))], key=M.matcher_key)
    data += raw
    records = b''.join(struct.pack('<4I3Q', r['class_id'], r['loader'], r['length'], 1,
                                   r['FNV64'], r['offset'], 0) for r in classes)
    new_book = dict(book, classes=classes, row_count=len(classes))
    for name in ('rows', 'blob'):
        new_book.pop(name, None)
    indices = M.validate_matcher(new_book, records, data)
    rows = [dict(r, matcher_index=indices[r['class_id']]) for r in definition['rows']]
    rows.append(dict(row, matcher_index=indices[cid], dependency_first=len(definition['dependencies'])))
    updated = dict(definition, rows=sorted(rows, key=lambda r: r['class_id']),
                   dependencies=[*definition['dependencies'], *deps])
    M.validate_definition(updated, new_book, indices)
    current = _positions(updated)
    rebased = []
    for entry in archive['rows']:
        key = entry['class_id']
        require(key in previous and entry['definition_index'] == previous[key]
                and entry['matcher_index'] == old[key], 'Stale archive reference')
        rebased.append(dict(entry, definition_index=current[key], matcher_index=indices[key]))
    return updated, new_book, records, data, dict(archive, rows=rebased)
