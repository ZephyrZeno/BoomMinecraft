"""Lossless storage for a verified ordinary Lambda namespace append.

The namespace writer remains authoritative. Use a checked reader for the
previous full snapshot. The patch and the reconstructed JSON have different
digests and only the latter can stand in for a full namespace on disk.
"""
import hashlib
import json


SCHEMA = 'normal-lambda-namespace-delta-v1'
BASE_SCHEMA = 'global_post_hidden_normal_batch_source_v1'
LEDGERS = ('normal_additions', 'all_normal_additions')
# These are the batch writer's bookkeeping fields. Existing class records,
# slots, named additions, prefixes and execution status are always inherited.
MUTABLE = frozenset("""
    parent new_normal_additions record_sources old_type_capacity type_capacity
    old_method_capacity method_capacity old_field_capacity field_capacity
    old_name_units name_units pages old_runtime_rows runtime_rows lookup_types
    new_failure_root_spans parent_root_spans planned_root_spans retained_occupancy
    new_ordinary_classes new_ordinary_methods new_capture_fields new_scalar_fields
    new_reference_fields
""".split())


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(namespace):
    data = (json.dumps(namespace, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode()
    return dict(size=len(data), sha256=hashlib.sha256(data).hexdigest())


def restore(delta, read):
    """Read the pinned full parent and reconstruct the writer's exact JSON in memory."""
    _require(set(delta) == {'schema', 'base', 'changes', 'result'} and delta['schema'] == SCHEMA,
             'Invalid namespace delta format')
    base = delta['base']
    prior = read(base)
    _require(prior.get('schema') == BASE_SCHEMA and digest(prior) == base['digest'],
             'Namespace parent does not match the full source snapshot')
    changes = delta['changes']
    _require(isinstance(changes, dict) and changes.keys() <= MUTABLE & prior.keys(),
             'Unexpected namespace changes')
    result = dict(prior, old_namespace=base, **changes)
    records = result['new_normal_additions']
    _require(isinstance(records, list) and records and len(records) == result['new_ordinary_classes']
             and 3 * len(records) == result['new_ordinary_methods'], 'Invalid Lambda batch size')
    cid, uid, fid = (prior[k + '_capacity'] for k in ('type', 'method', 'field'))
    for record in records:
        _require(record['type_id'] == cid and [m['id'] for m in record['methods']] == list(range(uid, uid + 3)),
                 'Nonconsecutive Lambda class or method IDs')
        cid += 1
        uid += 3
        fid += len(record['layout']['fields'])
    for key, end in zip(('type_capacity', 'method_capacity', 'field_capacity', 'runtime_rows'),
                        (cid, uid, fid, prior['runtime_rows'] + len(records))):
        _require(result['old_' + key] == prior[key] and result[key] == end, 'Inconsistent ' + key)
    for key in LEDGERS:
        result[key] = prior[key] + records
    _require(digest(result) == delta['result'], 'Reconstructed namespace differs from the writer output')
    return result


def encode(base, prior, current):
    """Return a delta only when a round trip reproduces the full writer output."""
    _require(current['old_namespace'] == base, 'Wrong namespace parent')
    changes = {key: value for key, value in current.items() if key in MUTABLE and prior.get(key) != value}
    delta = dict(schema=SCHEMA, base=base, changes=changes, result=digest(current))
    restore(delta, lambda _: prior)
    return delta
