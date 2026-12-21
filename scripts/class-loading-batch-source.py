"""Append source-qualified normal Lambda classes to a frozen class-loading registry."""
from hashlib import sha256
import json
from struct import pack


def require(ok, why):
    if not ok:
        raise ValueError(why)


def generation(inputs, records, previous):
    """Derive a fresh generation from pinned input identities and ordered Class IDs."""
    ids = [r['type_id'] for r in records]
    require(inputs and ids and ids == sorted(set(ids)), 'Missing or unordered registry inputs')
    material = dict(schema='source_bound_hidden_archive_append_v1', inputs=inputs, appended_type_ids=ids)
    digest = sha256(json.dumps(material, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    epoch = int.from_bytes(bytes.fromhex(digest[:16]), 'little') or 1
    require(0 < previous < 1 << 64 and previous != epoch, 'The class-loading generation must change')
    return epoch, digest


def registry_rows(old, new, mirrors, previous):
    """Emit one unnamed row per Class without changing the named loader maps.

    The caller qualifies the original Classfile contracts and supplies mirrors
    decoded from the generated JCLS table. Changed old classes require rebuilding
    the registry, including when a future transforming loader changes a method.
    """
    records = new['new_normal_additions']
    start, end = old['type_capacity'], new['type_capacity']
    require(isinstance(previous, bytes) and len(previous) == start * 16
            and records and 0 < start < end <= 0x100000 and start + len(records) == end
            and new['old_type_capacity'] == start
            and new['runtime_rows'] == old['runtime_rows'] + len(records),
            'Wrong registry extent or runtime row count')
    for name in ('all_slots', 'templates', 'all_named_additions'):
        require(old.get(name, []) == new.get(name, []), 'Existing namespace changed')
    require(new['all_normal_additions'] == old['all_normal_additions'] + records,
            'The complete normal Class history must remain intact')
    method_id, field_id = old['method_capacity'], old['field_capacity']
    rows = bytearray(previous)
    for cid, record in enumerate(records, start):
        mirror = record['class_mirror']
        keys = ('component', 'superclass', 'loader', 'module', 'flags', 'raw_access', 'major')
        require(record['type_id'] == record['class_id'] == mirror['type_id'] == cid
                and mirror['flags'] in (2, 3) and mirrors[cid] == dict(present=True, **{k: mirror[k] for k in keys})
                and record['origin']['loader'] == record['contract']['host']['origin']['loader'],
                'Generated Class domain differs from its source or JCLS mirror')
        methods = record['methods']
        require(methods and methods[0]['name'] == '<init>', 'Missing generated constructor')
        for method in methods:
            require(method['id'] == method_id and method['class_id'] == cid, 'Wrong method ID or owner')
            method_id += 1
        for field in record['layout']['fields']:
            require(field['id'] == field_id, 'Nonconsecutive captured field IDs')
            field_id += 1
        rows.extend(pack('<4I', 0xffffffff, mirror['loader'], 4, 0))
    require((method_id, field_id) == (new['method_capacity'], new['field_capacity']),
            'Unaccounted method or captured field slots')
    return bytes(rows)
