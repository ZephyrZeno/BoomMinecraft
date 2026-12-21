"""Validate a class-loading generation change in paired AMD64 data objects.

Only the generation guards, the corresponding type capacities and the unnamed
type tail may change. All other payloads, zero-initialized storage and pointer
targets are derived from the previously linked objects.
"""
from struct import pack


# Symbol, header magic, generation offset, optional type count offset.
HEADERS = {
    'definition-data': (
        ('boom_class_definition_pool', 0x4a434446, 40, None),
        ('boom_class_bytes_match_pool', 0x54594243, 24, 16),
        ('boom_class_define_builtin_pool', 0x44464243, 24, 16)),
    'archive-data': (('boom_class_shared_archive_pool', 0x4143534a, 32, None),),
    'registry-data': (
        ('boom_class_loading_pool', 0x4a434c4c, 24, 8),
        ('boom_class_loading_Source_book', 0x4a434c42, 8, 16),
        ('boom_class_loading_name_book', 0x4a434e4d, 32, 48),
        ('boom_class_loading_G_name_map', 0x4a43474d, 48, None),
        ('boom_class_loading_find_pool', 0x4a434c46, 88, None)),
    'manifest-data-Core': (('boom_class_archive_manifest_pool', 0x464d4143, 16, None),),
    'runtime-module-class-data': (('boom_runtime_module_class_pool', 0x46444d52, 24, 16),),
    'original-runtime-image-loaded-query-data': (('boom_class_runtime_image_query_pool', 0x4a525451, 32, 40),),
}


def _check(ok, why):
    if not ok:
        raise ValueError(why)


def _data(obj):
    parts = [s for s in obj.sections.values() if s['name'] == '.rdata']
    _check(len(parts) == 1 and parts[0]['flags'] & 0xe0000040 == 0x40000040,
           'Expected one read-only Class data section')
    section = parts[0]
    data = obj.bytes(section, 0, section['size'])
    _check(len(data) == section['size'], 'Truncated Class data')
    return section, data


def _storage(obj):
    result = {}
    for sid, s in obj.sections.items():
        if s['name'] in ('.debug$S', '.rdata'):
            continue
        _check(s['nrel'] == 0 and (not s['size'] or
               (s['name'] == '.bss' and not s['start'] and s['flags'] & 0xe0000080 == 0xc0000080)),
               'Unexpected initialized storage or code in Class data owner')
        result[sid] = s['name'], s['size'], s['flags']
    return result


def verify(previous, current, role, *, old_epoch, epoch, old_types, types, manifests):
    """Bind a new object to the complete old object and qualified registry bytes."""
    _check(role in HEADERS and 0 < old_epoch < 1 << 64 and 0 < epoch < 1 << 64
           and old_epoch != epoch, 'Missing role or unchanged class-loading generation')
    _check(len(types) > len(old_types) > 0 and len(old_types) % 16 == len(types) % 16 == 0
           and types.startswith(old_types), 'Invalid type registry extension')
    _check(_storage(previous) == _storage(current), 'Class storage shape changed')
    before, old = _data(previous)
    after, new = _data(current)
    sid = before['id']
    _check(sid == after['id'] and before['flags'] == after['flags']
           and before['nrel'] == after['nrel'], 'Class data section moved or changed flags')
    labels = {row[0]: row[1] for row in previous.symbols.values() if row[2] == sid}
    headers = list(HEADERS[role])
    if role == 'archive-data':
        _check(len(set(manifests)) == len(manifests) and
               all(name.startswith('boom_class_archive_manifest_') and name.endswith('_pool')
                   for name in manifests), 'Invalid local archive manifest identity')
        headers.extend((name, 0x464d4143, 16, None) for name in manifests)
    expected = bytearray(old)
    edits = set()

    def change(offset, left, right):
        stop = offset + len(left)
        positions = set(range(offset, stop))
        _check(stop <= len(old) and old[offset:stop] == left and not positions & edits,
               'Guard differs from previous registry or overlaps another guard')
        edits.update(positions)
        expected[offset:stop] = right

    for label, magic, guard, cap in headers:
        pos = labels.get(label)
        _check(pos is not None and pos % 8 == 0 and old[pos:pos + 8] == pack('<II', magic, 1),
               'Expected versioned Class header ' + label)
        change(pos + guard, pack('<Q', old_epoch), pack('<Q', epoch))
        if cap is not None:
            change(pos + cap, pack('<I', len(old_types) // 16), pack('<I', len(types) // 16))

    boundary = len(old)
    growth = 0
    if role == 'registry-data':
        start = labels['boom_class_loading_type_rows']
        boundary = start + len(old_types)
        _check(boundary == labels['boom_class_loading_name_rows'] and old[start:boundary] == old_types,
               'Previous type rows or name table boundary changed')
        expected[start:boundary] = types
        growth = len(types) - len(old_types)
    _check(new == expected and old.count(pack('<Q', old_epoch)) == len(headers)
           and new.count(pack('<Q', epoch)) == len(headers) and pack('<Q', old_epoch) not in new,
           'Unexpected Class bytes, stale guard or missing archive manifest')

    def moved(symbol):
        name, offset, section, kind, storage = symbol
        if section == sid and offset >= boundary:
            offset += growth
        return name, offset, section, kind, storage

    _check(current.public == {k: moved(v) for k, v in previous.public.items()},
           'Class export set or offset changed')
    refs = iter(current.relocations(after))
    count = 0
    for pos, kind, width, symbol in previous.relocations(before):
        _check((kind, width) == (1, 8) and not edits.intersection(range(pos, pos + width))
               and (pos + width <= boundary or pos >= boundary), 'Invalid relocation through a Class guard')
        target = pos + growth if pos >= boundary else pos
        _check(next(refs, None) == (target, kind, width, moved(symbol)), 'Class pointer changed')
        count += 1
    _check(next(refs, None) is None and count == after['nrel'], 'Unexpected Class relocation')
    return dict(guards=len(headers), relocations=count, appended_bytes=growth, size=len(new))
