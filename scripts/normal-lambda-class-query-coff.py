"""Verify the five append-only Class query tables for generated Java classes.

The caller supplies a previously linked COFF object, a fresh object in the
same guard configuration and a qualified Classfile projection. A change to
any retained data, code or unwind information requires a full rebuild.
"""
from struct import pack, pack_into, unpack_from


# Pool symbol suffix, magic, header bytes, directory label, payload label.
TABLES = {
    'class-raw-annotations-service': ('raw_annotations', 0x4e4e4152, 64,
                                      'boom_class_raw_annotations_rows', 'boom_class_raw_annotations_bytes'),
    'class-permitted-subclasses-service': ('permitted_subclasses', 0x43535043, 80,
                                          'boom_class_permitted_subclasses_rows', 'boom_class_permitted_subclasses_ids'),
    'class-interfaces-service': ('interfaces', 0x43464943, 80,
                                 'boom_class_interfaces_rows', 'boom_class_interfaces_ids'),
    'class-simple-binary-name-native': ('simple_binary_name', 0x4e424953, 96, 'sbn_rows', 'sbn_utf16'),
    'class-generic-signature-native': ('generic_signature', 0x47495347, 96, 'gsig_rows', 'gsig_utf16'),
}


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _section(obj, table, capacity):
    tag, magic, header, rows, payload = table
    pool = 'boom_class_' + tag + '_pool'
    data_sections = [s for s in obj.sections.values() if s['name'] == '.rdata']
    _check(len(data_sections) == 1, 'Unique Class directory required')
    section = data_sections[0]
    sid = section['id']
    _check(section['flags'] & 0xe0000040 == 0x40000040 and
           obj.public.get(pool) == (pool, 0, sid, 0, 2), 'Wrong Class pool export or permissions')
    raw = obj.bytes(section, 0, section['size'])
    start = header + capacity * 16
    _check(len(raw) == section['size'] and len(raw) >= start
           and raw[:16] == pack('<4I', magic, 1, header, capacity), 'Invalid Class query header')
    offsets = {16, 24, 32, 40}
    if header != 64:
        offsets.add(48 if header == 80 else 56)
    pointers = {}
    for pos, kind, width, symbol in obj.relocations(section):
        _check(pos in offsets and pos not in pointers and (kind, width) == (1, 8)
               and raw[pos:pos + 8] == bytes(8), 'Unexpected Class directory relocation or addend')
        pointers[pos] = symbol
    _check(pointers.keys() == offsets and section['nrel'] == len(offsets), 'Incomplete header pointers')
    rows_at = 32 if header == 96 else 16
    payload_at = 48 if header == 80 else 40
    _check(pointers[rows_at] == (rows, header, sid, 0, 3)
           and pointers.pop(payload_at) == (payload, start, sid, 0, 3), 'Wrong Class row or payload address')
    java_at = 16 if header == 96 else 24
    _check(pointers[java_at] == ('boom_java_class_pool', 0, 0, 0, 2)
           and pointers[java_at + 8] == ('boom_heap_ptr', 0, 0, 0, 2), 'Wrong Class or heap provider')
    if header == 80:
        count, stride, array_type = unpack_from('<3I', raw, 56)
        _check(stride == 16 and pointers[40] == ('boom_t' + str(array_type), 0, 0, 0, 2),
               'Wrong Class array type')
        length = 4 * count
    else:
        count, = unpack_from('<Q', raw, 48)
        length = count * (2 if header == 96 else 1)
        _check(unpack_from('<2I', raw, 80 if header == 96 else 56) == (16, 0), 'Wrong Class row stride')
    _check(len(raw) == start + length, 'Wrong Class payload extent')
    return raw, start, pointers


def _retained_code(previous, current):
    def sections(obj):
        return {sid: (s['name'], s['flags'], s['size'], s['nrel'])
                for sid, s in obj.sections.items() if s['name'] not in ('.debug$S', '.rdata')}

    retained = sections(previous)
    _check(previous.public == current.public and retained == sections(current), 'Exports or section layout changed')
    for sid, (_, _, size, _) in retained.items():
        left, right = previous.sections[sid], current.sections[sid]
        _check(previous.bytes(left, 0, size) == current.bytes(right, 0, size)
               and list(previous.relocations(left)) == list(current.relocations(right)),
               'Class query code, static storage, unwind data or targets changed')


def verify(previous, current, role, model, old_capacity):
    """Check every retained byte and each new absent attribute or ordered interface list."""
    _check(role in TABLES and model['normal_record_source_verified'] is True
           and model['original_contracts_replayed'] is True
           and model['absent_lexical_annotation_and_sealed_attributes'] is True,
           'Qualified ordinary Class query cohort required')
    capacity = model['type_capacity']
    records = model['qualified_records']
    _check(0 < old_capacity < capacity <= 0x100000 and len(records) == capacity - old_capacity
           and all(r['type_id'] == i for i, r in enumerate(records, old_capacity)),
           'Class records must cover the new namespace tail in order')
    table = TABLES[role]
    old, at, left = _section(previous, table, old_capacity)
    new, end, right = _section(current, table, capacity)
    _check(left == right, 'Header providers changed')
    _retained_code(previous, current)
    prefix = bytearray(old[:at])
    pack_into('<I', prefix, 12, capacity)
    tail, ids = bytearray(), bytearray()
    if role == 'class-interfaces-service':
        offset, = unpack_from('<I', old, 56)
        rows = model['direct_interface_rows']
        _check(len(rows) == len(records), 'Missing direct-interface projection')
        for record, row in zip(records, rows, strict=True):
            interfaces = row['interfaces']
            _check(row['type_id'] == record['type_id'] and row['offset'] == offset
                   and interfaces and record['interface_type_id'] in interfaces
                   and len(set(interfaces)) == len(interfaces)
                   and all(type(i) is int and 0 <= i < old_capacity for i in interfaces),
                   'Invalid direct-interface list or offset')
            tail.extend(pack('<IIQ', 1, len(interfaces), offset))
            for interface in interfaces:
                ids.extend(pack('<I', interface))
            offset += len(interfaces)
        pack_into('<I', prefix, 56, offset)
    else:
        tail.extend(pack('<IIQ', 1, 0, 0) * len(records))
    _check(new[:at] == prefix and new[at:end] == tail and new[end:] == old[at:] + ids,
           'Class query retained rows, appended records or payload differ')
    return dict(added=len(records), capacity=capacity, interfaces=len(ids) // 4,
                retained_payload_bytes=len(old) - at)
