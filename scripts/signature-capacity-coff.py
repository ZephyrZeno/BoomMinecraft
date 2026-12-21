"""Verify an append-only type extension in the paired x64 signature objects.

Source validation and native canonicalization supply the original named BSGN
records. Reconstruct the expected linked section inputs from the old COFF,
including code, unwind information and pointers. ML64 debug paths may differ.
"""
from struct import pack, unpack_from


# Label, magic, version, header size and type count offsets.
POOLS = {
    'BSPC': ('boom_mhn_basic_signature_pool', b'BSPC', 1, 128, (12, 40)),
    'GET': ('boom_varhandle_bytearray_get_pool', b'VBGP', 1, 192, (104,)),
    'SET': ('boom_varhandle_bytearray_set_pool', b'VBSP', 1, 192, (104,)),
    'HCD': ('boom_hidden_class_pool', b'HDCP', 6, 256, (240,)),
}


def _check(value, message):
    if not value:
        raise ValueError(message)


def _parts(obj):
    parts = {}
    for sid, section in obj.sections.items():
        if section['name'] == '.debug$S':
            _check(not section['nrel'] and section['flags'] & 0xa2000000 == 0x02000000,
                   'Unexpected loadable debug data')
            continue
        _check(sid == section['id'], 'Invalid section number')
        parts[sid] = section
    return parts


def _bytes(obj, section):
    if not section['start']:
        _check(not section['size'] or (section['name'] == '.bss' and
               section['flags'] & 0x80 and not section['nrel']), 'Missing initialized COFF bytes')
        return b''
    data = obj.bytes(section, 0, section['size'])
    _check(len(data) == section['size'], 'Truncated section')
    return data


def _offsets(obj, sid, data, kind, records, old_sorts):
    labels = {}
    for name, pos, section, _, _ in obj.symbols.values():
        if section == sid:
            _check(name not in labels, 'Duplicate read-only label')
            labels[name] = pos

    def at(name, size):
        pos = labels.get(name)
        _check(pos is not None and pos >= 0 and pos % 8 == 0
               and pos + size <= len(data), 'Missing or truncated data for ' + name)
        return pos

    if kind in POOLS:
        _check(records is None, 'Unexpected signature records for a pool')
        name, magic, version, size, offsets = POOLS[kind]
        pos = at(name, size)
        _check(data[pos:pos+12] == pack('<4sII', magic, version, size),
               'Wrong type pool or version')
        if kind == 'BSPC':
            start = at('boom_mhn_basic_signature_type_sorts', len(old_sorts))
            _check(pos == 0 and start == size and data[start:] == old_sorts,
                   'Old BSPC table differs from the original type sorts')
        return [pos + offset for offset in offsets], set()

    _check(kind in ('ABI1', 'ABI2') and isinstance(records, dict) and records,
           'Missing signature source records')
    version = 1 if kind == 'ABI1' else 2
    offsets, occupied = [], set()
    for name, record in records.items():
        _check(isinstance(name, str) and type(record) is bytes and len(record) >= 64,
               'Invalid signature input')
        pos = at(name, len(record))
        magic, abi, header, size, tag, count = unpack_from('<4s5I', record)
        _check((magic, abi, header, size) == (b'BSGN', version, 64, len(record))
               and count <= 255 and size == 64 + count * 4
               and ((abi == 1 and count > 0 and 1 <= tag <= 5) or (abi == 2 and tag == 6))
               and data[pos:pos+size] == record, 'Signature does not match its source')
        span = range(pos, pos + size)
        _check(occupied.isdisjoint(span), 'Overlapping signature records')
        occupied.update(span)
        offsets.append(pos + 48)
    _check(len(offsets) == data.count(b'BSGN'),
           'Missing or aliased BSGN record')
    return offsets, occupied


def verify(previous, current, kind, *, old_sorts, sorts, records=None):
    """Check both type domains and permit only the specified capacity fields and BSPC tail."""
    _check(type(old_sorts) is bytes and type(sorts) is bytes and
           0 < len(old_sorts) < len(sorts) < 1 << 32 and sorts.startswith(old_sorts)
           and sorts[len(old_sorts):] == b'\x01' * (len(sorts) - len(old_sorts)),
           'Expected only new ordinary reference types')
    before, after = _parts(previous), _parts(current)
    _check(before.keys() == after.keys() and previous.public == current.public
           and previous.symbols == current.symbols, 'Changed COFF symbols or sections')
    data_ids = [sid for sid, s in before.items() if s['name'] == '.rdata']
    _check(len(data_ids) == 1 and before[data_ids[0]]['flags'] & 0xe0000040 == 0x40000040,
           'Expected one read-only signature section')
    data_id = data_ids[0]
    protected = set()
    count = 0
    growth = len(sorts) - len(old_sorts) if kind == 'BSPC' else 0
    for sid, left in before.items():
        right = after[sid]
        _check(all(left[k] == right[k] for k in ('name', 'flags', 'nrel'))
               and right['size'] == left['size'] + (growth if sid == data_id else 0),
               'Changed section layout')
        expected = bytearray(_bytes(previous, left))
        if sid == data_id:
            offsets, protected = _offsets(previous, sid, expected, kind, records, old_sorts)
            for pos in offsets:
                _check(unpack_from('<I', expected, pos)[0] == len(old_sorts),
                       'Old type capacity is inconsistent')
                expected[pos:pos+4] = pack('<I', len(sorts))
                protected.update(range(pos, pos + 4))
            if growth:
                expected.extend(sorts[len(old_sorts):])
        _check(_bytes(current, right) == expected, 'Unexpected machine code or payload change')
        prior = list(previous.relocations(left))
        _check(len(prior) == left['nrel'] and list(current.relocations(right)) == prior,
               'Changed COFF relocation')
        if growth and sid == data_id:
            _check(prior == [(32, 1, 8, ('boom_mhn_basic_signature_type_sorts', 128, sid, 0, 3))]
                   and not any(expected[32:40]), 'Invalid BSPC type table pointer')
        for pos, _, width, _ in prior:
            _check(0 <= pos < pos + width <= left['size'] and
                   (sid != data_id or protected.isdisjoint(range(pos, pos + width))),
                   'Invalid relocation through a signature or capacity')
        count += len(prior)
    return dict(capacity_fields=len(offsets), appended_bytes=growth,
                records=len(records) if records else 0, relocations=count)
