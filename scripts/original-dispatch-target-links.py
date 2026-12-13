"""Check dispatch target requests against the diagnostic rows in a linked assembly image."""
import struct


POOL = 'boom_diagnostic_pool'
ROWS = 'boom_diagnostic_rows'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def plan(transition):
    """Pair every retained or appended row with a unique pending compiler request."""
    old, total = transition['old_row_count'], transition['new_row_count']
    require(transition['verified'] and transition['diagnostic_only']
            and transition['provided_methods_added'] == 0 and 0 <= old < total,
            'A nonempty pending transition is required')
    requests = {r['method_id']: r for r in transition['requests']}
    require(len(requests) == len(transition['requests']), 'Duplicate method request')
    require(len(transition['rows']) == total - old
            and [r['id'] for r in transition['rows']] == list(range(old + 1, total + 1)),
            'New row numbers must extend the previous directory')
    rows = []
    for item in transition['retained']:
        require(0 < item['row'] <= old and item['category'] in (1, 4) and item['exact_original_fail_stop'],
                'Invalid retained row')
        rows.append((item['row'], item['category'], item['symbol'], item['class_id'],
                     item['method_id'], item['original_Class_SHA256'], item['original_Code_SHA256']))
    for item in transition['rows']:
        require(item['category'] == 1 and item['kind'] == 'unselected_method',
                'Only original method rows can be appended')
        rows.append((item['id'], item['category'], item['symbol'], item['class_id'],
                     item['method']['id'], item['source_sha256'], item['method']['code_sha256']))
    require(len({r[0] for r in rows}) == len(rows) == len(requests), 'Incomplete or aliased pending rows')
    require(sorted(i['symbol'] for i in transition['rows']) == sorted(transition['added']),
            'Appended symbols differ')
    for _, _, name, cid, uid, source, code in rows:
        request = requests.pop(uid, None)
        require(request is not None and name == f'boom_m{uid}'
                and (cid, source, code) == (request['class_id'], request['class_sha256'], request['code_sha256']),
                'Pending row and original request differ')
    return dict(total=total, rows=rows)


def verify_linked(image, symbols, model):
    """Check ID, source, full Code digest and symbol string at their actual PE addresses."""
    first = symbols[ROWS]
    expected = struct.pack('<4IQ2I', 0x44535450, 1, 0, model['total'], image.base + first, 48, 32)
    require(image.at(symbols[POOL], 32) == expected, 'Unexpected diagnostic pool or row stride')
    for index, category, name, cid, uid, source, code in model['rows']:
        offset = first + (index - 1) * 48
        words = struct.unpack('<6I3Q', image.at(offset, 48))
        require(words[:6] == (index, category, cid, uid, 0, 0), 'Unexpected original method identity')
        for address, value in zip(words[6:], (name, source, code), strict=True):
            raw = value.encode('ascii') + b'\0'
            require(address > image.base and image.at(address - image.base, len(raw)) == raw,
                    'Linked diagnostic string differs')
    return len(model['rows'])
