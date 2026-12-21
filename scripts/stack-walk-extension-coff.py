"""Check the x64 StackWalker service, metadata and pool as one type extension.

A domain contains the verified 24-byte method rows, UTF-16LE book, type count
and the generation derived from the trace assembly. The caller supplies the
method facts independently from the generated classes.
"""
from struct import pack, unpack_from


SERVICE = 'stack-walk-general-service'
POOL = 'stack-walk-general-pool'
FRAMES = 'stack-walk-general-frame-metadata'
FRAME_SYMBOL = 'boom_stack_walk_frame_metadata'
POOL_SYMBOL = 'boom_provider_stack_walk_general_pool'

# cmp DWORD PTR [r10+12/36], imm32 and [r9+208/212], imm32 in the Win64 service.
GUARDS = (
    (bytes.fromhex('41 81 7a 0c'), 'methods'),
    (bytes.fromhex('41 81 7a 24'), 'types'),
    (bytes.fromhex('41 81 b9 d0 00 00 00'), 'types'),
    (bytes.fromhex('41 81 b9 d4 00 00 00'), 'methods'),
)


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def domain(rows, text, types, epoch):
    _check(type(rows) is bytes and rows and len(rows) % 24 == 0 and len(rows) // 24 < 2**32
           and type(text) is bytes and len(text) % 2 == 0 and len(text) < 2**32
           and type(types) is int and 0 < types < 2**32
           and type(epoch) is int and 0 < epoch < 2**64, 'Invalid frame domain')
    return dict(rows=rows, text=text, methods=len(rows) // 24, types=types, epoch=epoch)


def check_extension(before, after, methods):
    """Join every newly visible frame to its class, flags and method text."""
    _check(after['rows'].startswith(before['rows']) and after['text'].startswith(before['text'])
           and after['types'] > before['types'] and after['epoch'] != before['epoch']
           and after['methods'] - before['methods'] == len(methods) > 0,
           'Expected an append-only StackWalker extension')
    book = after['text']
    seen = set()
    for uid, method in enumerate(methods, before['methods']):
        cid, member, name, desc, nl, dl, length, flags = unpack_from('<4I4H', after['rows'], uid * 24)
        _check(method['id'] == uid and before['types'] <= cid < after['types']
               and (cid, member, length, flags) == (method['class_id'], method['member_flags'],
                                                    method['code_length'], method['frame_flags'])
               and flags & 0x84 == 4, 'Generated method identity or visibility changed')
        for pos, count, value in ((name, nl, method['name']), (desc, dl, method['descriptor'])):
            stop = pos + 2 * count
            _check(pos % 2 == 0 and pos < stop <= len(book)
                   and book[pos:stop] == value.encode('utf-16-le', 'surrogatepass'),
                   'Frame name or descriptor differs from the generated method')
        seen.add(cid)
    _check(len(seen) == after['types'] - before['types'], 'Missing generated class frames')


def _frames(obj, section, model):
    sid = section['id']
    _check(obj.public.get(FRAME_SYMBOL) == (FRAME_SYMBOL, 0, sid, 0, 2), 'Wrong frame table export')
    strings = 64 + len(model['rows'])
    expected = [(16, 1, 8, ('swgm_rows', 64, sid, 0, 3)),
                (24, 1, 8, ('swgm_utf16', strings, sid, 0, 3))]
    _check(list(obj.relocations(section)) == expected, 'Wrong row or UTF-16 table pointer')
    header = pack('<4s3I2Q2I3Q', b'SWFM', 1, 24, model['methods'], 0, 0,
                  len(model['text']), model['types'], model['epoch'], 0, 0)
    _check(section['size'] == strings + len(model['text']) and obj.bytes(section, 0, 64) == header
           and obj.bytes(section, 64, strings - 64) == model['rows']
           and obj.bytes(section, strings, len(model['text'])) == model['text'],
           'Frame header, method rows or UTF-16 bytes differ')


def _edits(obj, section, data, role, before, after):
    if role == SERVICE:
        for prefix, key in GUARDS:
            code = prefix + pack('<I', before[key])
            _check(data.count(code) == 1, 'Expected a unique StackWalker capacity check')
            yield data.index(code) + len(prefix), pack('<I', after[key])
    else:
        label = obj.public.get(POOL_SYMBOL)
        _check(label and label[2] == section['id'] and label[1] % 8 == 0, 'Wrong StackWalker pool')
        pos = label[1]
        _check(len(data) == pos + 224 and data[pos:pos+16] == pack('<4I', 0x53574750, 1, 1, 128)
               and data[pos+192:pos+200] == pack('<Q', before['epoch']), 'Wrong pool layout or epoch')
        _check((pos + 144, 1, 8, (FRAME_SYMBOL, 0, 0, 0, 2)) in obj.relocations(section)
               and not any(data[pos+144:pos+152]), 'Missing StackWalker metadata reference')
        yield pos + 192, pack('<Q', after['epoch'])


def verify(previous, current, role, before, after):
    """Compare all loadable sections and relocation targets against a linked predecessor."""
    _check(role in (SERVICE, POOL, FRAMES), 'Unexpected StackWalker component')
    target = '.text$mn' if role == SERVICE else '.rdata'
    _check(previous.sections.keys() == current.sections.keys() and previous.public == current.public,
           'StackWalker section or export set changed')
    matches = total = 0
    for sid, left in previous.sections.items():
        right = current.sections[sid]
        _check(all(left[k] == right[k] for k in ('id', 'name', 'flags', 'nrel')),
               'Changed section flags or relocation count')
        if left['name'] == '.debug$S':
            _check(not left['nrel'] and left['flags'] & 0xa2000000 == 0x02000000, 'Loadable debug section')
            continue
        total += left['nrel']
        edit = left['name'] == target
        if edit:
            matches += 1
            flags = 0x60000020 if role == SERVICE else 0x40000040
            _check(left['flags'] & 0xe0000060 == flags and left['start'] and right['start'],
                   'Wrong code or read-only section permissions')
            if role == FRAMES:
                _check(left['nrel'] == 2, 'Expected exactly two frame pointers')
                _frames(previous, left, before)
                _frames(current, right, after)
                continue
        _check(left['size'] == right['size'] and bool(left['start']) == bool(right['start']),
               'Unexpected section size or storage change')
        if not left['start']:
            _check(not left['nrel'] and (not left['size'] or left['name'] == '.bss'),
                   'Unexpected uninitialized storage')
            continue
        refs = list(previous.relocations(left))
        _check(len(refs) == left['nrel'] and refs == list(current.relocations(right)),
               'Changed StackWalker pointer or unwind target')
        expected = bytearray(previous.bytes(left, 0, left['size']))
        if edit:
            for pos, value in _edits(previous, left, expected, role, before, after):
                end = pos + len(value)
                _check(all(p + width <= pos or p >= end for p, _, width, _ in refs),
                       'Relocation through a capacity or generation')
                expected[pos:end] = value
        _check(len(expected) == left['size'] and current.bytes(right, 0, right['size']) == expected,
               'Unexpected StackWalker instruction or payload change')
    _check(matches == 1, 'Expected exactly one target section')
    return total
