"""Compare linked StackTraceElement directories across an original Java method batch."""
from struct import Struct, pack


POOL = 'boom_stack_trace_elements_pool'
HEADER = Struct('<4I10Q')
ROW = Struct('<4I4Q4I')
TRACE = Struct('<IIQIIQ')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def _read(image, address, size):
    rva = address - image.base
    require(rva > 0 and size > 0 and
            image.virtual_section(rva, size)['flags'] & 0xe0000000 == 0x40000000,
            'Expected immutable stack trace data')
    data = image.at(rva, size)
    require(len(data) == size, 'Truncated stack trace data')
    return data


def _directory(image, symbols):
    start = image.base + symbols[POOL]
    header = HEADER.unpack(_read(image, start, HEADER.size))
    magic, version, count, limit = header[:4]
    require((magic, version, limit) == (0x50455453, 1, 128) and 0 < count <= 1048576
            and header[5] == image.base + symbols['boom_trace_pool']
            and header[9] == start + HEADER.size and header[-2:] == (0, 0),
            'Unexpected stack trace directory header')
    return count, ROW.iter_unpack(_read(image, header[9], ROW.size * count))


def _payload(image, row):
    uid, cid, flags, length, trace, name, lines, file, namesize, filesize, nlines, reserved = row
    require(not reserved and 0 < namesize <= 65535 and filesize <= 65535
            and nlines <= length <= 65535 and bool(lines) == bool(nlines)
            and (file or not filesize) and trace > image.base, 'Invalid stack trace row')
    # The encoder reserves a zero WORD for an empty, present source file name.
    source = _read(image, file, max(1, filesize) * 2) if file else None
    table = _read(image, lines, nlines * 8) if nlines else b''
    return _read(image, name, namesize * 2), source, table


def _original(image, symbols, row, record):
    uid, cid, flags, length, trace = row[:5]
    require((uid, cid, flags, length) == tuple(record[k] for k in ('uid', 'class_id', 'flags', 'code_length'))
            and not flags & ~0x5f and length > 0, 'Different original Java frame')
    require(trace == image.base + symbols[f'boom_trace_method{uid}'], 'Wrong method trace pointer')
    tid, bits, owner, size, class_id, zero = TRACE.unpack(_read(image, trace, TRACE.size))
    require((tid, bits, size, class_id, zero) == (uid, flags, length, cid, 0) and owner > image.base,
            'Wrong trace identity or Code length')
    name, source, table = _payload(image, row)
    filename = record['file_name']
    expected = filename.encode('utf-16le', 'surrogatepass') if filename is not None else None
    require(row[9] == (len(expected) // 2 if expected else 0)
            and source == (b'\0\0' if expected == b'' else expected)
            and name == record['method_name'].encode('utf-16le', 'surrogatepass'),
            'Different frame method name or source file')
    last = -1
    for line in record['lines']:
        require(last < line['pc'] < length and 0 <= line['line'] <= 65535, 'Invalid Java line number table')
        last = line['pc']
    require(table == b''.join(pack('<II', line['pc'], line['line']) for line in record['lines']),
            'Different linked Java line number table')


def verify(previous, previous_symbols, image, symbols, records, added_methods):
    """Derive the delta from two PE files and match all inserted and retained rows."""
    before, old = _directory(previous, previous_symbols)
    after, current = _directory(image, symbols)
    by_uid = {r['uid']: r for r in records}
    require(records and len(by_uid) == len(records) == len(added_methods) == after - before
            and set(added_methods) == by_uid.keys(), 'Incomplete frame batch or invalid directory growth')
    inserted, last = [], -1
    for row in current:
        uid = row[0]
        require(uid > last, 'Duplicate or unordered stack trace method')
        last = uid
        if uid in by_uid:
            _original(image, symbols, row, by_uid[uid])
            inserted.append(uid)
        else:
            retained = next(old, None)
            require(retained and retained[:4] == row[:4] and retained[8:] == row[8:]
                    and _payload(previous, retained) == _payload(image, row), 'Changed retained frame')
    require(next(old, None) is None and inserted == sorted(by_uid), 'Missing retained or inserted frame')
    return dict(verified=True, old_rows=before, STE_rows=after, new_frame_rows=after - before,
                added_UIDs=inserted, execution_inferred=False)
