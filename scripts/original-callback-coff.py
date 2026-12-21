"""Verify generated callback receivers before linking the shared dispatch owner.

The callback plan records a source digest for each complete pre-existing
table, and the exact rows to append. Reconstruct the prefix from AMD64 data
and relocations so a shifted slot or a different entry cannot pass merely
because the set of imported method names stayed the same.
"""
from bisect import bisect_right
import hashlib
import re
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


HEADER = struct.Struct('<IIIIQQII')
ROW = struct.Struct('<IIQ')


def _regions(coff, tables):
    ranges, ids = [], set()
    section = None
    for table in tables:
        tid = table['id']
        require(type(tid) is int and tid >= 0 and tid not in ids, 'Duplicate or invalid dispatch table')
        ids.add(tid)
        name, body = f'boom_batch_vtable{tid}', f'boom_batch_vrows{tid}'
        head, rows = coff.public.get(name), coff.public.get(body)
        require(head and rows and head[0] == name and rows[0] == body
                and head[2:] == rows[2:] and head[3:] == (0, 2)
                and head[1] >= 0 and head[1] % 8 == 0 and rows[1] == head[1] + HEADER.size,
                'Missing, misaligned or detached receiver data')
        if section is None:
            section = coff.sections[head[2]]
            require(section['name'] == '.rdata' and section['flags'] & 0xe0000040 == 0x40000040,
                    'Expected readonly initialized dispatch data')
        count = table['new_rows']
        end = rows[1] + count * ROW.size
        require(head[2] == section['id'] and end <= section['size'] and table['appended']
                and count == table['old_rows'] + len(table['appended']) and table['old_rows'] >= 0,
                'Invalid dispatch row interval')
        ranges.append((head[1], end, table, rows))
    ranges.sort(key=lambda r: r[0])
    require(ranges and all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])),
            'Empty or overlapping dispatch tables')
    return section, ranges


def _relocations(coff, section, ranges):
    """Walk a potentially large relocation section only once."""
    starts = [r[0] for r in ranges]
    found = {}
    for pos, kind, width, symbol in coff.relocations(section):
        i = bisect_right(starts, pos + width - 1) - 1
        if i < 0 or pos >= ranges[i][1]:
            continue
        base = ranges[i][0]
        require(kind == 1 and width == 8 and pos not in found and
                (pos - base in (16, 24) or
                 (pos >= base + HEADER.size and (pos - base - HEADER.size) % ROW.size == 8)),
                'Unexpected or duplicate dispatch relocation')
        found[pos] = symbol
    return found


def _pointer(ref):
    if ref is None:
        return '0'
    require(re.fullmatch(r'boom_m[0-9]+', ref[0]) and ref[1:] == (0, 0, 0, 2),
            'Expected an external normal method entry')
    return 'OFFSET ' + ref[0]


def verify(coff, plan):
    """Check the source prefix and all appended receiver/entry pairs in a COFF object."""
    section, regions = _regions(coff, plan['tables'])
    pointers = _relocations(coff, section, regions)
    receivers = set(plan['receivers'])
    require(receivers and len(receivers) == len(plan['receivers']), 'Repeated or missing generated class')
    retained = appended = 0
    targets, seen = set(), set()
    for start, end, table, rows in regions:
        data = coff.bytes(section, start, end - start)
        require(len(data) == end - start, 'Truncated receiver table')
        header = HEADER.unpack_from(data)
        require(header[:6] == (0x56445350, 1, table['new_rows'], 0, 0, 0) and header[7] == 0
                and pointers.pop(start + 16, None) == rows, 'Invalid dispatch header or row pointer')
        array = _pointer(pointers.pop(start + 24, None))
        prefix = (f' QWORD OFFSET {rows[0]},{array}\n DWORD {header[6]},0\n'
                  f'{rows[0]} LABEL BYTE\n')
        digest = hashlib.sha256(prefix.encode('ascii'))
        previous = -1
        for i in range(table['new_rows']):
            offset = HEADER.size + i * ROW.size
            receiver, error, addend = ROW.unpack_from(data, offset)
            target = pointers.pop(start + offset + 8, None)
            require(previous < receiver and addend == 0, 'Unordered receiver or nonzero address addend')
            previous = receiver
            name = _pointer(target)
            if i < table['old_rows']:
                require(receiver not in receivers, 'Generated receiver already in original prefix')
                digest.update(f' DWORD {receiver},{error}\n QWORD {name}\n'.encode('ascii'))
                retained += 1
            else:
                expected = table['appended'][i - table['old_rows']]
                require(receiver in receivers and receiver == expected['receiver'] and error == 0
                        and target and target[0] == 'boom_m' + str(expected['target']),
                        'Wrong generated receiver or target relocation')
                targets.add(target[0])
                seen.add(receiver)
                appended += 1
        require(digest.hexdigest() == table['prefix_sha256'], 'Changed original receiver prefix')
    require(not pointers and seen == receivers, 'Incomplete receiver or relocation coverage')
    return dict(tables=len(regions), retained_rows=retained, added_rows=appended,
                receivers=sorted(receivers), targets=sorted(targets))
