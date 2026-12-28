"""Verify generated callback receivers across their assembled dispatch owners.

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
    # Separately emitted interface tables may keep their row label file-local.
    # Only accept a named, defined COFF static in the same object as the header.
    private = {f"boom_batch_vrows{t['id']}" for t in tables} - coff.public.keys()
    local = {}
    if private:
        for symbol in getattr(coff, 'symbols', {}).values():
            name = symbol[0]
            if name in private:
                require(name not in local and symbol[2] > 0 and symbol[3:] == (0, 3),
                        'Ambiguous or invalid local row label')
                local[name] = symbol
    section = None
    for table in tables:
        tid = table['id']
        require(type(tid) is int and tid >= 0 and tid not in ids, 'Duplicate or invalid dispatch table')
        ids.add(tid)
        name, body = f'boom_batch_vtable{tid}', f'boom_batch_vrows{tid}'
        head, rows = coff.public.get(name), coff.public.get(body, local.get(body))
        require(head and rows and head[0] == name and rows[0] == body
                and head[2] == rows[2] and head[3:] == (0, 2)
                and (body in local or rows[3:] == (0, 2))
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


def _receivers(plan):
    receivers = set(plan['receivers'])
    require(receivers and len(receivers) == len(plan['receivers']), 'Repeated or missing generated class')
    return receivers


def verify(coff, plan):
    """Check the source prefix and all appended receiver/entry pairs in a COFF object."""
    receivers = _receivers(plan)
    return _verify(coff, plan['tables'], receivers, receivers)


def _verify(coff, tables, receivers, expected_receivers):
    section, regions = _regions(coff, tables)
    pointers = _relocations(coff, section, regions)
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
    require(not pointers and seen == expected_receivers, 'Incomplete receiver or relocation coverage')
    return dict(tables=len(regions), retained_rows=retained, added_rows=appended,
                receivers=sorted(seen), targets=sorted(targets))


def verify_owners(objects, plan):
    """Find the defining object of every requested table and verify each owner once."""
    receivers = _receivers(plan)
    grouped = {}
    ids = set()
    for table in plan['tables']:
        tid = table['id']
        require(type(tid) is int and tid >= 0 and tid not in ids, 'Duplicate or invalid dispatch table')
        ids.add(tid)
        label = f'boom_batch_vtable{tid}'
        owners = [role for role, obj in objects.items() if label in obj.public]
        require(len(owners) == 1, f'Expected exactly one owner of {label}')
        grouped.setdefault(owners[0], []).append(table)

    reports, seen, targets = {}, set(), set()
    for role, tables in grouped.items():
        selected = {r['receiver'] for table in tables for r in table['appended']}
        # A receiver generated for a different interface must also be absent
        # from this owner's retained rows.
        result = _verify(objects[role], tables, receivers, selected)
        seen.update(result['receivers'])
        targets.update(result['targets'])
        reports[role] = dict(result, table_ids=sorted(t['id'] for t in tables))
    require(seen == receivers, 'Incomplete generated receiver coverage across objects')
    return dict(owners=reports, tables=len(ids), receivers=sorted(seen), targets=sorted(targets),
                retained_rows=sum(r['retained_rows'] for r in reports.values()),
                added_rows=sum(r['added_rows'] for r in reports.values()))
