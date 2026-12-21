"""Verify every DSPV receiver row across the objects supplying MethodHandle dispatch.

For retained tables compare the full prefix to the last linked image, including
previously generated receivers. Original declarations and new callback records
have independent source models. Rows that signal a Java error keep null targets.
"""
from bisect import bisect_right
from struct import Struct


HEADER = Struct('<4I2Q2I')
ROW = Struct('<2IQ')


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _regions(obj, tables):
    intervals = []
    section = None
    for key, table in tables.items():
        name = 'boom_batch_vtable' + key
        head = obj.public.get(name)
        _check(head and head[0] == name and head[3:] == (0, 2) and key == str(table['id'])
               and head[1] >= 0 and head[1] % 8 == 0, 'Missing or misaligned DSPV header')
        if section is None:
            section = obj.sections[head[2]]
            _check(section['name'] == '.rdata' and section['flags'] & 0xe0000040 == 0x40000040,
                   'Expected a read-only table owner')
        pos = head[1]
        _check(head[2] == section['id'] and pos + HEADER.size <= section['size'], 'Detached DSPV header')
        header = HEADER.unpack(obj.bytes(section, pos, HEADER.size))
        count = header[2]
        end = pos + HEADER.size + count * ROW.size
        _check(header == (0x56445350, 1, count, 0, 0, 0, table['array_error'], 0)
               and end <= section['size'], 'Invalid receiver table size, addends or array error')
        intervals.append((pos, end, key, count))
    intervals.sort()
    _check(intervals and all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])),
           'Missing or overlapping dispatch tables')
    return section, intervals


def _addresses(obj, section, regions):
    starts = [r[0] for r in regions]
    pointers = {}
    for pos, kind, width, target in obj.relocations(section):
        index = bisect_right(starts, pos + width - 1) - 1
        if index >= 0 and pos < regions[index][1]:
            _check((kind, width) == (1, 8) and pos not in pointers,
                   'Unexpected relocation width, kind or duplicate in DSPV')
            pointers[pos] = target
    return pointers


def _method(symbol):
    if symbol is None:
        return None
    name = symbol[0]
    suffix = name.removeprefix('boom_m')
    _check(name.startswith('boom_m') and suffix.isascii() and suffix.isdecimal()
           and str(int(suffix)) == suffix and symbol[1:] == (0, 0, 0, 2),
           'Expected an external Java method entry')
    return int(suffix)


def verify(obj, tables, retained, additions, image, symbols, *, type_capacity, method_capacity):
    """Check one object. Symbol values are image-relative addresses in the previous PE."""
    section, regions = _regions(obj, tables)
    pointers = _addresses(obj, section, regions)
    original = generated = appended = errors = 0

    def address(uid):
        if uid is None:
            return 0
        name = 'boom_m' + str(uid)
        _check(name in symbols, 'Previous method provider is missing')
        return image.base + symbols[name]

    for start, end, key, count in regions:
        table = tables[key]
        specification = table['rows']
        extra = additions.get(key, ())
        rows = start + HEADER.size
        data = obj.bytes(section, rows, end - rows)
        rowptr = pointers.pop(start + 16, None)
        _check((count == 0 and rowptr is None) or
               (rowptr and rowptr[:4] == ('boom_batch_vrows' + key, rows, section['id'], 0)
                and rowptr[4] in (2, 3)), f'Wrong receiver array address for table {key}')
        array = _method(pointers.pop(start + 24, None))
        _check(array == table['array_target'] and (array is None) == bool(table['array_error'])
               and (array is None or array < method_capacity), 'Wrong array dispatch target')
        old_rows = None
        prior_count = len(specification)
        if key in retained:
            name = 'boom_batch_vtable' + key
            _check(name in symbols, 'Missing linked DSPV table')
            rva = symbols[name]
            header = HEADER.unpack(image.at(rva, HEADER.size))
            prior_count = header[2]
            pointer = header[4]
            _check(len(specification) <= prior_count <= count
                   and header == (0x56445350, 1, prior_count, 0, pointer, address(array), table['array_error'], 0)
                   and (pointer == image.base + rva + HEADER.size or not prior_count and not pointer),
                   'Invalid previous receiver table or array fallback')
            old_rows = image.at(rva + HEADER.size, prior_count * ROW.size) if prior_count else b''
        _check(count == prior_count + len(extra), f'Incomplete receiver table {key}')
        last = -1
        for index, (receiver, error, addend) in enumerate(ROW.iter_unpack(data)):
            uid = _method(pointers.pop(rows + ROW.size * index + 8, None))
            _check(last < receiver < type_capacity and not addend and (uid is None) == bool(error)
                   and (uid is None or uid < method_capacity), f'Bad receiver or target in table {key}')
            last = receiver
            if index < len(specification):
                item = specification[index]
                _check((receiver, error, uid) == (item['receiver'], item['error'], item['target']),
                       f'Original receiver changed in table {key}')
                original += 1
            elif index < prior_count:
                generated += 1
            else:
                item = extra[index - prior_count]
                _check((receiver, error, uid) == (item['receiver'], 0, item['target']),
                       f'Wrong generated callback in table {key}')
                appended += 1
            if old_rows is not None and index < prior_count:
                _check(ROW.unpack_from(old_rows, index * ROW.size) == (receiver, error, address(uid)),
                       f'Linked receiver or method changed in table {key}')
            errors += bool(error)
    _check(not pointers, 'Relocation outside expected DSPV pointer fields')
    return dict(tables=len(tables), original=original, generated=generated, appended=appended, errors=errors)
