"""Bind the assembly root snapshot to the directory emitted by ML64."""
from struct import unpack_from


def _check(ok, reason):
    if not ok:
        raise ValueError(reason)


def _location(obj, name, size, section):
    label = obj.public.get(name)
    _check(label and label[0] == name and label[4] == 2, 'Missing exported root symbol ' + name)
    _, pos, sid, _, _ = label
    part = obj.sections[sid]
    _check(part['name'] == section and pos >= 0 and pos % 8 == 0 and pos + size <= part['size'],
           'Invalid root range for ' + name)
    if section == '.rdata':
        _check(part['start'] and part['flags'] & 0xe0000040 == 0x40000040, 'Writable root directory')
    else:
        _check(not part['start'] and not part['nrel'] and part['flags'] & 0xe0000080 == 0xc0000080,
               'Expected writable zeroed root storage')
    return part, pos


def _refs(obj, part, start, length):
    end = start + length
    return [ref for ref in obj.relocations(part) if ref[0] < end and ref[0] + ref[2] > start]


def _counter(obj, symbol):
    part, pos = _location(obj, symbol, 8, '.rdata')
    data = obj.bytes(part, pos, 8)
    _check(len(data) == 8 and not _refs(obj, part, pos, 8), 'Truncated or relocated root count')
    value, = unpack_from('<Q', data)
    _check(value > 0, 'Empty root count')
    return value


def verify(entry, dispatch, classes, spans, *, static_cells, type_capacity, loader_cells, module_cells):
    """Read the four counters and verify the full provider span directory and dynamic bounds."""
    _check(spans and len({symbol for symbol, _ in spans}) == len(spans) and
           all(type(n) is int and n > 0 for _, n in spans), 'Missing or duplicate root span')
    span_count = 'boom_selected_provider_root_span_count'
    cell_count = 'boom_selected_provider_root_cell_count'
    statics = 'boom_probe_static_root_count'
    mirrors = 'boom_java_class_root_count'
    counters = {span_count: _counter(entry, span_count), cell_count: _counter(entry, cell_count),
                statics: _counter(dispatch, statics), mirrors: _counter(classes, mirrors)}
    _check(counters[span_count] == len(spans) and counters[cell_count] == sum(n for _, n in spans),
           'Provider root totals differ')
    length = len(spans) * 16
    part, start = _location(entry, 'boom_selected_provider_root_spans', length, '.rdata')
    _check(entry.public[span_count][1:3] == (start + length, part['id'])
           and entry.public[cell_count][1:3] == (start + length + 8, part['id']),
           'Root counters do not follow the span table')
    refs = _refs(entry, part, start, length)
    _check(len(refs) == len(spans), 'Expected a pointer for every span')
    for index, (symbol, count) in enumerate(spans):
        pos = start + 16 * index
        data = entry.bytes(part, pos, 16)
        ref = refs[index]
        target = entry.public.get(symbol, (symbol, 0, 0, 0, 2))
        _check(len(data) == 16 and unpack_from('<QQ', data) == (0, count)
               and ref == (pos, 1, 8, target),
               'Root address, addend or length differs for ' + symbol)

    _check(all(type(n) is int and n > 0 for n in (static_cells, type_capacity, loader_cells, module_cells))
           and counters[statics] == static_cells
           and counters[mirrors] == type_capacity + loader_cells + module_cells,
           'Static or class root count differs from its storage model')
    _location(dispatch, 'boom_probe_static_roots', static_cells * 8, '.bss')
    block, pos = _location(classes, 'boom_java_class_roots', counters[mirrors] * 8, '.bss')
    # The reverse index following the root span is local to the class object.
    for label, cells, storage in (('boom_java_class_loader_roots', type_capacity, 2),
                                  ('boom_java_class_module_roots', type_capacity + loader_cells, 2),
                                  ('boom_java_class_reverse', counters[mirrors], 3)):
        symbols = [row for row in classes.symbols.values() if row[0] == label]
        _check(symbols == [(label, pos + cells * 8, block['id'], 0, storage)],
               'Wrong Class root boundary for ' + label)
    return counters
