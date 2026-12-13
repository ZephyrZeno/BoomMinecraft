"""Verify linked Java exception tables against the original Code projections."""
import struct


HEADER = struct.Struct('<4I3Q')
ROW = struct.Struct('<4IQ')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(image, symbols, methods, selected, *, expected_uids, throwable_id):
    """Read each complete handler table from this image in JVM search order."""
    ids = list(expected_uids)
    require(ids and all(type(uid) is int and uid >= 0 for uid in ids)
            and len(ids) == len(set(ids)), 'Expected unique handler method IDs')
    require(len(methods) == len(ids) and {m['UID'] for m in methods} == set(ids),
            'Incomplete or duplicate handler method')
    require(type(throwable_id) is int and throwable_id >= 0, 'Invalid Throwable type ID')

    def rva(name):
        value = symbols.get(name)
        require(type(value) is int and value > 0, 'Missing linked symbol ' + name)
        return value

    type_map = image.base + rva('boom_runtime_type_map')
    throwable = image.base + rva(f'boom_t{throwable_id}')
    spans = []
    count = 0
    for method in methods:
        uid = method['UID']
        selected_method = selected.get(str(uid))
        require(selected_method and selected_method['source_sha256'] == method['original_Class']['sha256']
                and selected_method['code_sha256'] == method['Code_SHA256']
                and method['Code_SHA256'] and method['original_Class']['sha256'],
                'Handler method differs from the selected original Class or Code')
        handlers = method['handlers']
        require(handlers, 'Empty exception table')
        start = rva(f'boom_handlers{uid}')
        size = HEADER.size + len(handlers) * ROW.size
        section = image.virtual_section(start, size)
        require(start % 8 == 0 and not section['flags'] & 0xA0000000,
                'Expected aligned read-only exception metadata')
        spans.append((start, start + size))
        data = image.at(start, size)
        require(len(data) == size and HEADER.unpack_from(data) == (
            0x45584348, 1, len(handlers), 0, image.base + start + HEADER.size, type_map, throwable),
            'Linked exception table header differs')
        for index, handler in enumerate(handlers):
            cid = handler['catch_type_id']
            if cid is None:
                require(handler['catch_type'] is None and handler['catch_origin'] is None,
                        'Catch-all must have no resolved type')
                catch = 0
            else:
                origin = handler['catch_origin']
                require(type(cid) is int and cid >= 0 and origin and origin['sha256']
                        and origin['binary_name'].replace('.', '/') == handler['catch_type'],
                        'Catch type differs from its resolved Class')
                catch = image.base + rva(f'boom_t{cid}')
            row = ROW.unpack_from(data, HEADER.size + index * ROW.size)
            require(handler['start'] < handler['end'] and row == (
                handler['start'], handler['end'], handler['target'], 0, catch),
                'Linked exception handler range, order, destination or type differs')
            count += 1
    spans.sort()
    require(all(end <= following for (_, end), (following, _) in zip(spans, spans[1:])),
            'Overlapping exception tables')
    return count
