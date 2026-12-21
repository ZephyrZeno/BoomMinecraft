"""Verify the immutable MHVR, UFST and UAIP tables in unlinked AMD64 COFF.

A pointer consists of the bytes of its addend and exactly one ADDR64 relocation.
Check both, including null cells which must have no relocation.
"""
from struct import Struct, pack


def require(ok, message):
    if not ok:
        raise ValueError(message)


def external(name):
    return name, 0, 0, 0, 2


class _Table:
    def __init__(self, obj, symbols, length):
        pool = obj.public.get(next(iter(symbols)))
        require(pool and pool[2] in obj.sections, 'Missing directory section')
        section = obj.sections[pool[2]]
        require(section['name'] == '.rdata' and section['flags'] & 0xe0000040 == 0x40000040
                and section['size'] == length, 'Incorrect readonly directory extent')
        self.labels = {name: (name, pos, section['id'], 0, 2) for name, pos in symbols.items()}
        require(obj.public == self.labels, 'Unexpected directory public offsets')
        self.data = obj.bytes(section, 0, length)
        require(len(self.data) == length, 'Truncated directory section')
        self.refs = iter(obj.relocations(section))

    def pointer(self, pos, name):
        expected = self.labels.get(name, external(name))
        require(next(self.refs, None) == (pos, 1, 8, expected), 'Incorrect directory address relocation')

    def finish(self):
        require(next(self.refs, None) is None, 'Extra directory relocation')


def virtual(obj, model, previous):
    rows, selectors = model['rows'], model['selectors']
    counts = model['counts']
    start = 128 + 32 * len(rows)
    table = _Table(obj, dict(boom_mhn_virtual_pool=0, boom_mhn_virtual_rows=128,
                             boom_mhn_virtual_selectors=start), start + 16 * len(selectors))
    require(len(rows) == model['original_method_capacity'] and table.data[:128] == pack(
        '<4I6Q8I4Q', 0x5256484d, 1, 128, len(rows), 0, 0, 0, 0, model['source_epoch'],
        model['namespace_token'], 32, len(selectors), 16, model['original_Class_count'],
        counts['supported'], counts['virtual'], counts['direct'], 1, 0, 0, 0, 0), 'Bad MHVR header')
    for i, name in enumerate(('boom_mhn_method_pool', 'boom_normal_method_pool',
                              'boom_mhn_virtual_rows', 'boom_mhn_virtual_selectors')):
        table.pointer(16 + i * 8, name)
    retained = previous['rows']
    require(len(retained) == previous['original_method_capacity'] <= len(rows)
            and previous['selectors'] == selectors, 'Changed virtual directory baseline')
    record = Struct('<4Iq2I')
    for uid, row in enumerate(rows):
        # Previously reserved slots are entirely zero. They cannot be claimed
        # by this batch, and every new entry must carry its actual UID.
        known = uid < len(retained)
        require((not known or row == retained[uid]) and (uid == row[0] or (known and not any(row)))
                and record.unpack_from(table.data, 128 + 32 * uid) == (*row, 0),
                'Changed method identity or selector index')
    selector = Struct('<4I')
    for i, row in enumerate(selectors):
        require(selector.unpack_from(table.data, start + 16 * i) == tuple(row),
                'Changed virtual selector')
    table.finish()
    return len(rows)


def static(obj, model):
    rows = model['rows']
    table = _Table(obj, dict(boom_unsafe_static_pool=0, boom_unsafe_static_rows=128),
                   128 + 48 * len(rows))
    header = pack('<4I7Q6I', 0x54534655, 1, 128, model['field_capacity'], *([0] * 7),
                  len(rows), 48, model['type_capacity'], model['root_cells'], 0, 0)
    require(table.data[:128] == header + bytes.fromhex(model['source_sha256']),
            'Wrong static directory header or storage source')
    for i, name in enumerate(('boom_java_unsafe_field_pool', 'boom_unsafe_static_rows',
                              'boom_probe_static_roots', 'boom_probe_static_root_count',
                              'boom_java_class_pool', 'boom_runtime_type_map', 'boom_heap_ptr')):
        table.pointer(16 + 8 * i, name)
    field = Struct('<6IQ2IQ')
    for i, row in enumerate(rows):
        at = 128 + 48 * i
        require(field.unpack_from(table.data, at) == (
            row['field_id'], row['holder'], row['field_index'], row['kind'], row['width'],
            int(row['reference']), 0, row['root_index'], row['access'], row['original_Field64_offset']),
            'Static field or root index differs')
        table.pointer(at + 24, row['storage_symbol'])
        table.pointer(at + 40, row['original_Field64_symbol'])
    table.finish()
    return len(rows)


def allocation(obj, model, runtime_rows):
    index, types = model['index'], model['type_IDs']
    table = _Table(obj, {model['pool_symbol']: 0, model['index_symbol']: 192}, 192 + 8 * len(index))
    require(len(index) == model['type_capacity'] and table.data[:192] == pack(
        '<4I19Q6I', 1346978133, 1, 192, len(index), *([0] * 17), model['source_epoch'],
        model['namespace_token'], types['Unsafe'], types['Class'], types['InstantiationException'],
        types['IllegalAccessException'], 1, 0), 'Incorrect allocation policy or namespace')
    pointers = {int(k): v for k, v in model['pointer_fields'].items()}
    for at in range(16, 152, 8):
        table.pointer(at, pointers[at])
    require(len(runtime_rows) == model['original_runtime_row_count'], 'Wrong runtime table size')
    referenced = {row['type_id']: 40 * i for i, row in enumerate(runtime_rows) if row['kind'] == 0}
    require(len(referenced) == model['normal_runtime_rows'] == sum(x is not None for x in index),
            'Incorrect normal runtime count')
    word = Struct('<Q')
    for tid, offset in enumerate(index):
        at = 192 + tid * 8
        require(offset == referenced.get(tid) and word.unpack_from(table.data, at)[0] == (offset or 0),
                'Allocation index does not address the selected RuntimeRow40')
        if offset is not None:
            table.pointer(at, model['rows_symbol'])
    table.finish()
    return len(index)
