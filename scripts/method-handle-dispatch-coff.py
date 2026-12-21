"""Check the emitted AMD64 MethodHandle directories and receiver dispatch thunks."""
from struct import pack


# Two RIP-relative LEAs load the DSPV table and both Class constraints.
# The last instruction transfers control to the shared receiver check.
THUNK = bytes.fromhex('4c8d0500000000 4c8d0d00000000 e900000000')
LAYOUT = {
    'virtual': (0x4456484d, 'midv_directory_rows', 'midv_constraints_'),
    'interface': (0x4449484d, 'midi_rows', 'midi_constraints_'),
}


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _external(name):
    return name, 0, 0, 0, 2


class _Section:
    def __init__(self, obj, name, size, count):
        candidates = [s for s in obj.sections.values() if s['name'] == name]
        _require(len(candidates) == 1, f'Expected one {name} section')
        section = candidates[0]
        self.sid = section['id']
        access = 0x60000000 if name == '.text$mn' else 0x40000000
        _require(section['flags'] & 0xe0000000 == access and section['size'] == size
                 and section['nrel'] == count, f'Incorrect {name} permissions, length or relocation count')
        self.data = obj.bytes(section, 0, size)
        self.refs = iter(obj.relocations(section))

    def reference(self, at, kind, target):
        _require(next(self.refs, None) == (at, kind, 8 if kind == 1 else 4, target),
                 f'Incorrect relocation at {at} for {target[0]}')


def verify(coff, kind, model):
    """Validate symbols, row order, address addends, tail calls and Win64 unwind records."""
    _require(kind in LAYOUT and model['rows'], 'Unknown or empty dispatch directory')
    magic, label, constraints = LAYOUT[kind]
    rows = model['rows']
    count = len(rows)
    entry = 'boom_mhn_' + kind + '_dispatch_'
    directory = entry + 'directory'
    data = _Section(coff, '.rdata', 64 + count * 32, 3 + 3 * count)
    code = _Section(coff, '.text$mn', count * len(THUNK), 3 * count)
    frames = _Section(coff, '.pdata', 12 * count, 3 * count)
    unwind = _Section(coff, '.xdata', 4 * count, 0)
    _require(len(coff.public) == count + 1 and
             coff.public.get(directory) == (directory, 0, data.sid, 0, 2), 'Invalid directory exports')
    header = pack('<4I5Q2I', magic, 1, 64, count, 0, 0, 0, model['source_epoch'],
                  model['namespace_token'], model['type_capacity'], model['method_capacity'])
    _require(data.data[:64] == header, 'Wrong dispatch namespace or header addend')
    data.reference(16, 1, _external('boom_mhn_method_pool'))
    data.reference(24, 1, _external('boom_mhn_virtual_pool'))
    data.reference(32, 1, (label, 64, data.sid, 0, 3))
    _require(code.data == THUNK * count and unwind.data == pack('<I', 1) * count,
             'Dispatch instructions or leaf unwind bytes changed')
    previous = -1
    tables = set()
    for i, row in enumerate(rows):
        uid, holder, tid = row['method_uid'], row['holder'], row['table_id']
        _require(previous < uid < model['method_capacity'] and 0 <= holder < model['type_capacity']
                 and tid not in tables and 0 <= tid < 1 << 32, 'Unordered or duplicate dispatch identity')
        previous = uid
        tables.add(tid)
        name = entry + str(uid)
        procedure = (name, i * len(THUNK), code.sid, 32, 2)
        _require(coff.public.get(name) == procedure, 'Wrong exported procedure offset')
        at = 64 + i * 16
        _require(data.data[at:at + 16] == pack('<IIQ', uid, 0, 0), 'Incorrect declaration UID or pointer')
        data.reference(at + 8, 1, procedure)
        start = procedure[1]
        code.reference(start + 3, 4, _external('boom_batch_vtable' + str(tid)))
        code.reference(start + 10, 4, (constraints + str(uid), at + count * 16, data.sid, 0, 3))
        code.reference(start + 15, 4, _external('boom_batch_virtual_invoke'))
        pos = i * 12
        _require(frames.data[pos:pos + 12] == pack('<III', 0, len(THUNK), i * 4), 'Incorrect runtime function extent')
        frames.reference(pos, 3, procedure)
        frames.reference(pos + 4, 3, procedure)
        frames.reference(pos + 8, 3, ('$xdatasym', 0, unwind.sid, 0, 3))
    base = 64 + count * 16
    _require(data.data[base:] == bytes(count * 16), 'Nonzero Class constraint addend')
    for i, row in enumerate(rows):
        symbol = _external('boom_t' + str(row['holder']))
        data.reference(base + 16 * i, 1, symbol)
        data.reference(base + 16 * i + 8, 1, symbol)
    for section in (data, code, frames, unwind):
        _require(next(section.refs, None) is None, 'Unexpected trailing relocation')
    return dict(rows=count, code_bytes=len(code.data), relocations=9 * count + 3, unwind_records=count)
