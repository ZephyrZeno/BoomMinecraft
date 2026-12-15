"""Verify ordinary Java entry points and pending overrides in linked dispatch tables.

This complements the caller and bridge checks. A table can legitimately point
to an unselected override's fail stop even if that method has no callable
MethodHandle entry. Check both directories in the same image.
"""
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('dispatch_entries_' + name,
                                                  Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DIRECTORY = _load('original-method-group-linked')
TABLES = _load('original-mixed-dispatch-source')
require = DIRECTORY.require


def _code(image, rva, size):
    require(rva > 0 and image.virtual_section(rva, size)['flags'] & 0xa0000000 == 0x20000000,
            'Expected read-only executable code')
    return image.at(rva, size)


def _jump(image, start):
    op = _code(image, start, 1)[0]
    require(op in (0xeb, 0xe9), 'Missing direct entry jump')
    size, fmt = (2, '<b') if op == 0xeb else (5, '<i')
    return start + size + struct.unpack_from(fmt, _code(image, start, size), 1)[0]


def _pending(image, symbols, uid, owner, stub):
    name = f'boom_m{uid}'
    index = stub['row']
    require(stub['symbol'] == name and type(index) is int and index > 0,
            'Invalid diagnostic identity')
    pool = symbols['boom_diagnostic_pool']
    rows = symbols['boom_diagnostic_rows']
    header = struct.unpack('<4IQ2I', image.at(pool, 32))
    require(header[:3] == (0x44535450, 1, 0) and index <= header[3]
            and header[4:] == (image.base + rows, 48, 32), 'Invalid diagnostic directory')
    record = rows + (index - 1) * 48
    values = struct.unpack('<6I3Q', image.at(record, 48))
    require(values[:6] in ((index, 1, owner, uid, 0, 0), (index, 4, owner, uid, 0, 0)),
            'Wrong diagnostic method or class')
    label = name.encode('ascii') + b'\0'
    require(values[6] > image.base and image.at(values[6] - image.base, len(label)) == label,
            'Wrong diagnostic symbol')
    start = symbols[name]
    expected = (b'\x48\x8d\x15' + struct.pack('<i', record - start - 7)
                + b'\x4c\x8d\x05' + struct.pack('<i', pool - start - 14))
    require(_code(image, start, 14) == expected, 'Stop references different diagnostic data')
    helper = _jump(image, start + 14)
    _code(image, helper, 1)
    return helper


def verify(image, symbols, directory, plan, selected, stubs):
    """Require a complete partition of targets, including array defaults.

    Inputs use decimal string IDs for both the selected methods and the
    remaining diagnostic records. Only original non-constructor methods with
    direct entry-to-body jumps are eligible here.
    """
    require(plan['execution_inferred'] is False, 'An unexecuted call plan is required')
    counts = TABLES.verify_linked(image, symbols, plan['tables'], plan['sites'])
    targets = {uid for table in plan['tables'].values()
               for uid in [table['array_target'], *(r['target'] for r in table['rows'])]
               if uid is not None}
    require(targets and all(type(uid) is int and uid >= 0 for uid in targets)
            and selected.keys().isdisjoint(stubs)
            and {str(uid) for uid in targets} == selected.keys() | stubs.keys(),
            'Missing, duplicated or unrelated dispatch targets')
    rows = {row[0]: (i, row) for i, row in enumerate(directory['rows']) if row[0] in targets}
    require(rows.keys() == targets and sum(r[0] in targets for r in directory['rows']) == len(targets),
            'Missing or repeated method directory entry')
    ready = sorted(map(int, selected))
    require(ready, 'At least one selected original method is required')
    entries = DIRECTORY.verify(image, symbols, directory, ready, selected)
    header = image.at(symbols['boom_mhn_call_target_pool'], 128)
    base = struct.unpack_from('<Q', header, 48)[0] - image.base
    starts = {symbols[f'boom_m{uid}'] for uid in targets}
    require(len(starts) == len(targets), 'Aliased method entry')
    frames = {start for start, end, _ in image.frames if end > start}
    bodies = set()
    for entry in entries:
        body = symbols[f"boom_m{entry['UID']}_body"]
        require(entry['state'] == 1 and body in frames and body not in starts and body not in bodies
                and _jump(image, entry['entry_RVA']) == body, 'Entry does not reach its own method body')
        _code(image, body, 1)
        bodies.add(body)
    pending, helpers = [], set()
    for key in sorted(stubs, key=int):
        uid = int(key)
        index, (_, owner, flags, state, method, diagnostic) = rows[uid]
        address = base + index * 32
        require((state, method, diagnostic) == (0, None, None)
                and struct.unpack('<4I2Q', image.at(address, 32)) == (uid, owner, flags, 0, 0, 0),
                'Pending override must have an empty method directory entry')
        helpers.add(_pending(image, symbols, uid, owner, stubs[key]))
        pending.append(dict(UID=uid, Class=owner, row=stubs[key]['row'], row_RVA=address))
    require(len(helpers) <= 1 and not helpers.intersection(starts | bodies),
            'Unexpected stop target')
    return dict(verified=True, dispatch=counts, entries=entries, pending=pending,
                complete=not pending, execution_inferred=False)
