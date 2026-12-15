"""Verify ordinary Java entry points and pending overrides in linked dispatch tables.

This complements the caller and bridge checks. A table can legitimately point
to an unselected override's fail stop even if that method has no callable
MethodHandle entry. Check both directories in the same image.
"""
import importlib.util
from pathlib import Path
import re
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


def instance_entry(image, symbols, uid, flags, frames):
    """Check the entry emitted for an instance method by compiler/monitors.rs."""
    name = f'boom_m{uid}'
    start, body = symbols[name], symbols[name + '_body']
    require(not flags & 0x8 and body in frames and start != body, 'Expected an instance method body')
    _code(image, body, 1)
    if not flags & 0x20:
        require(_jump(image, start) == body, 'Wrong instance method body')
        return 'jump'

    # Context32 keeps the receiver and return value across the two monitor calls.
    # Match both error branches as well as the normal acquire / call / release path.
    require(start in frames, 'Missing synchronized entry frame')
    code = bytearray()

    def emit(hex_bytes):
        code.extend(bytes.fromhex(hex_bytes))

    def relative(prefix, dest):
        emit(prefix)
        code.extend(struct.pack('<i', symbols[dest] - (start + len(code) + 4)))

    emit('4883ec58 48894c2430 4889542438 488b02 4889442440')
    relative('488b0d', 'boom_heap_ptr')
    emit('488bd0 4c8b442430')
    relative('e8', 'boom_monitor_enter')
    emit('85c0 7535 488b4c2430 488b542438')
    relative('e8', name + '_body')
    emit('4889442448')
    relative('488b0d', 'boom_heap_ptr')
    emit('488b542440 4c8b442430')
    relative('e8', 'boom_monitor_exit')
    emit('85c0 7507 488b442448 eb1f')
    emit('488b4c2430 833910 7413 c7410400000000 c74108')
    code.extend(struct.pack('<I', uid))
    relative('e8', 'boom_exception_materialize')
    emit('33c0 4883c458 c3')
    require(_code(image, start, len(code)) == code, 'Wrong synchronized instance method envelope')
    return 'synchronized'


def pending_kinds(source, stubs):
    """Bind diagnostic categories to the supplied assembly before checking the PE."""
    wanted = {stub['row']: int(uid) for uid, stub in stubs.items()}
    require(len(wanted) == len(stubs), 'Repeated diagnostic record')
    found = {}
    for match in re.finditer(r'^boom_diagnostic_row(\d+) DWORD (\d+),(\d+),(\d+),(\d+),0,0\r?$', source, re.M):
        index = int(match[1])
        if index not in wanted:
            continue
        row, kind, owner, uid = map(int, match.groups()[1:])
        require(index == row and uid == wanted[index] and uid not in found and kind in (1, 2, 4),
                'Diagnostic source row mismatch')
        found[uid] = owner, kind
    require(len(found) == len(wanted), 'Missing diagnostic source row')
    return found


def _pending(image, symbols, uid, owner, stub, *, source_row=None):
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
    if source_row is not None:
        require(source_row[0] == owner and source_row[1] in (1, 2, 4), 'Wrong diagnostic source owner or kind')
    kinds = (source_row[1],) if source_row is not None else (1, 4)
    require(values[1] in kinds and values[:6] == (index, values[1], owner, uid, 0, 0),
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


def verify_mixed(image, symbols, directory, plan, selected, generated, stubs,
                 diagnostic_source, *, retained_diagnostics=()):
    """Check dispatch and MethodHandle entries for one complete mixed target set.

    Some previously compiled original overrides still have a diagnostic slot
    in the handle directory. Only allow those explicitly carried over from the
    parent image. Always check their direct entry and exclude them from ready.
    """
    require(plan['execution_inferred'] is False, 'An unexecuted call plan is required')
    dispatch = TABLES.verify_linked(image, symbols, plan['tables'], plan['sites'])
    targets = {uid for table in plan['tables'].values()
               for uid in [table['array_target'], *(r['target'] for r in table['rows'])]
               if uid is not None}
    require(targets and all(type(uid) is int and uid >= 0 for uid in targets)
            and {str(uid) for uid in targets} == selected.keys() | generated.keys() | stubs.keys()
            and len(targets) == len(selected) + len(generated) + len(stubs),
            'Mixed target inventory must be complete and disjoint')
    retained = set(retained_diagnostics)
    require(len(retained) == len(retained_diagnostics)
            and all(type(uid) is int and str(uid) in selected for uid in retained),
            'Only distinct original methods can retain handle diagnostics')
    require(directory['schema'] == 'mhn_raw_Java_call_target_source_v1'
            and (directory['ABI'], directory['pool_bytes'], directory['row_bytes']) == (1, 128, 32),
            'Unknown method directory layout')
    header = image.at(symbols['boom_mhn_call_target_pool'], 128)
    base = struct.unpack_from('<Q', header, 48)[0] - image.base
    require(base > 0 and base % 8 == 0 and struct.unpack_from('<4I', header)
            == (0x5443484D, 1, 128, len(directory['rows'])), 'Wrong method directory')
    entries = {symbols[f'boom_m{uid}'] for uid in targets}
    bodies = {symbols[f'boom_m{key}_body'] for key in selected.keys() | generated.keys()}
    require(len(entries) == len(targets) and len(bodies) == len(selected) + len(generated)
            and not entries & bodies, 'Aliased dispatch entry or body')
    frames = {a for a, b, _ in image.frames if a < b}
    kinds = pending_kinds(diagnostic_source, stubs)
    seen, helpers = set(), set()
    synchronized, jumps, unbound = [], [], []
    for index, (uid, owner, flags, state, method, diagnostic) in enumerate(directory['rows']):
        if uid not in targets:
            continue
        require(uid not in seen, 'Repeated dispatch target in method directory')
        seen.add(uid)
        key, name = str(uid), f'boom_m{uid}'
        address = image.base + symbols[name]
        require(state in (0, 1, 2) and (method, diagnostic) ==
                ((None, None), (name, None), (None, name))[state],
                'Wrong target directory symbol')
        pointers = address if state == 1 else 0, address if state == 2 else 0
        record = image.at(base + index * 32, 32)
        require(struct.unpack('<4I2Q', record) == (uid, owner, flags, state, *pointers),
                'Wrong linked directory entry for ' + name)
        if key in stubs:
            require(state != 1, 'Diagnostic stub marked ready')
            if state == 0:
                unbound.append(uid)
            helpers.add(_pending(image, symbols, uid, owner, stubs[key], source_row=kinds[uid]))
            continue
        require(state == (2 if uid in retained else 1), 'Unexpected handle readiness')
        if key in generated:
            require(generated[key]['holder'] == owner, 'Wrong generated receiver owner')
        else:
            item = selected[key]
            require(item['class_id'] == owner and item['name'] not in ('<init>', '<clinit>')
                    and item['code_sha256'] and item['source_sha256'], 'Wrong original receiver owner')
        kind = instance_entry(image, symbols, uid, flags, frames)
        (jumps if kind == 'jump' else synchronized).append(uid)
    require(seen == targets, 'Missing dispatch target in method directory')
    require(len(helpers) <= 1 and not helpers & (entries | bodies), 'Unexpected diagnostic helper')
    return dict(verified=True, dispatch=dispatch, targets=len(targets),
                direct_entry_jumps=len(jumps), synchronized_entries=sorted(synchronized),
                generated_overrides=len(generated), ready_handle_entries=len(bodies) - len(retained),
                retained_handle_diagnostics=sorted(retained), unbound_handle_entries=sorted(unbound),
                retained_dispatch_diagnostics=len(stubs), complete=not stubs and not retained,
                execution_inferred=False)


def verify(image, symbols, directory, plan, selected, stubs, *, diagnostic_source=None):
    """Require a complete partition of targets, including array defaults.

    Inputs use decimal string IDs for both the selected methods and the
    remaining diagnostic records. Only original non-constructor methods with
    a jump or an instance monitor envelope are eligible here.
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
        require(entry['state'] == 1 and body not in starts and body not in bodies,
                'Entry does not reach its own method body')
        instance_entry(image, symbols, entry['UID'], rows[entry['UID']][1][2], frames)
        bodies.add(body)
    pending, helpers = [], set()
    kinds = pending_kinds(diagnostic_source, stubs) if diagnostic_source is not None else {}
    for key in sorted(stubs, key=int):
        uid = int(key)
        index, (_, owner, flags, state, method, diagnostic) = rows[uid]
        address = base + index * 32
        require((state, method, diagnostic) == (0, None, None)
                and struct.unpack('<4I2Q', image.at(address, 32)) == (uid, owner, flags, 0, 0, 0),
                'Pending override must have an empty method directory entry')
        helpers.add(_pending(image, symbols, uid, owner, stubs[key], source_row=kinds.get(uid)))
        pending.append(dict(UID=uid, Class=owner, row=stubs[key]['row'], row_RVA=address))
    require(len(helpers) <= 1 and not helpers.intersection(starts | bodies),
            'Unexpected stop target')
    return dict(verified=True, dispatch=counts, entries=entries, pending=pending,
                complete=not pending, execution_inferred=False)
