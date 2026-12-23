"""Check the linked reflection directory for newly compiled original constructors."""
from hashlib import sha256
import importlib.util
import re
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRIES = _load('original-dispatch-entries-linked')
CLOSURE = _load('original-entry-closure')
TABLE = 'boom_provider_constructor_selected_sites'


def require(value, message):
    if not value:
        raise ValueError(message)


def _check_replay(row, identity, method, unit):
    """Bind a formerly uncompiled slot to its qualified Code and paired assembly."""
    require(CLOSURE._paired_method(method, unit) == identity
            and unit['canonical_assembly']['digest']['sha256'] == method['assembly_SHA256']
            and unit['object']['path'] != unit['canonical_object']['path'],
            'Constructor replay lacks a matching object pair')
    require(type(method['Class']) is int and type(method['declared_slot']) is int
            and method['declared_slot'] == row['slot'] and type(method['access']) is int
            and method['access'] == row['modifiers'] and not method['access'] & (0x8 | 0x100 | 0x400)
            and re.fullmatch('[0-9a-f]{64}', method['Class_SHA256'] or '')
            and method['Code_hex'] and sha256(bytes.fromhex(method['Code_hex'])).hexdigest() == row['code_sha256'],
            'Constructor replay changed Class, slot, access or Code')


def plan(directory, update, selected, uids, *, replayed=()):
    """Bind each constructor to a CINV record, preserving the original emission flags.

    For targets absent from the initial compilation, pass exactly one (method,
    unit) pair from a verified replay per newly ready slot. Linked entry and
    unwind checks still apply to all slots in verify().
    """
    ids = set(uids)
    require(ids and len(ids) == len(uids) and update['verified'] and
            update['all_old_Java_and_initialization_PROCs_preserved'],
            'Verified distinct constructor additions required')
    indices = update['added_ready_indices']
    require(indices == sorted(set(indices)) and not ids.intersection(update['pending_method_UIDs']),
            'Duplicate or pending constructor entry')
    pairs = {}
    for method, unit in replayed:
        uid = method['UID']
        require(type(uid) is int and uid in ids and uid not in pairs, 'Unexpected or duplicate constructor replay')
        pairs[uid] = (method, unit)
    sites, symbols = [], {TABLE}
    for index in indices:
        require(type(index) is int and 0 <= index < len(directory['records']), 'Invalid constructor index')
        row = directory['records'][index]
        uid, cid = row['method'], row['owner']
        identity = selected.get(str(uid))
        require(uid in ids and row['available'] is True and type(row['target_emitted']) is bool
                and identity == dict(class_id=cid, name='<init>', descriptor=row['descriptor'],
                                     source_sha256=row['source_sha256'], code_sha256=row['code_sha256']),
                'Constructor directory and original Code selection differ')
        require((uid in pairs) == (not row['target_emitted']), 'Missing or redundant constructor replay')
        if uid in pairs:
            _check_replay(row, identity, *pairs[uid])
        sites.append(dict(index=index, row=row))
        symbols.update((f'boom_m{uid}', f'boom_m{uid}_body', f'boom_layout{cid}', f'boom_class{cid}'))
        symbols.update(f"boom_t{p['type_id']}" for p in row['parameters'] if p['kind'] == 8)
    require(len(sites) == len(ids) and {s['row']['method'] for s in sites} == ids,
            'Exactly one new directory record per selected constructor required')
    result = dict(sites=sites, symbols=sorted(symbols))
    if pairs:
        result['replayed_methods'] = sorted(pairs)
    return result


def verify(image, symbols, model):
    """Check the actual entry, target, owner, parameter order and immutable table data."""
    def va(name):
        rva = symbols.get(name)
        require(rva and rva > 0, 'Missing constructor symbol ' + name)
        return image.base + rva

    def read(rva, size):
        require(rva > 0 and rva % 8 == 0 and not image.virtual_section(rva, size)['flags'] & 0xa0000000,
                'Expected read-only aligned constructor metadata')
        return image.at(rva, size)

    spans, results = [], []
    frames = {start for start, end, _ in image.frames if 0 < start < end}
    for item in model['sites']:
        index, row = item['index'], item['row']
        uid, cid, params = row['method'], row['owner'], row['parameters']
        entry = va(TABLE) - image.base + 16 * index
        pointer, pending = struct.unpack('<2Q', read(entry, 16))
        require(pointer > image.base and not pending, 'Unbound or pending constructor')
        start = pointer - image.base
        size = 64 + 16 * len(params)
        block = read(start, size)
        target = va(f'boom_m{uid}')
        require(struct.unpack_from('<6I4Q2I', block) == (
            0x564e4943, 1, cid, len(params), int(row['noninstantiable']), 0, va(f'boom_layout{cid}'),
            va(f'boom_class{cid}'), target, pointer + 64 if params else 0, uid, 0),
            'Linked constructor identity differs')
        for position, p in enumerate(params):
            kind, ty = p['kind'], p['type_id']
            require(struct.unpack_from('<2IQ', block, 64 + 16 * position) ==
                    (kind, ty, va(f'boom_t{ty}') if kind == 8 else 0), 'Constructor parameter differs')
        # Pending stubs are executable too. Follow the compiled entry all the
        # way to the corresponding Java body with a real unwind record.
        va(f'boom_m{uid}_body')
        require(ENTRIES.instance_entry(image, symbols, uid, 0, frames) == 'jump',
                'Expected a direct constructor entry')
        spans.extend(((entry, entry + 16), (start, start + size)))
        results.append(dict(UID=uid, slot_RVA=entry, record_RVA=start, size=size,
                            entry_RVA=target - image.base))
    spans.sort()
    require(results and all(a[1] <= b[0] for a, b in zip(spans, spans[1:])),
            'Missing or overlapping constructor records')
    return results
