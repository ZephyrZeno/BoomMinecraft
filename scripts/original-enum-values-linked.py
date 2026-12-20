"""Check original enum values() calls, clone adapters and casts in a linked x64 image.

The requests come from original-enum-values-source. Only the first target
was observed. Linking a peer provides no evidence that it was executed.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('enum_calls', Path(__file__).with_name('original-dispatch-callers-linked.py'))
CALLS = module_from_spec(spec)
spec.loader.exec_module(CALLS)
require = CALLS.require


def _rel32(data, base, opcode, target):
    """Match one instruction with the required RIP-relative operand."""
    size = len(opcode) + 4
    hits = [i for i in range(len(data) - size + 1)
            if data.startswith(opcode, i)
            and base + i + size + struct.unpack_from('<i', data, i + len(opcode))[0] == target]
    require(target > 0 and len(hits) == 1, 'Missing or ambiguous linked operand')
    return base + hits[0]


def _pool(image, symbols):
    pool = symbols['boom_batch_array_clone_pool']
    heap, types = symbols['boom_heap_ptr'], symbols['boom_runtime_type_map']
    require(pool > 0 and pool % 8 == 0 and heap > 0 and types > 0 and heap != types
            and image.virtual_section(pool, 32)['flags'] & 0xa0000000 == 0
            and image.at(pool, 32) == struct.pack('<II3Q', 0x41434C50, 1, image.base + heap,
                                                 image.base + types, 0), 'Wrong array clone pool')
    return pool


def _operands(image, symbols, start, end, field, array):
    body = image.at(start, end - start)
    call, cast, ret = [CALLS._marker(body, pc) for pc in (3, 6, 9)]
    # The stack guard also clears a DWORD. PC 0 must use the trace slot
    # established independently by the other three bytecode positions.
    slot = call[2]
    encodings = [b'\xc7\x84\x24' + struct.pack('<i', slot) + bytes(4)]
    if 0 <= slot <= 127:
        encodings.append(b'\xc7\x44\x24' + bytes([slot]) + bytes(4))
    require(sum(body.count(op) for op in encodings) == 1, 'Missing or ambiguous enum trace start')
    zero_end = next(body.index(op) + len(op) for op in encodings if op in body)
    require(0 <= slot == cast[2] == ret[2] and zero_end < call[0] and cast[1] < ret[0],
            'Inconsistent enum frame or PC order')
    load = _rel32(body[zero_end:call[0]], start + zero_end, b'\x48\x8b\x05', field)
    code, base = body[cast[1]:ret[0]], start + cast[1]
    types = _rel32(code, base, b'\x48\x8d\x15', symbols['boom_runtime_type_map'])
    target = _rel32(code, base, b'\x4c\x8d\x05', array)
    check = _rel32(code, base, b'\xe8', symbols['boom_runtime_cast'])
    require(types + 7 == target and target + 7 <= check, 'Wrong array cast operand order')
    return load, check


def _qualify(item, method, selected, contracts, entry, symbols):
    request = item['request']
    uid, cls = request['method_id'], request['class_id']
    desc = request['descriptor']
    code = bytes.fromhex(method['Code_hex'])
    require((method['Class'], method['UID'], method['name'], method['access'], method['descriptor'])
            == (cls, uid, 'values', 9, desc) and request['name'] == 'values'
            and desc.startswith('()[L') and desc.endswith(';')
            and method['Class_SHA256'] == request['class_sha256'] == selected['source_sha256']
            and sha256(code).hexdigest() == method['Code_SHA256'] == request['code_sha256'] == selected['code_sha256']
            and (selected['class_id'], selected['name'], selected['descriptor']) == (cls, 'values', desc),
            'Original enum method differs')
    require(len(code) == 10 and code[::3] == bytes((178, 182, 192, 176))
            and method['emitted_PCs'] == [0, 3, 6, 9] and not method['original_handlers']
            and not method['deferred_types'] and len(method['bindings']) == 1,
            'Expected a single original array clone')
    cp = int.from_bytes(code[4:6], 'big')
    label = f'boom_batch_call_{cls}_{cp}_182'
    binding = method['bindings'][0]
    contract = contracts.get(label)
    require(contract and cp == item['clone_constant'] and cp > 0
            and contract['class_sha256'] == request['class_sha256'] and contract['caller_methods'] == [uid]
            and binding['kind'] == 'array_clone' and binding['caller_method'] == uid
            and binding['resolved_method'] is None and binding['array_type'] > 0
            and (binding['label'], binding['caller_class'], binding['constant'], binding['opcode'],
                 binding['descriptor']) == (label, cls, cp, 182, '()Ljava/lang/Object;')
            and all(contract[k] == binding[k] for k in ('label', 'caller_class', 'constant', 'opcode',
                                                         'descriptor', 'array_type')), 'Different clone binding')
    require(entry['UID'] == uid and entry['Class'] == cls and entry['state'] == 1
            and entry['entry_RVA'] == symbols[f'boom_m{uid}'] > 0 and entry['diagnostic_RVA'] == 0,
            'Enum method entry is unavailable')
    slot = item['array_slot']
    require(type(slot) is int and slot >= 0, 'Missing enum array slot')
    return dict(caller=uid, PC=3, end_PC=6, label=label, array_type=binding['array_type'],
                field_RVA=symbols[f'boom_s{cls}_{slot}'], type_RVA=symbols[f"boom_t{binding['array_type']}"])


def verify(image, symbols, materialized, requests, methods, additions, entries):
    """Verify the exact batch, using independently checked original sources and method directory rows."""
    by_uid = {r['UID']: r for r in methods}
    ready = {r['UID']: r for r in entries}
    selected = additions['selected_methods']
    contracts = additions['selected_array_clone_contracts']
    ids = [r['request']['method_id'] for r in requests]
    require(ids and len(set(ids)) == len(ids) == len(methods) == len(entries) == len(contracts)
            and set(ids) == by_uid.keys() == ready.keys() and set(map(str, ids)) == selected.keys(),
            'Incomplete or duplicated enum method batch')
    pool = _pool(image, symbols)
    plan = [_qualify(item, by_uid[uid], selected[str(uid)], contracts, ready[uid], symbols)
            for uid, item in zip(ids, requests, strict=True)]
    calls = CALLS.verify(image, symbols, materialized, plan)
    for key in ('label', 'adapter_RVA', 'field_RVA', 'array_type', 'type_RVA'):
        require(len({row[key] for row in calls}) == len(ids), 'Aliased enum ' + key)
    ends = {lo: hi for lo, hi, _ in materialized['runtime_functions']}
    result = []
    for row in calls:
        uid, adapter = row['caller'], row['adapter_RVA']
        require(image.virtual_section(adapter, 19)['flags'] & 0xa0000000 == 0x20000000,
                'Expected a read-only executable clone adapter')
        data = image.at(adapter, 19)
        for offset, opcode, destination in ((0, b'\x4c\x8d\x05', pool),
                                             (7, b'\x4c\x8d\x0d', row['type_RVA']),
                                             (14, b'\xe9', symbols['boom_array_clone'])):
            require(_rel32(data, adapter, opcode, destination) == adapter + offset,
                    'Unexpected clone adapter layout')
        start = symbols[f'boom_m{uid}_body']
        load, cast = _operands(image, symbols, start, ends[start], row['field_RVA'], row['type_RVA'])
        result.append(dict(row, UID=uid, load_RVA=load, cast_RVA=cast, pool_RVA=pool,
                           clone_RVA=symbols['boom_array_clone']))
    return result


def verify_promotions(requests, pending, promotions, retired, entries, calls):
    """Match a verified pending batch to its new directory rows and linked calls.

    Method and diagnostic addresses belong to different images. Match by UID
    and directory index, keeping the original stop separate from its peers.
    """
    ids = [item['request']['method_id'] for item in requests]
    require(ids and len(set(ids)) == len(ids) and pending['verified']
            and not pending['implementation_observed'] and not pending['execution_inferred'],
            'Expected a pending enum batch')

    def index(rows):
        by_uid = {row['UID']: row for row in rows}
        require(len(rows) == len(ids) and by_uid.keys() == set(ids), 'Incomplete enum promotion batch')
        return by_uid

    previous, changes, ready, linked = map(index, (pending['linked'], promotions, entries, calls))
    require(sorted(retired) == sorted(f'boom_m{uid}' for uid in ids), 'Different retired enum entries')
    addresses = pending['addresses']
    first = previous[ids[0]]
    require(pending['diagnostic_words'] == [first['row'], 1, first['Class'], ids[0], 0, 0],
            'Different observed enum diagnostic')
    for key in ('Class', 'slot', 'row', 'entry_RVA'):
        require(len({row[key] for row in previous.values()}) == len(ids), 'Aliased pending enum ' + key)
    require(len({row['entry_RVA'] for row in ready.values()}) == len(ids), 'Aliased ready enum entries')

    diagnostics = [addresses.get(f"boom_diagnostic_row{row['row']}", 0) for row in previous.values()]
    require(len(set(diagnostics)) == len(ids) and all(rva > 0 for rva in diagnostics),
            'Missing or aliased enum diagnostic addresses')

    for item, uid in zip(requests, ids, strict=True):
        request = item['request']
        cid = request['class_id']
        old, delta, new, call = previous[uid], changes[uid], ready[uid], linked[uid]
        symbol = f'boom_m{uid}'
        observed = uid == ids[0]
        require(item['observed'] is observed and old['observed'] is observed
                and request['name'] == 'values' and old['Class'] == cid == new['Class'],
                'Different enum target or observed peer')
        require(old['entry_RVA'] == addresses.get(symbol) and old['entry_RVA'] > 0,
                'Missing pending enum address')
        require(old['slot'] == delta['index'] == new['index'] and old['slot'] >= 0
                and delta['old_row'] == [uid, cid, 9, 2, None, symbol]
                and delta['new_row'] == [uid, cid, 9, 1, symbol, None],
                'Different enum method directory transition')
        require(new['state'] == 1 and new['entry_RVA'] > 0 and new['diagnostic_RVA'] == 0
                and call['caller'] == uid and call['PC'] == 3
                and call['label'] == f"boom_batch_call_{cid}_{item['clone_constant']}_182",
                'Missing linked enum method or clone')
    return dict(verified=True, observed_pending_UID=ids[0], peer_UIDs=ids[1:],
                promoted=len(ids), retired=len(retired), execution_inferred=False)
