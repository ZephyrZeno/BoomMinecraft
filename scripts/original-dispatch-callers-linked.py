"""Check emitted virtual and interface calls against their original bytecode positions."""
from collections import Counter
from hashlib import sha256
import struct


KINDS = {'virtual-dispatch': 182, 'interface-dispatch': 185}


def require(value, message):
    if not value:
        raise ValueError(message)


def qualify(methods, selection, calls):
    """Account for repeated constant-pool references separately at every source PC."""
    by_uid = {method['UID']: method for method in methods}
    require(len(by_uid) == len(methods) and selection['dispatch_rows_pruned'] is False,
            'Distinct original methods with complete receiver tables required')
    bindings = Counter()
    bodies = {}
    for uid, method in by_uid.items():
        selected = selection['selected_methods'][str(uid)]
        code = bytes.fromhex(method['Code_hex'])
        require(sha256(code).hexdigest() == method['Code_SHA256'] == selected['code_sha256']
                and method['Class_SHA256'] == selected['source_sha256']
                and method['Class'] == selected['class_id'], 'Original caller changed')
        bodies[uid] = code, set(method['emitted_PCs'])
        for item in method['bindings']:
            if item['kind'] != 'virtual_dispatch':
                continue
            label = item['label']
            site = selection['selected_dispatch_sites'][label]
            require(item['caller_method'] == uid and site['caller_methods'].count(uid) == 1
                    and item['caller_class'] == method['Class'] and site['class_sha256'] == method['Class_SHA256']
                    and not site['diagnostic'] and item['opcode'] in (182, 185)
                    and item['dispatch']['interface'] is (item['opcode'] == 185)
                    and all(item[k] == site[k] for k in ('label', 'constant', 'caller_class', 'descriptor',
                                                         'opcode', 'dispatch', 'resolved_method')),
                    'Different dispatch binding')
            bindings[uid, label] += 1

    positions = {}
    for call in calls:
        if call['kind'] not in KINDS:
            continue
        uid, pc = call['caller'], call['PC']
        require(uid in bodies and (uid, pc) not in positions, 'Unknown or repeated bytecode site')
        code, pcs = bodies[uid]
        opcode, cp = KINDS[call['kind']], call['constant']
        end = pc + (5 if opcode == 185 else 3)
        require(call['opcode'] == opcode and pc in pcs and end in pcs and 0 <= pc < end < len(code)
                and code[pc] == opcode and int.from_bytes(code[pc+1:pc+3], 'big') == cp
                and (opcode != 185 or (code[pc+3] and not code[pc+4])), 'Wrong invocation instruction')
        label = f"boom_batch_call_{by_uid[uid]['Class']}_{cp}_{opcode}"
        require(bindings[uid, label] > 0, 'Missing original dispatch binding')
        site = selection['selected_dispatch_sites'][label]
        require(site['descriptor'] == call['member']['descriptor']
                and call['member']['interface'] is (opcode == 185), 'Different original invocation signature')
        bindings[uid, label] -= 1
        positions[uid, pc] = dict(caller=uid, PC=pc, end_PC=end, label=label, table=site['table'])
    require(positions and not any(bindings.values()), 'Incomplete virtual or interface call set')
    return [positions[key] for key in sorted(positions)]


def _marker(body, pc):
    # The x64 emitter records the PC in the current frame before each instruction.
    value = struct.pack('<I', pc)
    matches = []
    for prefix, size in ((b'\xc7\x84\x24', 4), (b'\xc7\x44\x24', 1)):
        offset = body.find(prefix)
        while offset >= 0:
            at = offset + len(prefix)
            if body[at+size:at+size+4] == value:
                slot = int.from_bytes(body[at:at+size], 'little', signed=True)
                matches.append((offset, at+size+4, slot))
            offset = body.find(prefix, offset + 1)
    require(len(matches) == 1, 'Missing or ambiguous trace position')
    return matches[0]


def verify(image, symbols, materialized, plan):
    """Check direct calls to the expected dispatch adapters within the linked source PC spans."""
    ends = {}
    for start, end, _ in materialized['runtime_functions']:
        require(start not in ends and end > start, 'Invalid method unwind interval')
        ends[start] = end
    bodies, result = {}, []
    for row in plan:
        uid = row['caller']
        start = symbols[f'boom_m{uid}_body']
        require(start in ends and start > 0, 'Caller does not belong to the verified object')
        if uid not in bodies:
            length = ends[start] - start
            require(image.virtual_section(start, length)['flags'] & 0xa0000000 == 0x20000000,
                    'Expected read-only executable caller')
            bodies[uid] = image.at(start, length)
        body = bodies[uid]
        _, lo, slot = _marker(body, row['PC'])
        hi, _, end_slot = _marker(body, row['end_PC'])
        target = symbols[row['label']]
        require(0 <= slot == end_slot and lo < hi and target > 0
                and image.virtual_section(target, 1)['flags'] & 0xa0000000 == 0x20000000,
                'Invalid source interval or adapter')
        calls = [start + i for i in range(lo, hi - 4) if body[i] == 232
                 and start + i + 5 + struct.unpack_from('<i', body, i+1)[0] == target]
        require(len(calls) == 1, 'Expected one linked call to ' + row['label'] + ' at PC ' + str(row['PC']))
        result.append(dict(row, call_RVA=calls[0], adapter_RVA=target))
    require(result and len({x['call_RVA'] for x in result}) == len(result), 'Overlapping call sites')
    return result
