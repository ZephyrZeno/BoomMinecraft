"""Verify direct calls against the entire emitted bytecode trace of a linked x64 method."""
import re
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def _trace(body, uid, pcs, assembly):
    # The prologue zeroes a QWORD in the trace frame. Its immediate can also
    # look like PC 0. Bind the DWORD stores to the slot used at every label.
    markers = re.findall(rf'(?m)^boom_m{uid}_body_L(\d+):\r?\n[ \t]*'
                         r'mov DWORD PTR \[rsp\+(\d+)\],\s*(\d+)\r?$', assembly)
    labels = [int(x) for x in re.findall(rf'(?m)^boom_m{uid}_body_L(\d+):\r?$', assembly)]
    require(pcs and labels == pcs == sorted(set(pcs))
            and [int(row[0]) for row in markers] == pcs == [int(row[2]) for row in markers],
            'Original and emitted PC labels differ')
    slots = {int(row[1]) for row in markers}
    require(len(slots) == 1, 'Multiple trace slots')
    slot = slots.pop()
    require(0 < slot < 1 << 31 and slot % 4 == 0, 'Invalid trace slot')
    prefix = (b'\xc7\x44\x24' + bytes([slot]) if slot < 128
              else b'\xc7\x84\x24' + struct.pack('<i', slot))
    found = []
    at = body.find(prefix)
    while at >= 0:
        start = at + len(prefix)
        require(start + 4 <= len(body), 'Truncated PC store')
        found.append((struct.unpack_from('<I', body, start)[0], at, start + 4))
        at = body.find(prefix, at + 1)
    require([x[0] for x in found] == pcs, 'Linked trace differs from the emitted method')
    return {a[0]: (b[0], a[2], b[1]) for a, b in zip(found, found[1:])}


def qualify_relocations(coff, method, assembly, plan):
    """Bind every use of the requested external callees to an x64 call in the caller's COFF body."""
    uid = method['UID']
    name = f'boom_m{uid}_body'
    symbol = coff.public.get(name)
    require(symbol and symbol[0] == name and symbol[4] == 2 and symbol[2] in coff.sections,
            'Missing public caller body')
    start, section = symbol[1], coff.sections[symbol[2]]
    # A packed object can contain many methods with the same imported adapter.
    end = min((s[1] for s in coff.public.values() if s[2] == symbol[2] and s[1] > start),
              default=section['size'])
    require(plan and 0 <= start < end <= section['size'] and section['flags'] & 0xe0000000 == 0x60000000,
            'Expected a call plan and a read-only executable caller')
    body = coff.bytes(section, start, end - start)
    require(len(body) == end - start, 'Truncated caller code')
    spans = _trace(body, uid, method['emitted_PCs'], assembly)
    wanted = {row['label'] for row in plan}
    calls = []
    for at, kind, width, target in coff.relocations(section):
        if not start <= at < end or target[0] not in wanted:
            continue
        offset = at - start - 1
        require(kind == 4 and width == 4 and target[1:3] == (0, 0) and target[4] == 2
                and 0 <= offset <= len(body) - 5 and body[offset:offset + 5] == b'\xe8\0\0\0\0',
                'Expected an external AMD64 REL32 call without an addend')
        calls.append((offset, target[0]))
    require(len(calls) == len(plan), 'Wrong number of external calls in the caller')
    result = []
    for row, (offset, label) in zip(plan, sorted(calls), strict=True):
        require(row['caller'] == uid and row['PC'] in spans and row['label'] == label,
                'Unexpected caller or external target')
        successor, lo, hi = spans[row['PC']]
        require(row['end_PC'] == successor and lo <= offset and offset + 5 <= hi
                and (not result or result[-1]['body_offset'] + 5 <= offset),
                'External call outside its bytecode interval')
        result.append(dict(row, body_offset=offset))
    return result


def verify(image, symbols, materialized, method, assembly, plan):
    """Match calls in source order, including several helpers at the same PC."""
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    ends = [end for begin, end, _ in materialized['runtime_functions'] if begin == start]
    require(len(ends) == 1 and 0 < start < ends[0], 'Missing or duplicate caller frame')
    size = ends[0] - start
    require(image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
            'Expected read-only executable caller')
    body = image.at(start, size)
    spans = _trace(body, uid, method['emitted_PCs'], assembly)
    result = []
    for row in plan:
        require(row['caller'] == uid and row['PC'] in spans, 'Call outside traced method')
        end, lo, hi = spans[row['PC']]
        target = symbols[row['label']]
        require(row['end_PC'] == end and lo < hi and target > 0
                and image.virtual_section(target, 1)['flags'] & 0xa0000000 == 0x20000000,
                'Different successor PC or invalid callee')
        calls = [start + i for i in range(lo, hi - 4) if body[i] == 0xe8
                 and start + i + 5 + struct.unpack_from('<i', body, i + 1)[0] == target]
        require(len(calls) == 1 and (not result or result[-1]['call_RVA'] + 5 <= calls[0]),
                'Expected a unique call in emitted order at PC ' + str(row['PC']))
        if 'body_offset' in row:
            require(row['body_offset'] == calls[0] - start, 'Call moved after COFF verification')
        result.append(dict(row, call_RVA=calls[0], adapter_RVA=target))
    require(result, 'Expected at least one linked call')
    return result
