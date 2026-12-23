"""Bind repeated JVM calls to the corresponding Win64 calls in a packed method.

A constant pool entry can be used at several bytecode offsets. Match the
ordered occurrences within each method body and verify their linked targets.
The caller provides the original compiler bindings, COFF and linked image
from the same checked build. No runtime execution is inferred here.
"""
from bisect import bisect_left
from collections import defaultdict
import struct


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _source_calls(method, positions, labels):
    code = bytes.fromhex(method['Code_hex'])
    emitted = set(method['emitted_PCs'])
    bindings = [b for b in method['bindings'] if b['label'] in labels]
    require(len(bindings) == len(positions), 'Missing or repeated compiler binding')
    previous_end = 0
    for item, binding in zip(positions, bindings):
        pc, opcode = item['PC'], item['opcode']
        end = pc + (5 if opcode == 185 else 3)
        require(opcode in (182, 185) and previous_end <= pc and end <= len(code)
                and item['end_PC'] == end and pc in emitted and code[pc] == opcode,
                'Invalid original invoke position')
        previous_end = end
        constant = int.from_bytes(code[pc + 1:pc + 3], 'big')
        require(constant > 0 and (opcode != 185 or (code[pc + 3] > 0 and code[pc + 4] == 0)),
                'Invalid original invoke operand')
        require(binding['caller_method'] == item['caller'] == method['UID']
                and binding['caller_class'] == method['Class'] and binding['opcode'] == opcode
                and binding['constant'] == constant and binding['label'] == item['label']
                and binding['kind'] in ('virtual_dispatch', 'array_clone')
                and (binding['kind'] != 'array_clone' or opcode == 182)
                and item['label'] == f"boom_batch_call_{method['Class']}_{constant}_{opcode}",
                'Compiler binding differs from original call')
        yield dict(item, constant=constant)


def bind(image, symbols, coff, methods, positions):
    """Recover each adapter call by procedure range, relocation and rel32 destination."""
    by_uid = {m['UID']: m for m in methods}
    require(positions and len(by_uid) == len(methods), 'Expected unique callers and nonempty positions')
    groups = defaultdict(list)
    for item in positions:
        require(item['caller'] in by_uid, 'Unknown caller')
        groups[item['caller']].append(item)
    labels = {p['label'] for p in positions}
    starts = {symbols[f'boom_m{i}_body'] for i in by_uid}
    frames = [(start, end) for start, end, _ in image.frames if start in starts]
    ends = dict(frames)
    require(len(ends) == len(frames) == len(methods), 'Missing, duplicate or aliased method frame')

    # A section can contain many procedures and offsets restart in each section.
    references = defaultdict(list)
    for section, info in coff.sections.items():
        for pos, kind, width, symbol in coff.relocations(info):
            if symbol[0] in labels:
                require(kind == width == 4, 'Expected AMD64 REL32 call relocation')
                references[section].append((pos, symbol[0]))
    for items in references.values():
        items.sort()

    calls, consumed = [], set()
    for uid, method in sorted(by_uid.items()):
        body = f'boom_m{uid}_body'
        name, offset, section, *_ = coff.public[body]
        require(name == body and offset >= 0, 'COFF body identity differs')
        start = symbols[body]
        size = ends[start] - start
        require(start > 0 and size > 0 and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
                'Expected read-only executable body')
        original = sorted(groups[uid], key=lambda p: p['PC'])
        section_calls = references[section]
        first = bisect_left(section_calls, (offset + 1,))
        limit = bisect_left(section_calls, (offset + size - 3,))
        rows = section_calls[first:limit]
        require(len(rows) == len(original), 'Wrong number of calls in method body')
        for src, (pos, label) in zip(_source_calls(method, original, labels), rows, strict=True):
            require((section, pos) not in consumed and label == src['label'], 'Repeated or reordered call')
            consumed.add((section, pos))
            addr = start + pos - offset - 1
            opcode, displacement = struct.unpack('<Bi', image.at(addr, 5))
            target = symbols[label]
            require(opcode == 0xe8 and target > 0 and addr + 5 + displacement == target,
                    'Linked call does not reach its adapter')
            calls.append(dict(src, call_RVA=addr, adapter_RVA=target))
    require(len(consumed) == sum(map(len, references.values())), 'Unclaimed adapter relocation')
    return calls
