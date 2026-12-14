"""Verify the original Integer.intValue -> Boolean singleton conversion in a linked body."""
from hashlib import sha256
import struct


def require(test, message):
    if not test:
        raise ValueError(message)


def qualify(reader, code, boolean_fields):
    """Match the short ifeq conversion and resolve both getstatic operands by name."""
    require(len(code) == 20 and code[:2] == b'\x2b\xc0' and code[4] == 182 and code[7] == 153
            and code[10] == code[16] == 178 and code[13] == 167 and code[19] == 176,
            'Expected an Integer cast, unbox and two Boolean branches')
    u2 = lambda offset: struct.unpack_from('>H', code, offset)[0]
    require(reader.class_name(u2(2)) == 'java/lang/Integer'
            and reader.member(u2(5)) == dict(owner='java/lang/Integer', name='intValue',
                                             descriptor='()I', interface=False)
            and 7 + u2(8) == 16 and 13 + u2(14) == 19, 'Unknown unbox or jump target')
    indices = {}
    for pc, name in [(10, 'TRUE'), (16, 'FALSE')]:
        member = reader.member(u2(pc + 1))
        require(member == dict(owner='java/lang/Boolean', name=name, descriptor='Ljava/lang/Boolean;'),
                'Boolean branch loads the wrong field')
        matches = [i for i, field in enumerate(boolean_fields)
                   if field['name'] == name and field['descriptor'] == member['descriptor']]
        require(len(matches) == 1 and boolean_fields[matches[0]]['access'] == 25,
                'Expected a unique public static final Boolean field')
        indices[name] = matches[0]
    return dict(code_sha256=sha256(code).hexdigest(), fields=indices)


def _jump(code, at, conditional):
    """Check either short or near MASM branches and return target and fall-through."""
    for op, fmt in ((b'\x74', '<b'), (b'\x0f\x84', '<i')) if conditional else (
            (b'\xeb', '<b'), (b'\xe9', '<i')):
        end = at + len(op) + struct.calcsize(fmt)
        if end <= len(code) and code.startswith(op, at):
            return end + struct.unpack_from(fmt, code, at + len(op))[0], end
    raise ValueError('Expected a direct zero branch or jump')


def verify(code, start, symbols, source, *, integer_type, unbox_uid, boolean_class, code_sha256):
    """Check branch polarity, field identities and the shared return slot after COFF relocation."""
    require(code_sha256 == source['code_sha256'] and start > 0, 'Different original body')

    def relative(op, label, lo, hi):
        target = symbols[label]
        require(target > 0, 'Missing linked target')
        offsets = [i for i in range(lo, hi - len(op) - 3) if code.startswith(op, i)
                   and start + i + len(op) + 4 + struct.unpack_from('<i', code, i + len(op))[0] == target]
        require(len(offsets) == 1, 'Missing or ambiguous reference to ' + label)
        return offsets[0]

    # The backend writes each bytecode PC into the same trace-frame slot.
    locations = {}
    frame = None
    for pc in (1, 4, 7, 10, 13, 16, 19):
        matches = [i for i in range(len(code) - 10) if code.startswith(b'\xc7\x84\x24', i)
                   and struct.unpack_from('<I', code, i + 7)[0] == pc]
        require(len(matches) == 1, 'Missing or ambiguous bytecode position')
        locations[pc] = matches[0]
        slot = code[matches[0]+3:matches[0]+7]
        require(frame is None or frame == slot, 'Different trace slot')
        frame = slot
    require(list(locations.values()) == sorted(locations.values()), 'Reordered conversion')
    p = locations
    cast_type = relative(b'\x4c\x8d\x05', f'boom_t{integer_type}', p[1], p[4])
    cast = relative(b'\xe8', 'boom_runtime_cast', p[1], p[4])
    call = relative(b'\xe8', f'boom_m{unbox_uid}', p[4], p[7])
    require(cast_type < cast < call, 'Unexpected Integer conversion order')
    compare = p[7] + 11
    require(code.startswith(b'\x83\xbc\x24', compare) and code[compare+7] == 0, 'Expected int comparison to zero')
    index = code[compare+3:compare+7]
    store = b'\x48\x89\x84\x24' + index
    require(index != frame and code[p[7]-8:p[7]] == store, 'Comparison is detached from intValue')
    require(_jump(code, compare + 8, True) == (p[16], p[10]), 'Unexpected zero branch')
    require(_jump(code, p[13] + 11, False) == (p[19], p[16]), 'Wrong Boolean join')
    loads = {}
    for pc, name, next_pc in ((10, 'TRUE', 13), (16, 'FALSE', 19)):
        klass = relative(b'\x48\x8d\x0d', f'boom_class{boolean_class}', p[pc], p[next_pc])
        ensure = relative(b'\xe8', 'boom_class_ensure32', p[pc], p[next_pc])
        label = f"boom_s{boolean_class}_{source['fields'][name]}"
        read = relative(b'\x48\x8b\x05', label, p[pc], p[next_pc])
        require(klass < ensure < read and read + 15 == p[next_pc] and code[read+7:p[next_pc]] == store,
                'Wrong Boolean initialization or result slot')
        loads[name] = symbols[label]
    require(loads['TRUE'] != loads['FALSE'] and code.startswith(b'\x48\x8b\x84\x24' + index, p[19] + 11),
            'Missing distinct Boolean references or return value')
    return dict(verified=True, body=start, cast=start+cast, unbox=start+call, fields=loads,
                original_code_sha256=code_sha256, zero_branch=start+p[16], join=start+p[19], execution_inferred=False)
