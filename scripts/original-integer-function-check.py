"""Verify the Integer bridge in AMD64 COFF or the linked executable.

Read the generated instruction sequence independently of the emitter. The
caller supplies a resolver for a COFF REL32 relocation or a linked RVA.
"""
import struct


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def specification(plan, method, implementation):
    """Called only after the original method, conversion and dispatch have been selected."""
    static = plan['implementation']['reference_kind'] == 6
    wrapper = plan['integer_adapter']['member']
    owner = plan['implementation_member']
    conversion = 'boom_m' + str(wrapper['method'])
    first, second = (conversion, implementation) if static else (implementation, conversion)
    _require(first != second and method['name'] == 'apply' and method['descriptor'] == plan['sam_descriptor'],
             'Unexpected Integer callback entry')
    return dict(uid=method['id'], first=first, second=second, conversion=conversion,
                cast='boom_t' + str((wrapper if static else owner)['class_id']),
                initialize='boom_class' + str((owner if static else wrapper)['class_id']))


def _pc(uid, value):
    return (b'\xc7\x84\x24\x18\x01\x00\x00' + struct.pack('<I', value)
            + b'\xc7\x43\x04' + struct.pack('<I', value) + b'\xc7\x43\x08' + struct.pack('<I', uid))


def path(body, spec, resolve):
    """Follow the straight-line success path and check where each failure branches."""
    uid = spec['uid']
    begin = _pc(uid, 0) + bytes.fromhex('49 8b 44 24 08')  # aload 1, after the closure check
    _require(body.count(begin) == 1, 'Missing or repeated reference argument load')
    pos = body.index(begin)
    failure = set()

    def expect(data):
        nonlocal pos
        _require(body[pos:pos + len(data)] == data, 'Unexpected Integer adapter instruction')
        pos += len(data)

    def branch(short, near):
        nonlocal pos
        if body[pos:pos + 1] == short:
            expect(short)
            size = 1
        else:
            expect(near)
            size = 4
        _require(pos + size <= len(body), 'Truncated branch')
        delta = int.from_bytes(body[pos:pos + size], 'little', signed=True)
        pos += size
        return pos + delta

    def relative(opcode, label):
        nonlocal pos
        start = pos
        expect(opcode)
        _require(pos + 4 <= len(body) and resolve(pos, label), 'Wrong call or data reference to ' + label)
        pos += 4
        return start

    def guarded(label):
        call = relative(b'\xe8', label)
        expect(bytes.fromhex('83 3b 00'))
        failure.add(branch(b'\x75', b'\x0f\x85'))
        expect(bytes.fromhex('48 83 7b 10 00'))
        failure.add(branch(b'\x75', b'\x0f\x85'))
        return call

    save = bytes.fromhex('48 89 84 24 60 01 00 00')
    restore = bytes.fromhex('48 8b 84 24 60 01 00 00')
    argv = bytes.fromhex('48 89 44 24 40 48 8b cb 48 8d 54 24 40')
    expect(begin + save + _pc(uid, 2) + restore + b'\x48\x85\xc0')
    skip = branch(b'\x74', b'\x0f\x84')
    relative(b'\x48\x8b\x0d', 'boom_heap_ptr')
    expect(b'\x48\x8b\xd0')
    relative(b'\xe8', 'boom_heap_contains')
    expect(b'\x85\xc0')
    invalid = branch(b'\x74', b'\x0f\x84')
    _require(skip == pos, 'A null reference must still pass through checkcast')
    expect(bytes.fromhex('48 8b 8c 24 60 01 00 00'))
    relative(b'\x48\x8d\x15', 'boom_runtime_type_map')
    relative(b'\x4c\x8d\x05', spec['cast'])
    expect(b'\x4c\x8b\xcb')
    guarded('boom_runtime_cast')
    expect(save + _pc(uid, 5) + restore + b'\x48\x85\xc0')
    null = branch(b'\x74', b'\x0f\x84')
    expect(argv)
    first = guarded(spec['first'])
    expect(b'\x48\x63\xc0' + save + _pc(uid, 8))  # sign-extend the int before class initialization
    relative(b'\x48\x8d\x0d', spec['initialize'])
    expect(b'\x48\x8b\xd3')
    guarded('boom_class_ensure32')
    expect(restore + argv)
    second = guarded(spec['second'])
    expect(save + _pc(uid, 11) + restore + bytes.fromhex('48 89 84 24 40 01 00 00'))
    done = branch(b'\xeb', b'\xe9')
    _require(invalid == pos, 'Invalid object bypasses the failure path')
    expect(b'\xc7\x03\x07\x00\x00\x00')
    failure.add(branch(b'\xeb', b'\xe9'))
    _require(null == pos, 'Wrong null receiver failure')
    expect(b'\xc7\x03\x04\x00\x00\x00')
    _require(failure == {pos}, 'Context and pending exception exits differ')
    expect(bytes.fromhex('48 c7 84 24 40 01 00 00 00 00 00 00'))
    _require(done == pos, 'Wrong return or failure cleanup')
    return dict(caller=uid, first_offset=first, second_offset=second, execution_inferred=False)


def verify_coff(obj, spec):
    """Check original external REL32 references and their zero addends."""
    _, start, section, _, _ = obj.public['boom_m' + str(spec['uid']) + '_body']
    code = obj.sections[section]
    end = min([row[1] for row in obj.public.values() if row[2] == section and row[1] > start] + [code['size']])
    body = obj.bytes(code, start, end - start)
    refs = {}
    for at, kind, width, target in obj.relocations(code):
        if start <= at < end:
            _require(at - start not in refs, 'Duplicate Integer adapter relocation')
            refs[at - start] = (kind, width, target[0])

    def resolve(pos, label):
        return body[pos:pos + 4] == bytes(4) and refs.get(pos) == (4, 4, label)

    return path(body, spec, resolve)


def verify_linked(image, symbols, frames, spec):
    start = symbols['boom_m' + str(spec['uid']) + '_body']
    ends = [end for begin, end, _ in frames if begin == start]
    _require(len(ends) == 1 and ends[0] > start > 0, 'Missing Integer adapter method frame')
    body = image.at(start, ends[0] - start)

    def resolve(pos, label):
        dest = symbols[label]
        return dest > 0 and start + pos + 4 + struct.unpack_from('<i', body, pos)[0] == dest

    return path(body, spec, resolve)
