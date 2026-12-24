"""Check the linked x64 path from a boxed predicate result to its Java return."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('predicate_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = _load('normal-lambda-static-cohort-source')
V = _load('verify-normal-lambda-shared-cp-source')
require = F.require


def _result_path(body, start, offset, uid, unbox_pc, return_pc, entry):
    """Walk the instructions following the verified static call in its own frame."""
    def expect(data):
        nonlocal offset
        require(body[offset:offset + len(data)] == data, 'Different predicate result instructions')
        offset += len(data)

    def branch(short, near):
        nonlocal offset
        if body[offset:offset + 1] == short:
            offset += 1
            size = 1
        else:
            expect(near)
            size = 4
        require(offset + size <= len(body), 'Truncated branch displacement')
        distance = int.from_bytes(body[offset:offset + size], 'little', signed=True)
        offset += size
        return offset + distance

    def guard():
        expect(bytes.fromhex('83 3b 00'))  # Context.kind
        kind = branch(b'\x75', b'\x0f\x85')
        expect(bytes.fromhex('48 83 7b 10 00'))  # Context.pending
        pending = branch(b'\x75', b'\x0f\x85')
        require(kind == pending, 'Context and pending exception exits diverged')
        return kind

    def pc(value):
        expect(bytes.fromhex('c7 84 24 18 01 00 00') + struct.pack('<I', value))
        expect(bytes.fromhex('c7 43 04') + struct.pack('<I', value))
        expect(bytes.fromhex('c7 43 08') + struct.pack('<I', uid))

    failure = guard()
    # The original static template retains a second kind check.
    expect(bytes.fromhex('83 3b 00'))
    require(branch(b'\x75', b'\x0f\x85') == failure, 'Static failure bypasses cleanup')
    pc(unbox_pc)
    expect(bytes.fromhex('48 85 c0'))
    null = branch(b'\x74', b'\x0f\x84')
    # Pass the complete object reference in argv[0] with the existing Context.
    expect(bytes.fromhex('48 89 44 24 40 48 8b cb 48 8d 54 24 40'))
    call = start + offset
    expect(b'\xe8')
    require(offset + 4 <= len(body) and call + 5 + struct.unpack_from('<i', body, offset)[0] == entry,
            'Expected a call to the selected Boolean.booleanValue entry')
    offset += 4
    require(guard() == failure, 'Unboxing failure bypasses cleanup')
    expect(bytes.fromhex('83 e0 01 48 89 84 24 40 01 00 00'))
    pc(return_pc)
    success = branch(b'\xeb', b'\xe9')
    require(offset <= null < failure < success <= len(body), 'Result exits outside the SAM frame')
    offset = null
    expect(bytes.fromhex('c7 03 04 00 00 00'))  # NullPointerException
    require(offset == failure, 'Null result does not enter the shared throw path')
    expect(bytes.fromhex('48 c7 84 24 40 01 00 00 00 00 00 00'))
    require(offset == success, 'Successful predicate result overwritten on exit')
    expect(bytes.fromhex('c7 84 24 e0 00 00 00 00 00 00 00'))
    return dict(call_RVA=call, target_RVA=entry, null_RVA=start + null,
                throw_RVA=start + failure, cleanup_RVA=start + success)


def verify(image, symbols, materialized, record, blob, edges):
    """Tie the second call and both exception exits to independently read SAM Code."""
    p = record['contract']
    require(F.boolean_result(p) and sha256(blob).hexdigest() == record['class_file']['digest']['sha256'],
            'Expected the qualified boxed predicate and its original generated Class')
    V.semantics(blob, p, record)
    raw = V.I.Source(blob)
    code = raw.code(raw.methods[-1])['bytes']
    method = record['methods'][-1]
    uid = method['id']
    require((method['name'], method['descriptor']) == (p['sam_name'], p['sam_descriptor']),
            'Different generated SAM identity')
    invoke, unbox, ret = list(V.I.stream(code))[-3:]
    require((invoke['opcode'], unbox['opcode'], ret['opcode']) == (184, 182, 172),
            'Expected static implementation, unboxing and ireturn')
    name = 'boom_m' + str(p['implementation_member']['method'])
    callee = 'boom_m' + str(p['result_unbox']['method'])
    found = [e for e in edges if e['caller'] == uid]
    require(len(found) == 1 and found[0]['callee'] == name and found[0]['target_RVA'] == symbols[name],
            'Expected one verified original static edge for the predicate')
    start = symbols[f'boom_m{uid}_body']
    ends = [end for begin, end, _ in materialized['runtime_functions'] if begin == start]
    require(len(ends) == 1 and ends[0] > start > 0, 'Missing or ambiguous generated frame')
    size = ends[0] - start
    entry = symbols[callee]
    require(entry > 0 and entry != symbols[name]
            and all(image.virtual_section(at, n)['flags'] & 0xa0000000 == 0x20000000
                    for at, n in ((start, size), (entry, 1))), 'Missing executable predicate or unbox entry')
    body = image.at(start, size)
    at = found[0]['call_RVA'] - start
    require(0 <= at <= size - 5 and body[at] == 0xe8
            and start + at + 5 + struct.unpack_from('<i', body, at + 1)[0] == symbols[name],
            'Original call outside the predicate frame or redirected')
    result = _result_path(body, start, at + 5, uid, unbox['pc'], ret['pc'], entry)
    return dict(result, caller=uid, callee=callee, invoke_PC=invoke['pc'], unbox_PC=unbox['pc'],
                return_PC=ret['pc'], verified=True, execution_inferred=False)
