"""Verify Java reference-field reads passed to an interface call and optional wrappers."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('reference_field_getter', Path(__file__).with_name('original-int-getter-linked.py'))
GETTER = module_from_spec(spec)
spec.loader.exec_module(GETTER)
STEPS, FIELDS, require = GETTER.STEPS, GETTER.FIELDS, GETTER.require


def _check_chain(method, field, calls):
    """Follow one receiver through the original calls and check the exact return opcode."""
    code = bytes.fromhex(method['Code_hex'])
    uid = method['UID']
    require(sha256(code).hexdigest() == method['Code_SHA256'] and method['max_stack'] == method['max_locals'] == 1
            and not method['original_handlers'] and not method['access'] & 8 and calls,
            'Expected a single-slot instance method without local handlers')
    ops = list(FIELDS.IR.stream(code))
    result = method['descriptor'][2:]
    scalar = result in ('Z', 'I')
    require(not scalar or len(calls) == 1, 'Expected a direct scalar interface result')
    require([op['pc'] for op in ops] == method['emitted_PCs']
            and [op['opcode'] for op in ops] == [42, 180, 185] + [184] * (len(calls) - 1)
            + [172 if scalar else 176],
            'Different reference chain or instruction positions')
    require(field['caller'] == uid and field['opcode'] == 180 and field['PC'] == 1 and field['end_PC'] == 4
            and field['constant'] == ops[1]['operand']['Constant'] and field['reference'] is True
            and field['storage_bytes'] == 8 and field['label'] == 'boom_field_map' + str(field['map_id']),
            'Expected a complete reference field read')
    value = field['field']['descriptor']
    for op, call in zip(ops[2:-1], calls, strict=True):
        pc, opcode, cp = op['pc'], op['opcode'], call['constant']
        member = call['member']
        require((call['caller'], call['opcode'], call['PC'], call['end_PC']) == (uid, opcode, pc, op['next']),
                'Call and original instruction differ')
        if opcode == 185:
            require(op['operand']['Interface'] == dict(constant=cp, count=1) and code[pc+4] == 0
                    and member['interface'] and value == 'L' + member['owner'] + ';'
                    and call['kind'] == 'interface-dispatch'
                    and call['label'] == f"boom_batch_call_{method['Class']}_{cp}_185",
                    'Wrong interface receiver or adapter')
            args = '()'
        else:
            require(op['operand']['Constant'] == cp and call['kind'] == 'selected'
                    and call['label'] == 'boom_m' + str(call['target']), 'Wrong static wrapper')
            args = '(' + value + ')'
        desc = member['descriptor']
        if scalar:
            require(desc == args + result, 'Different scalar interface return type')
        else:
            require(desc.startswith(args + 'L') and desc.endswith(';'), 'Expected a reference result')
        value = desc[len(args):]
    require(method['descriptor'] == '()' + value, 'Different method return type')
    return value


def _branch(body, offset, opcode):
    """Return the fallthrough and signed target of a short or near branch."""
    near = {0x74: b'\x0f\x84', 0x75: b'\x0f\x85', 0xeb: b'\xe9'}[opcode]
    short = body[offset:offset+1] == bytes([opcode])
    require(short or body.startswith(near, offset), 'Unexpected branch condition')
    pos = offset + (1 if short else len(near))
    end = pos + (1 if short else 4)
    require(end <= len(body), 'Truncated branch')
    return end, end + int.from_bytes(body[pos:end], 'little', signed=True)


def _flow(body, spans, start, uid, edges, helper, result):
    """Follow the value and every exceptional edge between the verified calls."""
    def expect(at, data):
        require(body.startswith(data, at), 'Different reference flow at method offset ' + str(at))
        return at + len(data)

    def coordinates(pc):
        return b'\x41\xc7\x42\x04' + struct.pack('<I', pc) + b'\x41\xc7\x42\x08' + struct.pack('<I', uid)

    context = bytes.fromhex('4c8b542430')
    test = context + bytes.fromhex('41833a00')
    slot = struct.pack('<I', 200)
    load = b'\x48\x8b\x84\x24' + slot
    store = b'\x48\x89\x84\x24' + slot
    _, lo, hi = spans[0]
    require(expect(lo, bytes.fromhex('488b8424 c0000000') + store) == hi, 'Unexpected receiver copy')
    field, *calls = edges
    _, lo, hi = spans[field['PC']]
    call = expect(lo, b'\x48\x8b\x8c\x24' + slot + bytes.fromhex('488b542430'))
    require(start + call == field['call_RVA'], 'Wrong field address call')
    fail, ok = _branch(body, expect(call+5, test), 0x74)
    resume, throw = _branch(body, expect(fail, coordinates(field['PC'])), 0xeb)
    require(resume == ok and expect(ok, b'\x48\x8b\x00' + store) == hi, 'Wrong field load or normal branch')
    for edge in calls:
        pc = edge['PC']
        _, lo, hi = spans[pc]
        if edge['opcode'] == 185:
            pos = expect(lo, context + coordinates(pc) + bytes.fromhex('4883bc24') + slot + b'\0')
            fail, ok = _branch(body, pos, 0x75)
            pos = expect(fail, context + bytes.fromhex('41c702 04000000') + coordinates(pc))
            lo, target = _branch(body, pos, 0xeb)
            require(lo == ok and target == throw, 'Receiver null check does not preserve the exception')
        call = expect(lo, load + bytes.fromhex('4889442440 488b4c2430 488d542440'))
        require(start + call == edge['call_RVA'], 'Wrong reference argument')
        pos, target = _branch(body, expect(call+5, test), 0x75)
        require(target == throw and expect(pos, store) == hi, 'Wrong call failure or result slot')
    # The last PC marker has no successor. Its size equals the marker at PC 1.
    marker_size = spans[1][1] - spans[0][2]
    ret = hi + marker_size
    # Both I and Z use ireturn. Only the boolean return narrows EAX to bit zero.
    returned = load
    if result in ('Z', 'I'):
        returned = b'\x8b\x84\x24' + slot
        if result == 'Z':
            returned += bytes.fromhex('83e001')
    end, success = _branch(body, expect(ret, returned), 0xeb)
    require(end == throw and success == throw + 12, 'Wrong return or exception exit')
    rel = expect(throw, bytes.fromhex('488b4c2430 e8'))
    require(rel + 4 <= len(body) and start + rel + 4 + struct.unpack_from('<i', body, rel)[0] == helper
            and body[rel+4:success] == b'\x33\xc0', 'Wrong exception materialization')
    if result in ('Z', 'I'):
        expect(success, bytes.fromhex('48898424 00010000'))
    return dict(load_RVA=start + resume, return_RVA=start + ret, throw_RVA=start + throw)


def verify(image, symbols, materialized, method, assembly, field, rows, calls):
    """Check the field map, traced calls, argument slots and shared exception exit in one image."""
    result = _check_chain(method, field, calls)
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    edges = STEPS.verify(image, symbols, materialized, method, assembly, FIELDS.calls([field]) + calls)
    offsets = GETTER._field_map(image, symbols, field, rows)
    end, = [end for begin, end, _ in materialized['runtime_functions'] if begin == start]
    body = image.at(start, end-start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    flow = _flow(body, spans, start, uid, edges, symbols['boom_exception_materialize'], result)
    return dict(verified=True, UID=uid, field=offsets, read=edges[0], calls=edges[1:], **flow,
                execution_inferred=False)
