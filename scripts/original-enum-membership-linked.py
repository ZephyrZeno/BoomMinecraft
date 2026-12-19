"""Check an emitted instance predicate comparing its receiver with two enum constants."""
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STEPS = _load('original-method-steps-linked')
ENTRY = _load('original-dispatch-entries-linked')
require = STEPS.require


def constants(method, raw):
    """Resolve the two getstatic operands by their declared slots in the original class."""
    slot = method['declared_slot']
    require(0 <= slot < len(raw.methods), 'Unknown method slot')
    record = raw.methods[slot]
    require(not method['access'] & 0x528 and method['descriptor'] == '()Z'
            and all(record[k] == method[k] for k in ('name', 'descriptor', 'access')),
            'Expected an ordinary instance boolean predicate')
    body = raw.code(record)
    code = body['bytes']
    require(not method['original_handlers'] and not body['handlers']
            and body['max_stack'] == method['max_stack'] == 2
            and body['max_locals'] == method['max_locals'] == 1
            and code.hex() == method['Code_hex']
            and hashlib.sha256(code).hexdigest() == method['Code_SHA256'],
            'Different original method body')
    # aload_0, getstatic, if_acmpeq, aload_0, getstatic, if_acmpne, true/false, ireturn.
    require(len(code) == 20 and code[:2] == b'\x2a\xb2'
            and code[4:9] == bytes.fromhex('a5000a 2a b2')
            and code[11:] == bytes.fromhex('a60007 04 a70004 03 ac')
            and method['emitted_PCs'] == [0, 1, 4, 7, 8, 11, 14, 15, 18, 19],
            'Unexpected enum comparison or branch destination')
    result = []
    for pc in (1, 8):
        member = raw.member(int.from_bytes(code[pc+1:pc+3], 'big'))
        descriptor = 'L' + raw.name + ';'
        matches = [i for i, field in enumerate(raw.fields)
                   if field['name'] == member['name'] and field['descriptor'] == descriptor]
        require(member == dict(owner=raw.name, name=member['name'], descriptor=descriptor)
                and len(matches) == 1 and raw.fields[matches[0]]['access'] == 0x4019,
                'Expected a public static final enum constant of the declaring type')
        index, = matches
        result.append(dict(PC=pc, index=index, member=member, label=f"boom_s{method['Class']}_{index}"))
    require(result[0]['index'] != result[1]['index'], 'Repeated enum constant')
    return result


def verify(image, symbols, materialized, method, assembly, raw):
    fields = constants(method, raw)
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    frames = materialized['runtime_functions']
    wrapper = ENTRY.instance_entry(image, symbols, uid, method['access'], {row[0] for row in frames})
    end, = [hi for lo, hi, _ in frames if lo == start]
    require(end > start, 'Invalid method frame')
    body = ENTRY._code(image, start, end-start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)

    def instructions(pc):
        _, lo, hi = spans[pc]
        return body[lo:hi]

    def relative(pos, op, label):
        op = bytes.fromhex(op)
        at = pos + len(op)
        require(body.startswith(op, pos) and at + 4 <= len(body)
                and start + at + 4 + struct.unpack_from('<i', body, at)[0] == symbols[label],
                'Wrong relative target for ' + label)

    labels = {pc: hi for pc, _, hi in spans.values()}

    def branch(pc, opcode, target):
        code = instructions(pc)
        require(len(code) >= 2 and code[-2] == opcode
                and spans[pc][2] + struct.unpack('<b', code[-1:])[0] == labels[target],
                'Wrong linked branch at PC ' + str(pc))

    first = spans[0][1] - 11
    require(body[:first].endswith(bytes.fromhex('488b942410010000 488b02 48898424c0000000'))
            and body[first:first+11] == bytes.fromhex('c78424f0000000 00000000'),
            'Expected receiver from argument zero')
    for pc in (0, 7):
        require(instructions(pc) == bytes.fromhex('488b8424c0000000 48898424c8000000'),
                'Wrong receiver slot')
    for field in fields:
        pc, label = field['PC'], field['label']
        ref = symbols[label]
        require(ref > 0 and ref % 8 == 0 and image.virtual_section(ref, 8)['flags'] & 0xa0000000 == 0x80000000
                and instructions(pc)[7:] == bytes.fromhex('48898424d0000000'), 'Expected writable reference cell')
        relative(spans[pc][1], '488b05', label)
        field['cell_RVA'] = ref
    require(fields[0]['cell_RVA'] != fields[1]['cell_RVA'], 'Aliased enum cells')
    for pc in (4, 11):
        require(instructions(pc)[:-2] == bytes.fromhex('488b8424c8000000 483b8424d0000000'),
                'Wrong reference comparison')
    branch(4, 0x74, 14)
    branch(11, 0x75, 18)
    branch(15, 0xeb, 19)
    require(len(instructions(15)) == 2, 'Unexpected instruction before return branch')
    for pc, value in ((14, 1), (18, 0)):
        require(instructions(pc) == b'\x48\xc7\xc0' + struct.pack('<I', value) + bytes.fromhex('48898424c8000000'),
                'Different boolean result')
    result = labels[19] + 11
    require(body.startswith(bytes.fromhex('8b8424c8000000 83e001 eb0c 488b4c2430'), result),
            'Expected normalized boolean return')
    relative(result+17, 'e8', 'boom_exception_materialize')
    require(body.startswith(bytes.fromhex('33c0 4889842408010000'), result+22), 'Wrong result spill')
    relative(result+32, '488d0d', 'boom_trace_pool')
    require(body.startswith(bytes.fromhex('488d9424d8000000 4c8b442430'), result+39), 'Wrong trace frame')
    relative(result+52, 'e8', 'boom_trace_leave')
    require(body.startswith(bytes.fromhex('488b842408010000 4c8b542430 41ff4a0c'), result+57),
            'Wrong return value after trace exit')
    return dict(verified=True, UID=uid, wrapper=wrapper, fields=fields, return_RVA=start+result,
                execution_inferred=False)
