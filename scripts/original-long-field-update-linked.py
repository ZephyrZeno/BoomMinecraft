"""Verify an instance long argument transformed by lxor/land and passed to a field's setter."""
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('long_update_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIELDS = _load('original-instance-field-calls')
RECORD = _load('original-array-field-linked')
WRAPPER = _load('original-long-wrapper-linked')
STEPS = WRAPPER.STEPS
require = STEPS.require


def _source(method, raw, field, edge):
    """Use the original constant pool for both long operands and the setter signature."""
    decl = raw.methods[method['declared_slot']]
    code = raw.code(decl)
    require(method['descriptor'] == '(J)V' and not decl['access'] & 8
            and code['max_stack'] == method['max_stack'] == 5
            and code['max_locals'] == method['max_locals'] == 3
            and not code['handlers'] and not method['original_handlers'], 'Unexpected long update frame')
    ops = list(FIELDS.IR.stream(code['bytes']))
    require([op['opcode'] for op in ops] == [42, 180, 31, 20, 131, 20, 127, 182, 177],
            'Expected a reference field, long argument, lxor, land and setter')
    cp = ops[7]['operand']['Constant']
    member = raw.member(cp)
    require(field['reference'] and field['PC'] == 1 and field['storage_bytes'] == 8
            and field['field']['descriptor'] == f"L{member['owner']};"
            and member['descriptor'] == '(J)V' and not member['interface']
            and edge['caller'] == method['UID'] and edge['PC'] == 13 and edge['opcode'] == 182
            and edge['constant'] == cp and edge['member'] == member and edge['kind'] == 'selected'
            and type(edge['target']) is int and edge['target'] >= 0, 'Different setter or receiver')
    values = []
    for op in (ops[3], ops[5]):
        symbol = raw.symbol(op['operand']['Constant'])
        value = symbol.get('Long')
        require(type(value) is int and -(1 << 63) <= value < 1 << 63, 'Expected a Java long constant')
        values.append(value)
    return values


def _arithmetic(spans, values):
    # Locals start at 192. The receiver remains at 216 while the two long
    # operands use 224 and 232. Require full-width moves on both sides.
    mov = WRAPPER._mov
    store = mov(224, store=True)
    require(spans[4] == mov(200) + store, 'Wrong long argument')
    for pc, value, op in zip((5, 9), values, (b'\x48\x33\xc1', b'\x48\x23\xc1')):
        expected = b'\x48\xb8' + struct.pack('<q', value) + mov(232, store=True)
        require(spans[pc] == expected, 'Wrong 64-bit operand')
        require(spans[pc + 3] == mov(224) + bytes.fromhex('488b8c24 e8000000') + op + store,
                'Wrong long operation or destination')


def _path(body, trace, uid, field_call, setter_call, values):
    def block(pc):
        _, lo, hi = trace[pc]
        return body[lo:hi]

    mov = WRAPPER._mov
    before = trace[0][1] - 11
    args = bytes.fromhex('488b9424 38010000 488b02') + mov(192, store=True)
    args += bytes.fromhex('488b4208') + mov(200, store=True)
    require(body[:before].endswith(args) and block(0) == mov(192) + mov(216, store=True),
            'Wrong incoming receiver or argument')
    _arithmetic({pc: block(pc) for pc in (4, 5, 8, 9, 12)}, values)
    context = bytes.fromhex('4c8b542430 41833a00')
    field_args = bytes.fromhex('488b8c24 d8000000 488b542430')
    require(body[trace[1][1]:field_call] == field_args, 'Wrong field receiver')
    # The field fault, null receiver and pending exception share the throw block.
    ret = trace[13][2] + 11
    throw = ret + 4
    require(body[ret:throw] == bytes.fromhex('33c0 eb0c')
            and body[throw:throw + 6] == bytes.fromhex('488b4c2430 e8'), 'Wrong void return or throw path')
    location = bytes.fromhex('41c74208') + struct.pack('<I', uid)
    fault = context + bytes.fromhex('7415 41c74204 01000000') + location + b'\xe9'
    fault += struct.pack('<i', throw - (field_call + 5 + len(fault) + 4))
    require(body[field_call + 5:trace[1][2]] == fault + b'\x48\x8b\x00' + mov(216, store=True),
            'Different field exception or reference load')
    null = bytes.fromhex('4883bc24 d8000000 00 751e 4c8b542430 41c702 04000000 41c74204 0d000000')
    null += location + b'\xeb'
    null += struct.pack('<b', throw - (trace[13][1] + len(null) + 1))
    require(body[trace[13][1]:setter_call] == null + WRAPPER._arguments(216, 224),
            'Wrong null check or setter arguments')
    pending = context + b'\x75' + struct.pack('<b', throw - trace[13][2])
    require(body[setter_call + 5:trace[13][2]] == pending, 'Wrong setter exception check')
    return throw


def verify(image, symbols, materialized, method, assembly, raw, layout, maps, edge):
    fields = FIELDS.plan(method, raw, layout, maps)
    require(len(fields) == 1, 'Expected a single field read')
    field, = fields
    values = _source(method, raw, field, edge)
    fid, uid = field['map_id'], method['UID']
    rows = next(m['rows'] for m in maps if m['id'] == fid)
    record = RECORD._linked_field(image, symbols, dict(map_id=fid, rows=rows))
    setter = dict(caller=uid, PC=13, end_PC=16, label=f"boom_m{edge['target']}")
    calls = STEPS.verify(image, symbols, materialized, method, assembly, FIELDS.calls(fields) + [setter])
    start = symbols[f'boom_m{uid}_body']
    end = next(b for a, b, _ in materialized['runtime_functions'] if a == start)
    body = image.at(start, end - start)
    trace = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    throw = _path(body, trace, uid, calls[0]['call_RVA'] - start, calls[1]['call_RVA'] - start, values)
    target = start + throw + 10 + struct.unpack_from('<i', body, throw + 6)[0]
    require(target == symbols['boom_exception_materialize'], 'Wrong exception materialization target')
    return dict(caller=uid, target=edge['target'], calls=calls, value_bits=64, map_id=fid,
                record_RVA=record, throw_RVA=start + throw, execution_inferred=False)
