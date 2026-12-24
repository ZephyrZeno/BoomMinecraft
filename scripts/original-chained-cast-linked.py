"""Verify a cast reference reused as the receiver of the next linked Java call."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('chained_result', Path(__file__).with_name('original-cast-return-linked.py'))
TAIL = module_from_spec(_spec)
_spec.loader.exec_module(TAIL)
require = TAIL.require


def _plan(method, calls, fields):
    """Recognize the chain from Code, independently of the generated assembly."""
    ops = list(TAIL.IR.stream(bytes.fromhex(method['Code_hex'])))
    require(len(ops) >= 8 and method['max_stack'] == 3 and not method['original_handlers'],
            'Unexpected chained method shape')
    first, cast, field, arg, box, second, final, ret = ops[-8:]
    require([o['opcode'] for o in ops[-8:]] == [182, 192, 178, arg['opcode'], 184, 182, 192, 176]
            and 26 <= arg['opcode'] <= 29 and arg['opcode'] - 26 < method['max_locals']
            and cast['operand'] == final['operand'] and first['operand'] == second['operand'],
            'Expected repeated virtual call and cast with one boxed int argument')
    uid = method['UID']
    steps = []
    for op in (first, box, second):
        matches = [c for c in calls if c['caller'] == uid and c['PC'] == op['pc']]
        require(len(matches) == 1, 'Missing or duplicate chain call')
        call = matches[0]
        require(call['opcode'] == op['opcode'] and call['constant'] == op['operand']['Constant']
                and call['end_PC'] == op['next'] and call['kind'] in ('selected', 'original-code')
                and call['label'] == f"boom_m{call['target']}", 'Changed chain binding')
        steps.append(call)
    require(steps[0]['target'] == steps[-1]['target'], 'Different second invocation')
    matches = [f for f in fields if f['caller'] == uid and f['PC'] == field['pc']]
    require(len(matches) == 1 and matches[0]['opcode'] == 178 and not matches[0]['foreign']
            and matches[0]['owner'] == method['Class'] and matches[0]['descriptor'].startswith('L'),
            'Expected a verified local static reference')
    return dict(calls=steps, field=matches[0], local=arg['opcode'] - 26,
                boundaries=[o['pc'] for o in (first, cast, field, arg, box, second)])


def _bridge(body, start, symbols, method, assembly, plan, result):
    uid = method['UID']
    spans = TAIL.STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    source, cast, field, arg, box, second = plan['boundaries']
    producer, boxing, consumer = plan['calls']
    slot = 192 + 8 * method['max_locals']
    trace_pc = slot + 48
    at = producer['call_RVA'] - start
    require(spans[source][1] <= at < spans[source][2], 'First call outside its PC')
    throw = result['throw_RVA'] - start

    def exact(data):
        nonlocal at
        require(body.startswith(data, at), f'Unexpected receiver flow at {at}')
        at += len(data)

    def op(hex_bytes):
        exact(bytes.fromhex(hex_bytes))

    def word(value):
        exact(struct.pack('<I', value))

    def relative(prefix, label):
        nonlocal at
        op(prefix)
        require(at + 4 <= len(body) and symbols.get(label, 0) > 0
                and start + at + 4 + struct.unpack_from('<i', body, at)[0] == symbols[label],
                'Wrong receiver target ' + label)
        at += 4

    def advance(previous, pc):
        require(spans[previous][0] == pc and spans[previous][2] == at, 'Unexpected PC transition')
        op('c78424')
        word(trace_pc)
        word(pc)
        require(spans[pc][1] == at, 'Unexpected PC store')

    def failed(condition):
        nonlocal at
        if condition:
            at, destination = TAIL.RETURN.BUDGET.branch(body, at, 0x75)
        else:
            short = body[at:at + 1] == b'\xeb'
            exact(b'\xeb' if short else b'\xe9')
            width = 1 if short else 4
            require(at + width <= len(body), 'Truncated exception branch')
            destination = at + width + int.from_bytes(body[at:at+width], 'little', signed=True)
            at += width
        require(destination == throw, 'Unexpected exception destination')

    def context(pc):
        op('41c74204')
        word(pc)
        op('41c74208')
        word(uid)
        failed(False)

    def invoke(call, output):
        require(at + start == call['call_RVA'], 'Linked invoke position differs')
        relative('e8', call['label'])
        op('4c8b542430 41833a00')
        failed(True)
        op('48898424')
        word(output)

    invoke(producer, slot)
    advance(source, cast)
    op('488b8c24')
    word(slot)
    relative('488d15', 'boom_runtime_type_map')
    relative('4c8d05', f"boom_t{result['type_id']}")
    op('4c8b4c2430')
    cast_rva = start + at
    relative('e8', 'boom_runtime_cast')
    op('4c8b542430 41833a00')
    at, success = TAIL.RETURN.BUDGET.branch(body, at, 0x74)
    context(cast)
    require(at == success, 'First cast skips receiver spill')
    op('48898424')
    word(slot)
    advance(cast, field)
    require(start + at == plan['field']['access_RVA'], 'Wrong static reference position')
    relative('488b05', plan['field']['symbol'])
    op('48898424')
    word(slot + 8)
    advance(field, arg)
    op('488b8424')
    word(192 + 8 * plan['local'])
    op('48898424')
    word(slot + 16)
    advance(arg, box)
    op('488b8424')
    word(slot + 16)
    op('4889442440 488b4c2430 488d542440')
    invoke(boxing, slot + 16)
    advance(box, second)
    op('4883bc24')
    word(slot)
    op('00')
    at, nonnull = TAIL.RETURN.BUDGET.branch(body, at, 0x75)
    op('4c8b542430 41c702 04000000')
    context(second)
    require(at == nonnull, 'Non-null branch skips receiver')
    for i in range(3):
        op('488b8424')
        word(slot + 8 * i)
        op('48894424')
        exact(bytes([64 + 8 * i]))
    op('488b4c2430 488d542440')
    require(start + at == consumer['call_RVA'] == result['producer_RVA'], 'Wrong receiver consumer')
    return dict(verified=True, result=result, first_cast_RVA=cast_rva, receiver_slot=slot,
                first_PC=source, second_PC=second, execution_inferred=False)


def verify(image, symbols, method, assembly, calls, owner, blob, target, fields):
    """Join the first result, static argument, boxing call, null check and final return."""
    plan = _plan(method, calls, fields)
    result = TAIL.verify(image, symbols, method, assembly, plan['calls'][-1], owner, blob, target)
    start = symbols[f"boom_m{method['UID']}_body"]
    end, = [hi for lo, hi, _ in image.frames if lo == start]
    return _bridge(image.at(start, end - start), start, symbols, method, assembly, plan, result)
