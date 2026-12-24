"""Bind an original invoke/checkcast/areturn tail to its linked Win64 reference flow."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('cast_return_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RETURN = _load('original-reference-return-linked')
IR = RETURN.STATIC.IR
STEPS = RETURN.STATIC.STEPS
require = STEPS.require


def _tail(code, method, call):
    ops = list(IR.stream(code))
    require(len(ops) >= 3 and [op['pc'] for op in ops] == method['emitted_PCs']
            and sha256(code).hexdigest() == method['Code_SHA256']
            and code.hex() == method['Code_hex'], 'Replayed method differs from Code')
    invoke, cast, ret = ops[-3:]
    require(invoke['opcode'] in (182, 183, 184, 185) and cast['opcode'] == 192
            and ret['opcode'] == 176 and ret['next'] == len(code), 'Expected invoke, checkcast and areturn')
    require((invoke['pc'], invoke['opcode'], invoke['operand']['Constant'], cast['pc'])
            == (call['PC'], call['opcode'], call['constant'], call['end_PC'])
            and method['UID'] == call['caller'] and not method['original_handlers'],
            'Unexpected invoke before cast')
    return cast, ret


def _flow(body, start, symbols, method, assembly, call, target):
    """Follow the producer result and both failure branches through the return spill."""
    uid = method['UID']
    before, cast, ret = method['emitted_PCs'][-3:]
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    next_pc, lo, hi = spans[before]
    last, begin, end = spans[cast]
    at = call['call_RVA'] - start
    require(next_pc == cast and last == ret and lo <= at < hi, 'Producer outside original interval')
    slot = 192 + 8 * method['max_locals']
    trace = slot + 8 * method['max_stack']
    spill = trace + 48
    size = struct.pack('<I', ((trace + 56 + 15) & ~15) + 8)
    require(body.startswith(b'\x48\x81\xec' + size), 'Unexpected Win64 frame')

    def exact(data):
        nonlocal at
        require(body.startswith(data, at), f'Unexpected cast return instruction at {at}')
        at += len(data)

    def relative(op, key):
        nonlocal at
        exact(bytes.fromhex(op))
        require(at + 4 <= len(body) and symbols.get(key, 0) > 0
                and start + at + 4 + struct.unpack_from('<i', body, at)[0] == symbols[key],
                'Wrong cast return target ' + key)
        at += 4

    def stack(op, offset):
        exact(bytes.fromhex(op) + struct.pack('<I', offset))

    def jump():
        nonlocal at
        exact(b'\xeb')
        require(at < len(body), 'Truncated jump')
        at += 1
        return at + struct.unpack_from('<b', body, at - 1)[0]

    def marker(pc):
        stack('c78424', trace + 24)
        exact(struct.pack('<I', pc))

    status = bytes.fromhex('4c8b542430 41833a00')
    relative('e8', call['label'])
    exact(status)
    at, failed_invoke = RETURN.BUDGET.branch(body, at, 0x75)
    stack('48898424', slot)
    require(at == hi, 'Producer does not lead to checkcast')
    marker(cast)
    require(at == begin, 'Wrong cast PC')
    stack('488b8c24', slot)
    relative('488d15', 'boom_runtime_type_map')
    relative('4c8d05', f'boom_t{target}')
    exact(bytes.fromhex('4c8b4c2430'))
    cast_rva = start + at
    relative('e8', 'boom_runtime_cast')
    exact(status)
    at, ok = RETURN.BUDGET.branch(body, at, 0x74)
    exact(bytes.fromhex('41c74204') + struct.pack('<I', cast))
    exact(bytes.fromhex('41c74208') + struct.pack('<I', uid))
    failed_cast = jump()
    require(ok == at, 'Cast success bypasses result')
    stack('48898424', slot)
    require(at == end, 'Wrong areturn position')
    marker(ret)
    stack('488b8424', slot)
    success = jump()
    require(failed_invoke == failed_cast == at, 'Wrong reference exception path')
    exact(bytes.fromhex('488b4c2430'))
    relative('e8', 'boom_exception_materialize')
    exact(bytes.fromhex('33c0'))
    require(success == at, 'Successful return must skip exception handling')
    stack('48898424', spill)
    relative('488d0d', 'boom_trace_pool')
    stack('488d9424', trace)
    exact(bytes.fromhex('4c8b442430'))
    relative('e8', 'boom_trace_leave')
    stack('488b8424', spill)
    exact(bytes.fromhex('4c8b542430 41ff4a0c'))
    epilogue = jump()
    require(epilogue >= at and body[epilogue:] == b'\x48\x81\xc4' + size + b'\xc3',
            'Wrong reference epilogue')
    return dict(verified=True, UID=uid, type_id=target, producer_RVA=call['call_RVA'],
                cast_RVA=cast_rva, return_RVA=start + end, throw_RVA=start + failed_cast,
                result_bits=64, execution_inferred=False)


def verify(image, symbols, method, assembly, call, owner, blob, target):
    """Require the exact class constant and declared reference result in the caller's loader."""
    raw = IR.Source(blob)
    slot = method['declared_slot']
    require(sha256(blob).hexdigest() == owner['origin']['sha256'] == method['Class_SHA256']
            and owner['id'] == method['Class'] and owner['name'] == raw.name
            and 0 <= slot < len(raw.methods) == len(owner['method_ids'])
            and owner['method_ids'][slot] == method['UID'], 'Different cast caller')
    declaration = raw.methods[slot]
    code = raw.code(declaration)
    require(all(declaration[k] == method[k] for k in ('name', 'descriptor', 'access'))
            and not code['handlers'] and code['max_stack'] == method['max_stack']
            and code['max_locals'] == method['max_locals'], 'Different cast declaration')
    cast, _ = _tail(code['bytes'], method, call)
    name = raw.class_name(cast['operand']['Constant'])
    require(name == target['name'] and target['origin']['loader'] == owner['origin']['loader']
            and method['descriptor'].endswith(')L' + name + ';'), 'Wrong return class or loader')
    start = symbols[f"boom_m{method['UID']}_body"]
    ends = [end for pos, end, _ in image.frames if pos == start]
    require(len(ends) == 1 and 0 < start < ends[0]
            and image.virtual_section(start, ends[0] - start)['flags'] & 0xa0000000 == 0x20000000,
            'Invalid cast method frame')
    return _flow(image.at(start, ends[0] - start), start, symbols, method, assembly, call, target['id'])
