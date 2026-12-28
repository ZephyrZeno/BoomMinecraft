"""Verify direct covariant return bridges with zero or one reference argument."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('bridge_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STEPS = _load('original-method-steps-linked')
TYPES = _load('original-field-getter-source')
require = STEPS.require


def _layout(descriptor):
    params, sep, result = descriptor.partition(')')
    require(sep and params.startswith('(') and result.startswith('L'), 'Expected a class return')
    if params == '(':
        return 1, [0, 1, 4], result
    arg = TYPES.shape('()' + params[1:])
    require(arg and arg.reference, 'Expected a single reference argument')
    return 2, [0, 1, 2, 5], result


def project(sources, method, call, target):
    """Tie the bridge and narrower method to the same original class and loader."""
    uid, cid = method['UID'], method['Class']
    owner = sources.classes[cid]
    raw = sources.raw(owner)
    index = method['declared_slot']
    require(owner['id'] == cid and raw.name == owner['name'] and owner['origin']['sha256'] == method['Class_SHA256']
            and 0 <= index < len(owner['method_ids']) and owner['method_ids'][index] == uid,
            'Wrong bridge owner or slot')
    decl = raw.methods[index]
    code = raw.code(decl)
    slots, pcs, wide = _layout(method['descriptor'])
    require(method['access'] == 0x1041 and all(decl[k] == method[k] for k in ('access', 'descriptor', 'name'))
            and code and not code['handlers'] and not method['original_handlers']
            and code['max_stack'] == method['max_stack'] == code['max_locals'] == method['max_locals'] == slots
            and sha256(code['bytes']).hexdigest() == method['Code_SHA256']
            and code['bytes'].hex() == method['Code_hex'] and method['emitted_PCs'] == pcs,
            'Expected a public synthetic bridge with matching locals')
    cp = call['constant']
    loads = b'\x2a' if slots == 1 else b'\x2a\x2b'
    require(type(cp) is int and 0 < cp <= 65535
            and code['bytes'] == loads + b'\xb6' + struct.pack('>H', cp) + b'\xb0'
            and call['caller'] == uid and call['kind'] == 'selected'
            and call['PC'] == slots and call['end_PC'] == pcs[-1] and call['opcode'] == 182,
            'Expected the original reference loads, invokevirtual and areturn')
    member = raw.member(cp)
    callee = call['target']
    require(member == call['member'] and not member['interface'] and member['owner'] == raw.name
            and member['name'] == method['name'] and type(callee) is int and callee != uid
            and owner['method_ids'].count(callee) == 1 and call['defining_class'] == cid
            and call['label'] == f'boom_m{callee}', 'Different virtual target')
    resolved = raw.methods[owner['method_ids'].index(callee)]
    flags = resolved['access']
    require(not raw.access & 0x200 and flags & 0x50f == 1 and (raw.access | flags) & 0x10,
            'Expected a concrete public method on a final class or a final public method')
    body = raw.code(resolved)
    require(body and target['class_id'] == cid and target['source_sha256'] == method['Class_SHA256']
            and all(resolved[k] == member[k] == target[k] for k in ('name', 'descriptor'))
            and sha256(body['bytes']).hexdigest() == target['code_sha256'], 'Different selected method')
    _, _, narrow = _layout(member['descriptor'])
    require(method['descriptor'].partition(')')[0] == member['descriptor'].partition(')')[0]
            and narrow != wide and TYPES.valid_return(narrow, wide, sources=sources, loader=owner['origin']['loader']),
            'Changed argument types or non-covariant return in this loader')
    return dict(UID=uid, call=call, return_type=wide, declared_return=narrow,
                resolved_method=callee, execution_inferred=False)


def verify(image, symbols, materialized, method, assembly, plan):
    """Verify the Win64 receiver, exception branches and reference result in the linked body."""
    uid = method['UID']
    target = plan['resolved_method']
    slots, pcs, wide = _layout(method['descriptor'])
    require(uid == plan['UID'] and method['emitted_PCs'] == pcs and plan['return_type'] == wide
            and plan['call']['target'] == target and plan['call']['label'] == f'boom_m{target}'
            and plan['call']['PC'] == slots and plan['call']['opcode'] == 182, 'Wrong direct bridge method')
    edge, = STEPS.verify(image, symbols, materialized, method, assembly, [plan['call']])
    start = symbols[f'boom_m{uid}_body']
    end, = [b for a, b, _ in materialized['runtime_functions'] if a == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    _, invoke, finish = spans[slots]
    # The operand stack starts immediately after the receiver and any argument.
    stack = 192 + slots * 8
    prepare = bytearray()
    for i in range(slots):
        _, lo, hi = spans[i]
        load = bytes.fromhex('488b8424') + struct.pack('<I', 192 + 8 * i)
        store = bytes.fromhex('48898424') + struct.pack('<I', stack + 8 * i)
        require(body[lo:hi] == load + store, 'Changed bridge local or stack slot')
        prepare += bytes.fromhex('488b8424') + struct.pack('<I', stack + 8 * i)
        prepare += bytes.fromhex('48894424') + bytes([64 + 8 * i])
    prepare += bytes.fromhex('488b4c2430 488d542440')
    call = edge['call_RVA'] - start
    position = bytes.fromhex('41c74204') + struct.pack('<I', slots) + bytes.fromhex('41c74208') + struct.pack('<I', uid)
    context = bytes.fromhex('4c8b542430')
    check = bytes.fromhex('4883bc24') + struct.pack('<I', stack) + b'\x00'
    null = context + bytes.fromhex('41c702 04000000') + position
    load = bytes.fromhex('488b8424') + struct.pack('<I', stack)
    store = bytes.fromhex('48898424') + struct.pack('<I', stack)
    marker = invoke - spans[slots - 1][2]
    result = finish + marker
    fail = result + len(load) + 2
    require(body[invoke:call] == check + b'\x75' + bytes([len(null) + 2]) + null
            + b'\xeb' + bytes([fail - call + len(prepare)]) + prepare, 'Different bridge argument or null guard')
    # The two-local emitter also checks the pending exception reference at context + 16.
    pending = bytes.fromhex('49837a1000 75') + bytes([fail - finish + len(store)]) if slots == 2 else b''
    require(body[call + 5:finish] == context + bytes.fromhex('41833a00 75')
            + bytes([fail - finish + len(store) + len(pending)]) + pending + store,
            'Changed exception check or result slot')
    require(body[result:fail] == load + bytes.fromhex('eb0c'), 'Different reference return')
    require(body[fail:fail + 6] == bytes.fromhex('488b4c2430 e8')
            and start + fail + 10 + struct.unpack_from('<i', body, fail + 6)[0] == symbols['boom_exception_materialize']
            and body[fail + 10:fail + 20] == bytes.fromhex('33c0 48898424') + struct.pack('<I', 240 + 16 * slots),
            'Wrong shared exit')
    return dict(verified=True, UID=uid, edge=edge, return_RVA=start + result, failure_RVA=start + fail,
                execution_inferred=False)
