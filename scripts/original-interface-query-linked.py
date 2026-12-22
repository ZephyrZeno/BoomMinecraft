"""Check an instance call returning the receiver of a no-argument interface query."""
import hashlib
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location(
    'forward_steps', Path(__file__).with_name('original-method-steps-linked.py'))
STEPS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(STEPS)
require = STEPS.require


def qualify(method, calls, sites):
    """Bind both invokes to the original constants, descriptors and dispatch records."""
    code = bytes.fromhex(method['Code_hex'])
    require(hashlib.sha256(code).hexdigest() == method['Code_SHA256']
            and method['descriptor'] == '()I' and not method['access'] & 0x528
            and method['max_locals'] == method['max_stack'] == 1
            and not method['original_handlers'] and not method['deferred_types']
            and method['emitted_PCs'] == [0, 1, 4, 9] and len(code) == 10
            and code[:2] == b'\x2a\xb6' and code[4] == 185 and code[7:] == b'\x01\x00\xac',
            'Expected aload_0, invokevirtual, invokeinterface and ireturn')
    require(len(calls) == len(method['bindings']) == 2, 'Expected two invocation records')
    getter, query = calls
    owner = query['member']['owner']
    require(owner and getter['member']['descriptor'] == '()L' + owner + ';'
            and query['member']['descriptor'] == method['descriptor'],
            'The getter must return the queried interface')
    uid = method['UID']
    for edge, binding, pc, end, kind in zip(
            calls, method['bindings'], (1, 4), (4, 9), ('virtual-dispatch', 'interface-dispatch')):
        index = int.from_bytes(code[pc+1:pc+3], 'big')
        label = f"boom_batch_call_{method['Class']}_{index}_{code[pc]}"
        require(index > 0 and edge['caller'] == uid and edge['PC'] == pc
                and edge['end_PC'] == end and edge['kind'] == kind
                and edge['constant'] == index and edge['opcode'] == code[pc]
                and edge['label'] == label and label in sites and edge['member']['interface'] is (pc == 4),
                'Different invocation in the forwarding path')
        site = sites[label]
        require(site['class_sha256'] == method['Class_SHA256'] and uid in site['caller_methods']
                and site['diagnostic'] is None and site['caller_class'] == method['Class']
                and site['dispatch']['interface'] is (pc == 4)
                and site['descriptor'] == edge['member']['descriptor']
                and binding['caller_method'] == uid and binding['kind'] == 'virtual_dispatch'
                and all(binding[key] == site[key] for key in (
                    'dispatch', 'descriptor', 'caller_class', 'resolved_method', 'constant', 'opcode', 'label'))
                and all(site[key] == edge[key] for key in ('constant', 'opcode', 'label')),
                'Different receiver, source or dispatch binding')
    require(getter['target'] == sites[getter['label']]['resolved_method'], 'Different getter method')


def _flow(body, start, uid, steps, throw_helper):
    """Check the one-local Win64 frame from the receiver load to the result spill."""
    first, second = [s['call_RVA'] - start for s in steps]
    hx = bytes.fromhex
    word = struct.Struct('<I').pack
    context = hx('4c8b542430')
    trace = hx('c78424 e8000000')
    push = hx('48898424 c8000000')
    copy = hx('488b8424 c8000000 4889442440 488b4c2430 488d542440')

    def receiver(pc, nonnull, on_null):
        stamp = hx('41c74204') + word(pc) + hx('41c74208') + word(uid)
        return (trace + word(pc) + context + stamp + hx('4883bc24 c8000000 00') + nonnull
                + context + hx('41c702 04000000') + stamp + on_null + copy)

    # Null and pending-exception paths converge at the same materialization call.
    # The first invocation uses near branches, the second uses short branches.
    load = (hx('488b9424 08010000 488b02 48898424 c0000000') + trace + word(0)
            + hx('488b8424 c0000000') + push)
    before = load + receiver(1, hx('7521'), hx('e9 bf000000'))
    require(first >= len(before) and body[first-len(before):first] == before,
            'Unexpected argument load or first receiver check')
    forward = context + hx('41833a00 0f85 94000000') + push + receiver(4, hx('751e'), hx('eb43'))
    require(body[first+5:second] == forward, 'Invalid forwarding or exception path')
    result = (context + hx('41833a00 751c') + push + trace + word(9)
              + hx('8b8424 c8000000 eb0c 488b4c2430 e8'))
    operand = second + 5 + len(result)
    require(body[second+5:operand] == result and operand + 14 <= len(body)
            and start + operand + 4 + struct.unpack_from('<i', body, operand)[0] == throw_helper
            and body[operand+4:operand+14] == hx('33c0 48898424 00010000'),
            'Invalid integer result or exception helper')
    return dict(load_RVA=start + first - len(before), forward_RVA=start + second - len(copy),
                throw_call_RVA=start + operand - 1, spill_RVA=start + operand + 6)


def verify(image, symbols, material, method, assembly, calls, sites):
    qualify(method, calls, sites)
    steps = STEPS.verify(image, symbols, material, method, assembly, calls)
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    flow = _flow(image.at(start, end - start), start, uid, steps, symbols['boom_exception_materialize'])
    return dict(verified=True, UID=uid, steps=steps, execution_inferred=False, **flow)
