"""Check a sequence of receiver calls followed by a static reference adapter on Win64."""
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import struct


_spec = spec_from_file_location('reference_steps', Path(__file__).with_name('original-method-steps-linked.py'))
STEPS = module_from_spec(_spec)
_spec.loader.exec_module(STEPS)
require = STEPS.require


def qualify(method, calls, sites, adapter):
    """Require a single live reference from aload_0 through the final areturn."""
    code = bytes.fromhex(method['Code_hex'])
    uid, cid = method['UID'], method['Class']
    require(len(calls) >= 3 and len(method['bindings']) == len(calls) - 1
            and not method['access'] & 0x528 and method['max_locals'] == method['max_stack'] == 1
            and not method['deferred_types'] and not method['original_handlers']
            and hashlib.sha256(code).hexdigest() == method['Code_SHA256']
            and len(code) == 8 + 5 * (len(calls) - 2) and code[0] == 42 and code[-1] == 176,
            'Expected a receiver, interface calls, a static adapter and areturn')
    pc, result = 1, None
    pcs = [0]
    for edge, binding in zip(calls[:-1], method['bindings'], strict=True):
        pcs.append(pc)
        interface = pc != 1
        op, size, kind = (185, 5, 'interface-dispatch') if interface else (182, 3, 'virtual-dispatch')
        index = int.from_bytes(code[pc+1:pc+3], 'big')
        label = f'boom_batch_call_{cid}_{index}_{op}'
        member = edge['member']
        require(code[pc] == op and index > 0 and (not interface or code[pc+3:pc+5] == b'\x01\x00')
                and edge['caller'] == uid and edge['PC'] == pc and edge['end_PC'] == pc + size
                and edge['kind'] == kind and edge['constant'] == index and edge['opcode'] == op
                and edge['label'] == label and label in sites and member['interface'] is interface,
                'Different receiver instruction or dispatch label')
        require((not interface or result == 'L' + member['owner'] + ';')
                and re.fullmatch(r'\(\)L[^;()\[]+;', member['descriptor']),
                'Discontinuous receiver type or non-reference result')
        result = member['descriptor'][2:]
        site = sites[label]
        require(site['class_sha256'] == method['Class_SHA256'] and site['caller_methods'].count(uid) == 1
                and site['caller_class'] == cid and site['diagnostic'] is None
                and site['dispatch']['interface'] is interface and site['descriptor'] == member['descriptor']
                and binding['kind'] == 'virtual_dispatch' and binding['caller_method'] == uid
                and all(binding[k] == site[k] for k in ('dispatch', 'resolved_method', 'caller_class',
                                                       'constant', 'opcode', 'descriptor', 'label'))
                and all(site[k] == edge[k] for k in ('constant', 'opcode', 'label'))
                and (interface or site['resolved_method'] == edge['target']),
                'Unbound reference dispatch')
        pc += size

    last = calls[-1]
    index = int.from_bytes(code[pc+1:pc+3], 'big')
    require(method['emitted_PCs'] == pcs + [pc, pc + 3] and code[pc] == 184 and index > 0
            and last['PC'] == pc and last['end_PC'] == pc + 3 and last['opcode'] == 184
            and last['caller'] == uid and last['constant'] == index and last['kind'] == 'original-code'
            and last['target'] == adapter['UID'] and last['label'] == 'boom_m' + str(adapter['UID'])
            and last['defining_class'] == adapter['Class'] and adapter['access'] & 8
            and not adapter['access'] & 0x500 and last['member']['interface'] is False
            and last['member']['name'] == adapter['name']
            and re.fullmatch(r'\(\)L[^;()\[]+;', method['descriptor'])
            and last['member']['descriptor'] == adapter['descriptor'] == '(' + result + ')' + method['descriptor'][2:],
            'Wrong static receiver adapter or return type')
    return [{k: edge[k] for k in ('caller', 'PC', 'end_PC', 'label')} for edge in calls]


def _branch(body, pos, conditional):
    """Decode the two Win64 branch widths used for the shared exception path."""
    short, near = (b'\x75', b'\x0f\x85') if conditional else (b'\xeb', b'\xe9')
    if body[pos:pos+1] == short:
        require(pos + 2 <= len(body), 'Short branch cut off')
        return pos + 2, pos + 2 + struct.unpack_from('<b', body, pos+1)[0]
    end = pos + len(near) + 4
    require(body[pos:pos+len(near)] == near and end <= len(body), 'Invalid exception branch')
    return end, end + struct.unpack_from('<i', body, end-4)[0]


def _flow(body, start, uid, spans, steps, materialize):
    """Check the local and operand slots and all null and pending exception jumps."""
    hx = bytes.fromhex
    word = struct.Struct('<I').pack
    context = hx('4c8b542430')
    store = hx('48898424 c8000000')
    read = hx('488b8424 c8000000')
    forward = read + hx('4889442440 488b4c2430 488d542440')
    _, lo, hi = spans[0]
    source = hx('488b9424 08010000 488b02 48898424 c0000000 c78424 e8000000 00000000')
    require(lo >= len(source) and body[lo-len(source):lo] == source
            and body[lo:hi] == hx('488b8424 c0000000') + store, 'Lost initial receiver')
    jumps = []
    for i, step in enumerate(steps):
        pc = step['PC']
        _, pos, hi = spans[pc]
        at = step['call_RVA'] - start
        if i + 1 < len(steps):
            stamp = hx('41c74204') + word(pc) + hx('41c74208') + word(uid)
            check = context + stamp + hx('4883bc24 c8000000 00')
            require(body[pos:pos+len(check)] == check, 'Missing null check')
            pos, nonnull = _branch(body, pos+len(check), True)
            error = context + hx('41c702 04000000') + stamp
            require(body[pos:pos+len(error)] == error, 'Incorrect receiver exception')
            pos, target = _branch(body, pos+len(error), False)
            require(nonnull == pos, 'Unexpected non-null target')
            jumps.append(target)
        require(body[pos:at] == forward, 'Different forwarded argument')
        test = context + hx('41833a00')
        require(body[at+5:at+5+len(test)] == test, 'Missing pending exception check')
        pos, target = _branch(body, at+5+len(test), True)
        jumps.append(target)
        require(body[pos:hi] == store, 'Dropped reference return')
    result = hx('c78424 e8000000') + word(steps[-1]['end_PC']) + read + hx('eb0c')
    throw = hi + len(result)
    require(body[hi:throw] == result and set(jumps) == {throw}
            and len(body) >= throw + 20 and body[throw:throw+6] == hx('488b4c2430 e8')
            and start + throw + 10 + struct.unpack_from('<i', body, throw+6)[0] == materialize
            and body[throw+10:throw+20] == hx('33c0 48898424 00010000'),
            'Unexpected reference return or shared throw path')
    return dict(throw_RVA=start+throw, spill_RVA=start+throw+12, exception_branches=len(jumps))


def verify(image, symbols, material, method, assembly, calls, sites, adapter):
    plan = qualify(method, calls, sites, adapter)
    steps = STEPS.verify(image, symbols, material, method, assembly, plan)
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    flow = _flow(body, start, uid, spans, steps, symbols['boom_exception_materialize'])
    return dict(verified=True, UID=uid, steps=steps, execution_inferred=False, **flow)
