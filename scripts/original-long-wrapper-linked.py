"""Check a linked new/dup, pointer getter, long read and wrapper constructor.

The caller plan comes from original-retained-invocations-linked. Its receiver
tables establish dispatch. Here we check the values crossing those calls.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('wrapper_field', Path(__file__).with_name('original-static-int-linked.py'))
FIELD = module_from_spec(spec)
spec.loader.exec_module(FIELD)
STEPS = FIELD.STEPS
require = STEPS.require


def _source(method, raw, edges, calls):
    uid = method['UID']
    code = bytes.fromhex(method['Code_hex'])
    declaration = raw.methods[method['declared_slot']]
    require(code == raw.code(declaration)['bytes'] and sha256(code).hexdigest() == method['Code_SHA256']
            and declaration['descriptor'] == method['descriptor'] and declaration['name'] == method['name']
            and not declaration['access'] & 8 and method['max_locals'] == 1 and method['max_stack'] == 5
            and not method['original_handlers'], 'Wrong original wrapper method')
    ops = list(FIELD.IR.stream(code))
    require([op['opcode'] for op in ops] == [187, 89, 42, 182, 9, 182, 183, 176]
            and method['emitted_PCs'] == [op['pc'] for op in ops], 'Expected a zero-offset long wrapper')
    owner = raw.class_name(int.from_bytes(code[1:3], 'big'))
    require(method['descriptor'] == f'()L{owner};' and len(edges) == len(calls) == 3,
            'Allocated type or wrapper calls differ')
    for op, edge, call in zip((ops[3], ops[5], ops[6]), edges, calls):
        index = op['operand']['Constant']
        label = (f"boom_m{edge['target']}" if op['opcode'] == 183 else
                 f"boom_batch_call_{method['Class']}_{index}_182")
        require(uid == edge['caller'] == call['caller'] and op['pc'] == edge['PC'] == call['PC']
                and edge['opcode'] == op['opcode'] and edge['constant'] == index
                and edge['member'] == raw.member(index) and not edge['member']['interface']
                and call['label'] == label and op['next'] == call['end_PC'], 'Changed wrapper invocation')
    getter, read, ctor = [e['member'] for e in edges]
    require(getter['descriptor'] == f"()L{read['owner']};" and read['descriptor'] == '(J)J'
            and ctor['owner'] == owner and ctor['name'] == '<init>' and ctor['descriptor'] == '(J)V'
            and edges[2]['kind'] == 'selected', 'Invalid read or constructor signature')
    return edges[2]['defining_class']


def _mov(slot, *, store=False):
    # Local and operand slots are eight bytes wide, including Java long.
    return (b'\x48\x89' if store else b'\x48\x8b') + (
        b'\x44\x24' + bytes([slot]) if slot < 128 else b'\x84\x24' + struct.pack('<i', slot))


def _arguments(*slots):
    return b''.join(_mov(slot) + _mov(64 + i * 8, store=True) for i, slot in enumerate(slots)) + (
        b'\x48\x8b\x4c\x24\x30\x48\x8d\x54\x24\x40')


def _check_result(block, tail):
    # Test the exception context, then a short or near JNE. No EAX writes
    # may intervene between the callee and the full-width result store.
    prefix = b'\x4c\x8b\x54\x24\x30\x41\x83\x3a\x00'
    branch = block[len(prefix):]
    require(block.startswith(prefix) and (
        (branch.startswith(b'\x75') and len(branch) >= 2 and branch[2:] == tail)
        or (branch.startswith(b'\x0f\x85') and len(branch) >= 6 and branch[6:] == tail)),
        'Changed exception check or truncated result')


def verify(image, symbols, materialized, method, assembly, raw, edges, calls):
    """Check the linked success path without inferring that it executed."""
    cid = _source(method, raw, edges, calls)
    uid = method['UID']
    helpers = [dict(caller=uid, PC=0, end_PC=3, label=name)
               for name in ('boom_class_ensure32', 'boom_object_new')]
    linked = STEPS.verify(image, symbols, materialized, method, assembly, helpers + calls)
    start = symbols[f'boom_m{uid}_body']
    end = next(b for a, b, _ in materialized['runtime_functions'] if a == start)
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    ensure, allocate, getter, read, ctor = [row['call_RVA'] - start for row in linked]
    _, lo, hi = spans[0]
    FIELD._reference(body, start, lo, ensure, b'\x48\x8d\x0d', symbols[f'boom_class{cid}'])
    FIELD._reference(body, start, ensure + 5, allocate, b'\x48\x8d\x15', symbols[f'boom_layout{cid}'])
    # The batch ABI reserves 192 bytes before local 0. The wrapper is
    # duplicated because invokespecial consumes its receiver and returns void.
    obj, duplicate, result, offset = 200, 208, 216, 224
    require(body[allocate + 5:hi].endswith(_mov(obj, store=True))
            and body[slice(*spans[3][1:])] == _mov(obj) + _mov(duplicate, store=True)
            and body[slice(*spans[4][1:])] == _mov(192) + _mov(result, store=True),
            'Changed allocation, duplicate or getter receiver')
    require(body[slice(*spans[8][1:])] == b'\x48\xc7\xc0\x00\x00\x00\x00' + _mov(offset, store=True),
            'Expected a zero long offset')
    for pc, at, args in ((5, getter, (result,)), (9, read, (result, offset)), (12, ctor, (duplicate, result))):
        _, lo, hi = spans[pc]
        setup = body[lo:at]
        expected = _arguments(*args)
        require(setup == expected if pc == 12 else setup.endswith(expected), 'Changed 64-bit call arguments')
        _check_result(body[at + 5:hi], b'' if pc == 12 else _mov(result, store=True))
    # _trace already matched the final PC store, including its stack slot.
    last = spans[12][2]
    ret = last + (8 if body[last + 1] == 0x44 else 11)
    require(body.startswith(_mov(obj), ret) and body[ret + 8:ret + 9] in (b'\xeb', b'\xe9'),
            'Expected return of the initialized object')
    return dict(caller=uid, wrapper_class=cid, calls=linked[2:], allocation_RVA=start + allocate,
                return_RVA=start + ret, value_bits=64, offset=0, execution_inferred=False)
