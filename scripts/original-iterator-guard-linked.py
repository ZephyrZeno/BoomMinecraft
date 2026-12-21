"""Check the linked hasNext guard and the exceptional exit of an iterator next method."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('iterator_steps', Path(__file__).with_name('original-method-steps-linked.py'))
STEPS = module_from_spec(_spec)
_spec.loader.exec_module(STEPS)
require = STEPS.require


def plan(method, calls, exception_class):
    """Match the original no-arg guard, branch destination and exception constructor."""
    uid = method['UID']
    code = bytes.fromhex(method['Code_hex'])
    require(sha256(code).hexdigest() == method['Code_SHA256'] and not method['original_handlers']
            and method['emitted_PCs'][:8] == [0, 1, 4, 7, 10, 11, 14, 15]
            and method['name'] == 'next' and method['descriptor'].startswith('()L')
            and not method['access'] & 0x528 and method['max_locals'] == 1
            and len(code) > 15 and code[:2] == b'\x2a\xb6' and code[4:8] == b'\x9a\x00\x0b\xbb'
            and code[10:12] == b'\x59\xb7' and code[14] == 191,
            'Expected ifne over new, dup, invokespecial and athrow')
    edges = [e for e in calls if e['caller'] == uid and e['PC'] < 15]
    require(len(edges) == 2, 'Missing or duplicate iterator guard calls')
    predicate, ctor = edges
    for edge, pc, name, descriptor in ((predicate, 1, 'hasNext', '()Z'), (ctor, 11, '<init>', '()V')):
        member = edge['member']
        require(edge['PC'] == pc and edge['end_PC'] == pc + 3 and edge['opcode'] == code[pc]
                and edge['constant'] == int.from_bytes(code[pc+1:pc+3], 'big')
                and not member['interface'] and member['name'] == name and member['descriptor'] == descriptor,
                'Different iterator guard member')
    require(predicate['kind'] == 'virtual-dispatch' and ctor['kind'] == 'selected'
            and ctor['member']['owner'] == 'java/util/NoSuchElementException'
            and ctor['defining_class'] == exception_class and ctor['label'] == 'boom_m' + str(ctor['target']),
            'Unexpected iterator exception class or dispatch')
    sites = [(1, 4, predicate['label']), (7, 10, 'boom_class_ensure32'), (7, 10, 'boom_object_new'),
             (11, 14, ctor['label']), (14, 15, 'boom_exception_set32')]
    return [dict(caller=uid, PC=pc, end_PC=end, label=name) for pc, end, name in sites]


def _guard(body, base, spans, symbols, calls, exception_class, throwable_type):
    """Follow all five calls and the branches of this Win64 frame to their actual destinations."""
    uid = calls[0]['caller']
    word = struct.Struct('<I').pack
    hx = bytes.fromhex
    pos = spans[1][1]

    def take(data):
        nonlocal pos
        require(body.startswith(data, pos), 'Unexpected iterator guard instruction at ' + str(pos))
        pos += len(data)

    def relative(op, address):
        take(hx(op))
        take(struct.pack('<i', address - base - pos - 4))

    def call(i):
        edge = calls[i]
        require(base + pos == edge['call_RVA'] and symbols[edge['label']] == edge['adapter_RVA'],
                'Wrong iterator guard call site')
        relative('e8', edge['adapter_RVA'])

    def advance(pc, successor):
        nonlocal pos
        require(pos == spans[pc][2] and spans[pc][0] == successor, 'Unexpected iterator step boundary')
        pos = spans[successor][1]

    def mark(pc):
        take(hx('41c74204') + word(pc) + hx('41c74208') + word(uid))

    take(hx('4c8b542430'))
    mark(1)
    take(hx('4883bc24 c8000000 00 7521 4c8b542430 41c702 04000000'))
    mark(1)
    require(pos + 5 <= len(body), 'Missing iterator failure jump')
    failure = pos + 5 + struct.unpack_from('<i', body, pos + 1)[0]
    require(spans[15][1] < failure <= len(body) - 10, 'Invalid iterator exception target')
    fail = base + failure
    relative('e9', fail)
    take(hx('488b8424 c8000000 4889442440 488b4c2430 488d542440'))
    call(0)
    take(hx('4c8b542430 41833a00'))
    relative('0f85', fail)
    take(hx('48898424 c8000000'))
    advance(1, 4)
    take(hx('83bc24 c8000000 00'))
    success = base + spans[14][2]
    relative('0f85', success)
    advance(4, 7)
    relative('488d0d', symbols['boom_class' + str(exception_class)])
    take(hx('488b542430'))
    call(1)
    take(hx('85c0 741a 4c8b542430'))
    mark(7)
    relative('e9', fail)
    relative('488b0d', symbols['boom_heap_ptr'])
    relative('488d15', symbols['boom_layout' + str(exception_class)])
    take(hx('4c8b442430'))
    call(2)
    take(hx('4c8b542430 41833a00 7415'))
    mark(7)
    relative('e9', fail)
    take(hx('48898424 c8000000'))
    advance(7, 10)
    take(hx('488b8424 c8000000 48898424 d0000000'))
    advance(10, 11)
    take(hx('488b8424 d0000000 4889442440 488b4c2430 488d542440'))
    call(3)
    take(hx('4c8b542430 41833a00'))
    relative('0f85', fail)
    advance(11, 14)
    take(hx('488b4c2430 c74104 0e000000 c74108') + word(uid))
    take(hx('488b9424 c8000000 4885d2 750b c701 04000000'))
    relative('e9', fail)
    relative('4c8d05', symbols['boom_runtime_type_map'])
    relative('4c8d0d', symbols['boom_t' + str(throwable_type)])
    call(4)
    relative('e9', fail)
    advance(14, 15)
    pos = failure
    take(hx('488b4c2430'))
    relative('e8', symbols['boom_exception_materialize'])
    return dict(success_RVA=success, failure_RVA=fail)


def verify(image, symbols, material, method, assembly, calls, exception_class, throwable_type):
    steps = plan(method, calls, exception_class)
    linked = STEPS.verify(image, symbols, material, method, assembly, steps)
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    branch = _guard(body, start, spans, symbols, linked, exception_class, throwable_type)
    return dict(verified=True, UID=uid, steps=linked, execution_inferred=False, **branch)
