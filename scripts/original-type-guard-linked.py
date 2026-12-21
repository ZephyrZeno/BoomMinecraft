"""Check an original instanceof and its linked ifne branch to a named checkcast."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('guard_steps', Path(__file__).with_name('original-method-steps-linked.py'))
STEPS = module_from_spec(_spec)
_spec.loader.exec_module(STEPS)
require = STEPS.require


def _guard(method, cast):
    code = bytes.fromhex(method['Code_hex'])
    pcs = method['emitted_PCs']
    at = cast['PC']
    require(cast['caller'] == method['UID'] and cast['label'] == 'boom_runtime_cast'
            and at in pcs and cast['end_PC'] == at + 3 and at + 3 in pcs and at >= 10,
            'Expected a named cast after the guard')
    # aload_n, instanceof, ifne, iconst_0, ireturn, aload_n, checkcast.
    start = at - 10
    load = code[start]
    cp = int.from_bytes(code[start + 2:start + 4], 'big')
    require(0x2a <= load <= 0x2d and cp == cast['constant'] and cp > 0
            and code[at:at + 3] == b'\xc0' + code[start + 2:start + 4]
            and code[start + 1] == 193 and code[start + 4:at] == b'\x9a\x00\x05\x03\xac' + bytes([load])
            and [pc - start for pc in pcs if start <= pc <= at] == [0, 1, 4, 7, 8, 9, 10],
            'Different type test or branch target')
    return dict(cast, PC=start + 1, end_PC=start + 4, label='boom_runtime_instanceof')


def _branch(data, end, target):
    if data.startswith(b'\x75') and len(data) == 2:
        displacement = struct.unpack_from('<b', data, 1)[0]
    elif data.startswith(b'\x0f\x85') and len(data) == 6:
        displacement = struct.unpack_from('<i', data, 2)[0]
    else:
        raise ValueError('Expected a single nonzero branch')
    require(end + displacement == target, 'Different nonzero target')


def verify(image, symbols, materialized, method, assembly, cast):
    """The caller separately verifies the loader-resolved checkcast and its helper arguments."""
    probe = _guard(method, cast)
    edge, = STEPS.verify(image, symbols, materialized, method, assembly, [probe])
    start = symbols[f"boom_m{method['UID']}_body"]
    end, = [b for a, b, _ in materialized['runtime_functions'] if a == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, method['UID'], method['emitted_PCs'], assembly)
    pc = probe['PC']
    _, lo, hi = spans[pc]
    call = edge['call_RVA'] - start
    require(call - lo == 27 and body[lo:lo + 4] == bytes.fromhex('488b8c24')
            and body[call - 5:call] == bytes.fromhex('4c8b4c2430'), 'Different object or context')
    slot = body[lo + 4:lo + 8]
    require(body[hi - 8:hi] == bytes.fromhex('48898424') + slot, 'Missing instanceof result')
    for pos, opcode, name in ((call - 19, '488d15', 'boom_runtime_type_map'),
                              (call - 12, '4c8d05', 'boom_t' + str(cast['target_type']))):
        delta = struct.unpack_from('<i', body, pos + 3)[0]
        require(body[pos:pos + 3] == bytes.fromhex(opcode) and start + pos + 7 + delta == symbols[name] > 0,
                'Different type argument')
    _, test, fall = spans[probe['end_PC']]
    require(body[test:test + 8] == bytes.fromhex('83bc24') + slot + b'\0',
            'Branch does not test the instanceof result')
    target = spans[cast['PC'] - 2][2]
    _branch(body[test + 8:fall], fall, target)
    return dict(edge, verified=True, type_RVA=symbols['boom_t' + str(cast['target_type'])],
                success_RVA=start + target, fallback_RVA=start + fall, execution_inferred=False)
