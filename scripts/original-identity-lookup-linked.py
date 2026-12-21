"""Verify a reverse identity lookup over parallel reference arrays in linked x64 code."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('lookup_arrays', Path(__file__).with_name('original-array-steps-linked.py'))
ARRAYS = module_from_spec(_spec)
_spec.loader.exec_module(ARRAYS)
STEPS = ARRAYS.STEPS
require = STEPS.require

PCS = (0, 1, 4, 5, 6, 9, 10, 11, 14, 17, 18, 19, 20, 21, 24, 25, 28, 29, 30, 31, 32, 35)


def plan(method, fields):
    """Bind the loop, both array reads and the miss path to resolved getfield sites."""
    uid = method['UID']
    require(method['descriptor'] == '(Ljava/lang/Object;)Ljava/lang/Object;' and not method['access'] & 8
            and method['max_stack'] == 2 and method['max_locals'] == 4
            and tuple(method['emitted_PCs']) == PCS and not method['original_handlers'],
            'Expected a four-local reference lookup')
    code = bytes.fromhex(method['Code_hex'])
    require(sha256(code).hexdigest() == method['Code_SHA256'] and len(code) == 36 and len(fields) == 4,
            'Changed method or incomplete lookup fields')
    # Constant-pool indices vary across archives. Check each instruction against its resolved slot.
    skeleton = bytearray(code)
    for row, pc, desc in zip(fields, (1, 6, 25, 32), ('[Ljava/lang/Object;', 'I', '[Ljava/lang/Object;',
                                                     'Ljava/lang/Object;'), strict=True):
        index = int.from_bytes(code[pc+1:pc+3], 'big')
        require(row['caller'] == uid and row['PC'] == pc and row['end_PC'] == pc + 3
                and row['opcode'] == code[pc] == 180 and index == row['constant'] and index > 0
                and row['field']['descriptor'] == desc and row['reference'] == (desc != 'I')
                and row['storage_bytes'] == (4 if desc == 'I' else 8)
                and row['label'] == 'boom_field_map' + str(row['map_id']), 'Wrong lookup field')
        skeleton[pc+1:pc+3] = b'\0\0'
    require(len({f['map_id'] for f in fields}) == len({f['constant'] for f in fields}) == 4
            and skeleton == bytes.fromhex('2a b40000 4d 2a b40000 3e 1d 8403ff 990011 2c 1d 32 2b a6fff5'
                                          ' 2a b40000 1d 32 b0 2a b40000 b0'),
            'Expected post-decrement, identity comparison and parallel array hit or default return')
    return [dict(caller=uid, PC=f['PC'], end_PC=f['end_PC'], label=f['label']) for f in fields]


def _branch(data, end, target, short, near):
    if data.startswith(short) and len(data) == len(short) + 1:
        offset = struct.unpack_from('<b', data, len(short))[0]
    elif data.startswith(near) and len(data) == len(near) + 4:
        offset = struct.unpack_from('<i', data, len(near))[0]
    else:
        raise ValueError('Different lookup branch')
    require(end + offset == target, 'Different lookup destination')


def _jump(data, end, target):
    _branch(data, end, target, b'\xeb', b'\xe9')


def _check_loop(body, spans, failure):
    """Check the old count before reading at count - 1 and compare full-width references."""
    hx = bytes.fromhex
    load = hx('488b8424 e0000000')

    def segment(pc):
        _, lo, hi = spans[pc]
        return body[lo:hi]

    for pc, src, dst in ((0, 192, 224), (4, 224, 208), (5, 192, 224), (9, 224, 216),
                         (10, 216, 224), (17, 208, 224), (18, 216, 232), (20, 200, 232),
                         (24, 192, 224), (28, 216, 232), (31, 192, 224)):
        require(segment(pc) == hx('488b8424') + struct.pack('<I', src)
                + hx('48898424') + struct.pack('<I', dst), 'Different local or operand slot')
    require(segment(11) == hx('838424 d8000000 ff'), 'Wrong index increment')
    zero = hx('83bc24 e0000000 00')
    identity = load + hx('483b8424 e8000000')
    require(segment(14).startswith(zero) and segment(21).startswith(identity), 'Wrong lookup comparison')
    _branch(segment(14)[len(zero):], spans[14][2], spans[30][2], b'\x74', b'\x0f\x84')
    _branch(segment(21)[len(identity):], spans[21][2], spans[9][2], b'\x75', b'\x0f\x85')
    # Both returns must skip the exception materializer and spill the same reference result.
    success = failure + 12
    last = spans[32][2] + (spans[1][1] - spans[0][2])
    require(segment(30).startswith(load) and body[last:last+8] == load
            and body[success-2:success+8] == hx('33c0 48898424 20010000'), 'Wrong lookup result')
    _jump(segment(30)[8:], spans[30][2], success)
    _jump(body[last+8:failure], failure, success)
    return success


def _check_field(body, start, spans, failure, edge):
    pc = edge['PC']
    _, lo, hi = spans[pc]
    call = edge['call_RVA'] - start
    hx = bytes.fromhex
    require(body[lo:call] == hx('488b8c24 e0000000 488b542430'), 'Wrong getfield receiver')
    after = call + 5
    check = hx('4c8b542430 41833a00 74')
    load = hx('8b00' if pc == 6 else '488b00') + hx('48898424 e0000000')
    ok = hi - len(load)
    location = hx('41c74204') + struct.pack('<I', pc) + hx('41c74208') + struct.pack('<I', edge['caller'])
    branch = after + len(check) + 1
    require(body[after:branch-1] == check and body[branch-1] == ok - branch
            and body[branch:branch+len(location)] == location and body[ok:hi] == load,
            'Changed field width, result slot or exception position')
    _jump(body[branch+len(location):ok], ok, failure)


def verify(image, symbols, material, method, assembly, fields):
    field_plan = plan(method, fields)
    edges = STEPS.verify(image, symbols, material, method, assembly, field_plan)
    arrays = ARRAYS.verify(image, symbols, material, method, assembly, {}, None, None)
    reads = arrays['steps']
    require([(e['PC'], e['operand_offset']) for e in reads] == [(19, 224), (29, 224)],
            'Different key or value read')
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    failure = reads[0]['failure_RVA'] - start
    for edge in edges:
        _check_field(body, start, spans, failure, edge)
    success = _check_loop(body, spans, failure)
    return dict(verified=True, UID=uid, fields=edges, reads=reads, loop_RVA=start + spans[9][2],
                default_RVA=start + spans[30][2], return_RVA=start + success, execution_inferred=False)
