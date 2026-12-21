"""Check a translated indexed getter that forwards to an instance field."""
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location(
    'delegate_plan', Path(__file__).with_name('original-allocation-call-plan.py'))
PLAN = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(PLAN)
require = PLAN.require


def _binding(method, batch, edge):
    code = bytes.fromhex(method['Code_hex'])
    uid = method['UID']
    require(method['emitted_PCs'] == [0, 1, 4, 5, 8] and len(code) == 9
            and code[:2] == b'\x2a\xb4' and code[4:6] == b'\x1b\xb6' and code[8] == 176
            and method['max_locals'] == method['max_stack'] == 2 and not method['access'] & 0x528
            and not method['original_handlers'] and batch['allocation'] is None and len(batch['fields']) == 1,
            'Expected an instance getter forwarding its int argument')
    field = batch['fields'][0]
    args, result = PLAN._signature(method['descriptor'])
    member = edge['member']
    require(args == ['Int'] and result == 'ref' and member['descriptor'] == method['descriptor']
            and not member['interface'] and field['field']['descriptor'] == 'L' + member['owner'] + ';'
            and field['reference'] and field['storage_bytes'] == 8 and field['opcode'] == 180
            and field['constant'] == int.from_bytes(code[2:4], 'big')
            and edge['constant'] == int.from_bytes(code[6:8], 'big') and edge['opcode'] == 182
            and edge['kind'] == 'virtual-dispatch', 'Different delegate type or invocation')
    expected = [dict(caller=uid, PC=pc, end_PC=pc + 3, label=site['label'])
                for pc, site in ((1, field), (5, edge))]
    require(batch['steps'] == expected and all(site[k] == row[k] for row, site in zip(expected, (field, edge))
                                               for k in row), 'Misplaced delegate read or call')


def _path(body, start, uid, calls, throw_helper):
    """Match the Win64 two-local frame, including null and pending-exception paths."""
    # The field and virtual calls were located independently by the trace verifier.
    first, second = [r['call_RVA'] - start for r in calls]
    word = struct.Struct('<I').pack
    hx = bytes.fromhex
    trace = hx('c78424 f8000000')
    context = hx('4c8b542430')
    stamp = hx('41c74204 05000000 41c74208') + word(uid)
    # Local 0 (receiver) and local 1 (index) start at 192 and 200.
    # The delegate and index occupy the two operand slots at 208 and 216.
    before = (trace + word(0) + hx('488b8424 c0000000 48898424 d0000000')
              + trace + word(1) + hx('488b8c24 d0000000 488b542430'))
    require(first >= len(before) and body[first-len(before):first] == before, 'Wrong field receiver')
    checked = (context + hx('41833a00 7415 41c74204 01000000 41c74208') + word(uid)
               + hx('e9 c0000000 488b00 48898424 d0000000'))
    index = trace + word(4) + hx('488b8424 c8000000 48898424 d8000000')
    # The null branch raises a pending exception at invokevirtual, then jumps to the shared throw path.
    receiver = (trace + word(5) + context + stamp + hx('4883bc24 d0000000 00 751e')
                + context + hx('41c702 04000000') + stamp + hx('eb51'))
    forward = hx('488b8424 d0000000 4889442440 488b8424 d8000000 4889442448 488b4c2430 488d542440')
    require(body[first+5:second] == checked + index + receiver + forward,
            'Wrong field exception, index, null branch or outgoing arguments')
    after = (context + hx('41833a00 751d 48898424 d0000000') + trace + word(8)
             + hx('488b8424 d0000000 eb0c 488b4c2430 e8'))
    operand = second + 5 + len(after)
    require(body[second+5:operand] == after and len(body) >= operand + 14
            and start + operand + 4 + struct.unpack_from('<i', body, operand)[0] == throw_helper
            and body[operand+4:operand+14] == hx('33c0 48898424 10010000'),
            'Different result, throw helper or return spill')
    return dict(index_load_RVA=start + first + 5 + len(checked) + len(trace) + 4,
                argument_copy_RVA=start + second - len(forward), throw_call_RVA=start + operand - 1)


def verify(image, symbols, material, method, assembly, batch, maps, edge):
    """Check a source plan against this image without inferring that the getter ran."""
    _binding(method, batch, edge)
    proof = PLAN.verify(image, symbols, material, method, assembly, batch, maps)
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    route = _path(image.at(start, end - start), start, uid, proof['steps'], symbols['boom_exception_materialize'])
    return dict(proof, UID=uid, verified=True, **route)
