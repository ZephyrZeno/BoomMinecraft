"""Verify the x64 reference path through a Java field, Supplier.get and checkcast."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('supplier_field', Path(__file__).with_name('original-int-getter-linked.py'))
FIELD = module_from_spec(spec)
spec.loader.exec_module(FIELD)
require = FIELD.require


def _body(code, start, symbols, method, assembly, plan, calls):
    """Check the one-local reference frame, including all four exception edges."""
    uid = method['UID']
    spans = FIELD.STEPS._trace(code, uid, method['emitted_PCs'], assembly)
    field, invoke, cast = [row['call_RVA'] - start for row in calls]
    context = bytes.fromhex('4c8b542430')  # mov r10, [rsp+48]
    store = bytes.fromhex('48898424 c8000000')
    load = bytes.fromhex('488b8424 c8000000')
    receiver = bytes.fromhex('488b8c24 c8000000')
    test = context + bytes.fromhex('41833a00')

    def location(pc):
        return b'\x41\xc7\x42\x04' + struct.pack('<I', pc) + b'\x41\xc7\x42\x08' + struct.pack('<I', uid)

    def relative(at, instruction, label):
        op = bytes.fromhex(instruction)
        end = at + len(op) + 4
        require(code[at:end-4] == op and start + end + struct.unpack_from('<i', code, end-4)[0] == symbols[label],
                'Wrong x64 operand for ' + label)

    # All PC stores use the same trace slot. The last one is followed by
    # areturn and a short jump over the exception materialization sequence.
    _, lo, hi = spans[0]
    require(code[lo:hi] == bytes.fromhex('488b8424 c0000000') + store, 'Wrong getter receiver local')
    last = spans[9][2] + spans[1][1] - hi
    throw = last + len(load) + 2
    require(code[last:throw] == load + b'\xeb\x0c' and code[throw:throw+5] == bytes.fromhex('488b4c2430'),
            'Return must preserve the cast result and skip the throw path')
    relative(throw + 5, 'e8', 'boom_exception_materialize')
    require(code[throw+10:throw+20] == bytes.fromhex('33c0 48898424 00010000'),
            'Wrong null result or return spill')

    _, lo, hi = spans[1]
    require(code[lo:field] == receiver + bytes.fromhex('488b542430'), 'Wrong field receiver or context')
    # Far jumps occur at getfield and the null receiver check. The later
    # exception edges are short jumps to the same materialization block.
    read = bytes.fromhex('488b00') + store
    fault = test + b'\x74\x15' + location(1) + b'\xe9' + struct.pack('<i', throw - (hi - len(read)))
    require(code[field+5:hi] == fault + read, 'Wrong field load or failure path')

    _, lo, hi = spans[4]
    setup = load + bytes.fromhex('4889442440 488b4c2430 488d542440')
    guard = context + location(4) + bytes.fromhex('4883bc24 c8000000 00 7521')
    null = context + bytes.fromhex('41c702 04000000') + location(4)
    null += b'\xe9' + struct.pack('<i', throw - (invoke - len(setup)))
    require(code[lo:invoke] == guard + null + setup, 'Wrong Supplier null check or argument')
    after = invoke + 5 + len(test) + 2
    require(code[invoke+5:hi] == test + b'\x75' + struct.pack('<b', throw-after) + store,
            'Supplier result or failure path differs')

    _, lo, hi = spans[9]
    require(code[lo:lo+8] == receiver and code[lo+22:cast] == bytes.fromhex('4c8b4c2430'),
            'Wrong checkcast object or context')
    relative(lo + 8, '488d15', 'boom_runtime_type_map')
    relative(lo + 15, '4c8d05', 'boom_t' + str(plan['cast_id']))
    fault = test + b'\x74\x12' + location(9) + b'\xeb' + struct.pack('<b', throw - (hi - len(store)))
    require(code[cast+5:hi] == fault + store, 'Wrong checkcast result or failure path')
    return dict(return_RVA=start + last, throw_RVA=start + throw)


def verify(image, symbols, materialized, method, assembly, plan, outgoing):
    """Join a source-bound getter to its linked dispatch call and reference field map."""
    uid = method['UID']
    require(uid == plan['uid'] and method['Class'] == plan['owner']
            and method['descriptor'] == '()L' + plan['result'] + ';'
            and method['max_stack'] == method['max_locals'] == 1 and not method['original_handlers']
            and method['emitted_PCs'] == [0, 1, 4, 9, 12], 'Expected a one-slot Supplier getter')
    field = 'boom_field_map' + str(plan['field_id'])
    edges = [dict(caller=uid, PC=pc, end_PC=end, label=label) for pc, end, label in
             ((1, 4, field), (4, 9, plan['label']), (9, 12, 'boom_runtime_cast'))]
    calls = FIELD.STEPS.verify(image, symbols, materialized, method, assembly, edges)
    require(outgoing['outgoing'] and outgoing['table'] == plan['table']
            and all(outgoing[k] == v for k, v in calls[1].items()), 'Different linked Supplier call')
    site = dict(label=field, map_id=plan['field_id'], reference=True, storage_bytes=8)
    rows = [dict(receiver_class=cid, offset=offset) for cid, offset in plan['offsets']]
    record = FIELD._field_map(image, symbols, site, rows)
    start = symbols[f'boom_m{uid}_body']
    end, = [b for a, b, _ in materialized['runtime_functions'] if a == start]
    result = _body(image.at(start, end - start), start, symbols, method, assembly, plan, calls)
    return dict(verified=True, UID=uid, calls=calls, field=record, **result, execution_inferred=False)
