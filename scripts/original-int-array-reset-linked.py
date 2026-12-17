"""Verify an original instance method that resets a fixed int[] with ldc constants."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('int_array_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIELDS = _load('original-instance-field-calls')
STEPS = _load('original-method-steps-linked')
require = FIELDS.require


def project(method, raw, layout, maps, allocation):
    """Tie each iastore to the field and length proven by the constructor."""
    fields = FIELDS.plan(method, raw, layout, maps)
    uid = method['UID']
    code = bytes.fromhex(method['Code_hex'])
    ops = list(FIELDS.IR.stream(code))
    count = allocation['length']
    require(method['descriptor'] == '()V' and not method['access'] & 0x528
            and method['name'] not in ('<init>', '<clinit>') and not method['original_handlers']
            and method['max_stack'] == 3 and method['max_locals'] == 1,
            'Expected a simple instance reset method')
    require(allocation['kind'] == 10 and allocation['field']['descriptor'] == '[I'
            and count == len(fields) > 0 and len(ops) == count * 5 + 1 and ops[-1]['opcode'] == 177,
            'Expected one store per allocated int element')
    calls, stores = [], []
    for i, field in enumerate(fields):
        load, get, index, value, store = ops[i*5:i*5+5]
        require(load['opcode'] == 42 and get['opcode'] == 180 and value['opcode'] in (18, 19)
                and store['opcode'] == 79 and field['PC'] == get['pc']
                and all(field[key] == allocation[key] for key in ('map_id', 'offset', 'field')),
                'Array access does not match the constructor')
        op = index['opcode']
        require(3 <= op <= 8 or op in (16, 17), 'Expected a constant array index')
        subscript = op - 3 if op <= 8 else int.from_bytes(code[index['pc']+1:index['next']], 'big', signed=True)
        require(subscript == i, 'Array indices must cover the allocation in order')
        constant = raw.symbol(value['operand']['Constant'])
        require(set(constant) == {'Int'}, 'Expected an integer constant')
        calls.extend(FIELDS.calls([field]))
        calls.append(dict(caller=uid, PC=store['pc'], end_PC=store['next'], label='boom_array_store'))
        stores.append(dict(index=i, bits=constant['Int'] & 0xffffffff,
                           positions=[o['pc'] for o in (load, get, index, value, store)]))
    return dict(caller=uid, code=method['Code_SHA256'], map_id=allocation['map_id'], calls=calls, stores=stores)


def _constant(block, value, slot):
    # A mov r64, imm32 sign-extends. The compiler stores Java ints zero-extended.
    moves = [b'\x48\xb8' + struct.pack('<Q', value)]
    if value < 1 << 31:
        moves.append(b'\x48\xc7\xc0' + struct.pack('<I', value))
    save = b'\x48\x89\x84\x24' + struct.pack('<I', slot)
    require(any(block == move + save for move in moves), 'Different constant or operand slot')


def verify(image, symbols, materialized, method, assembly, plan):
    """Check the x64 inputs to the field resolver and array helper at every source PC."""
    uid = method['UID']
    require(uid == plan['caller'] and method['Code_SHA256'] == plan['code']
            and 0 < 2 * len(plan['stores']) == len(plan['calls']), 'Different reset method or call count')
    calls = STEPS.verify(image, symbols, materialized, method, assembly, plan['calls'])
    start = symbols[f'boom_m{uid}_body']
    end, = [end for begin, end, _ in materialized['runtime_functions'] if begin == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    # One local after sixteen outgoing arguments. Three operands follow it.
    local = 64 + 16 * 8
    base = local + 8
    disp = lambda offset: struct.pack('<I', offset)
    receiver = b'\x48\x8b\x84\x24' + disp(local) + b'\x48\x89\x84\x24' + disp(base)
    field_args = b'\x48\x8b\x8c\x24' + disp(base) + b'\x48\x8b\x54\x24\x30'
    field_value = b'\x48\x8b\x00\x48\x89\x84\x24' + disp(base)
    array_args = (b'\x48\x8b\x8c\x24' + disp(base) + b'\x8b\x94\x24' + disp(base + 8)
                  + b'\x4c\x8b\x84\x24' + disp(base + 16) + bytes.fromhex('41 b9 0a000000')
                  + bytes.fromhex('48 8b 44 24 30 48 89 44 24 20'))
    for i, row in enumerate(plan['stores']):
        load, get, index, value, store = row['positions']
        resolver, write = calls[2*i:2*i+2]
        require(row['index'] == i and resolver['PC'] == get and write['PC'] == store
                and resolver['label'] == f"boom_field_map{plan['map_id']}"
                and write['label'] == 'boom_array_store', 'Wrong field or store')
        def block(pc):
            _, lo, hi = spans[pc]
            return body[lo:hi]
        require(block(load) == receiver and block(get).startswith(field_args)
                and resolver['call_RVA'] == start + spans[get][1] + len(field_args)
                and block(get).endswith(field_value), 'Wrong receiver or array reference')
        _constant(block(index), i, base + 8)
        _constant(block(value), row['bits'], base + 16)
        require(block(store).startswith(array_args)
                and write['call_RVA'] == start + spans[store][1] + len(array_args),
                'Wrong int array, index, value, type or exception context')
    return dict(caller=uid, map_id=plan['map_id'], stores=len(plan['stores']), calls=calls)
