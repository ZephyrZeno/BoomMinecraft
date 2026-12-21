"""Check the boxed integer cache in an original hashCode method in a linked Win64 image."""
import importlib.util
import struct
from pathlib import Path


_spec = importlib.util.spec_from_file_location(
    'hash_steps', Path(__file__).with_name('original-method-steps-linked.py'))
STEPS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(STEPS)
require = STEPS.require
PCS = [0, 1, 4, 7, 8, 9, 12, 15, 18, 19, 22, 25]


def project(method, fields, calls):
    """Bind the cache, virtual calculation and both Integer operations to original PCs."""
    uid = method['UID']
    code = bytes.fromhex(method['Code_hex'])
    require(method['name'] == 'hashCode' and method['descriptor'] == '()I' and not method['access'] & 8
            and method['emitted_PCs'] == PCS and len(code) == 26
            and [code[i] for i in PCS] == [42, 180, 199, 42, 42, 182, 184, 181, 42, 180, 182, 172]
            and 4 + int.from_bytes(code[5:7], 'big', signed=True) == 18,
            'Expected the original nonnull shortcut to the cache reload')
    require([f['PC'] for f in fields] == [1, 15, 19] and [c['PC'] for c in calls] == [9, 12, 22],
            'Incomplete cache access or calculation')
    for item in fields + calls:
        pc = item['PC']
        require(item['caller'] == uid and item['opcode'] == code[pc] and item['end_PC'] == pc + 3
                and item['constant'] == int.from_bytes(code[pc + 1:pc + 3], 'big') > 0,
                'Different original caller, opcode or constant')
    first = fields[0]
    require(first['field']['descriptor'] == 'Ljava/lang/Integer;' and first['reference']
            and first['storage_bytes'] == 8 and first['label'] == 'boom_field_map' + str(first['map_id'])
            and all(all(f[k] == first[k] for k in ('field', 'constant', 'map_id', 'label', 'index',
                                                    'offset', 'reference', 'storage_bytes')) for f in fields),
            'Cache field differs between load, store and reload')
    calculate, box, unbox = calls
    require(calculate['kind'] == 'virtual-dispatch' and calculate['defining_class'] == method['Class']
            and calculate['member']['owner'] == first['field']['owner']
            and calculate['member']['descriptor'] == '()I' and calculate['target'] != uid
            and calculate['label'] == f"boom_batch_call_{method['Class']}_{calculate['constant']}_182",
            'Wrong virtual hash calculation')
    for call, name, desc in ((box, 'valueOf', '(I)Ljava/lang/Integer;'), (unbox, 'intValue', '()I')):
        require(call['kind'] == 'selected' and call['label'] == 'boom_m' + str(call['target'])
                and call['member'] == dict(owner='java/lang/Integer', name=name, descriptor=desc, interface=False),
                'Unexpected integer conversion')
    return sorted(fields + calls, key=lambda item: item['PC'])


def _check_path(body, spans):
    # Every branch lands at a PC store. A hit must skip calculation, boxing and the field write.
    def block(pc):
        _, lo, hi = spans[pc]
        return body[lo:hi]

    first = block(0)
    require(len(first) == 16 and first[:4] == bytes.fromhex('488b8424')
            and first[8:12] == bytes.fromhex('48898424') and first == block(7) == block(18),
            'Different cache receiver')
    local, value = first[4:8], first[12:]
    slot = int.from_bytes(value, 'little')
    require(0 < slot < 2**31 - 8 and slot % 8 == 0 and int.from_bytes(local, 'little') == slot - 8,
            'Wrong receiver slot')
    result = struct.pack('<i', slot + 8)
    require(block(8) == first[:12] + result, 'Virtual receiver is not the cache owner')
    load = bytes.fromhex('488b0048898424') + value
    for pc in (1, 15, 19):
        require(block(pc).startswith(bytes.fromhex('488b8c24') + value), 'Different field receiver')
    require(block(1).endswith(load) and block(19).endswith(load)
            and block(15).endswith(bytes.fromhex('4c8bd8488b8424') + result + bytes.fromhex('498903')),
            'Wrong reference load or store')
    for pc in (9, 12, 22):
        position = value if pc == 22 else result
        require(bytes.fromhex('488b8424') + position + bytes.fromhex('4889442440') in block(pc)
                and block(pc).endswith(bytes.fromhex('48898424') + position),
                'Wrong integer conversion argument or result slot')
    guard = block(4)
    require(len(guard) == 15 and guard[:11] == bytes.fromhex('4883bc24') + value + bytes.fromhex('000f85')
            and spans[4][2] + struct.unpack_from('<i', guard, 11)[0] == spans[15][2],
            'Cache hit does not branch directly to reload')
    require(body[spans[22][2]:].startswith(bytes.fromhex('c78424'))
            and body[spans[22][2] + 11:].startswith(bytes.fromhex('8b8424') + value),
            'Wrong int return slot')


def verify(image, symbols, materialized, method, assembly, fields, calls):
    plan = project(method, fields, calls)
    steps = STEPS.verify(image, symbols, materialized, method, assembly, plan)
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in materialized['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    _check_path(body, spans)
    return dict(verified=True, UID=uid, field_map=fields[0]['map_id'], calls=steps,
                guard_RVA=start + spans[4][1], reload_RVA=start + spans[15][2],
                return_RVA=start + spans[22][2], execution_inferred=False)
