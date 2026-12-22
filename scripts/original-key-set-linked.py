"""Verify a cached Set view and the Win64 operands for original object allocations."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('key_steps', Path(__file__).with_name('original-method-steps-linked.py'))
STEPS = module_from_spec(spec)
spec.loader.exec_module(STEPS)
require = STEPS.require
FACTORIES = {'keySet': 'createKeySet', 'entrySet': 'createEntrySet'}
PCS = [0, 1, 4, 5, 6, 9, 10, 11, 14, 15, 18, 21, 22]


def plan(method, fields, call):
    """A hit returns the local copy. A miss stores and returns the same created view."""
    code = bytes.fromhex(method['Code_hex'])
    factory = FACTORIES.get(method['name'])
    require(factory is not None and method['descriptor'] == '()Ljava/util/Set;'
            and not method['access'] & 0x528 and not method.get('original_handlers')
            and method['emitted_PCs'] == PCS and len(code) == 23
            and [code[pc] for pc in PCS] == [42, 180, 76, 43, 199, 42, 42, 182, 90, 181, 167, 43, 176]
            and code[7:9] == b'\x00\x0f' and code[19:21] == b'\x00\x04', 'Wrong cached view branches')
    require(len(fields) == 2 and [f['PC'] for f in fields] == [1, 15]
            and all(fields[0][k] == fields[1][k] for k in
                    ('field', 'map_id', 'index', 'offset', 'reference', 'label', 'constant', 'storage_bytes')),
            'Mismatched view field')
    load, store = fields
    require(load['field']['descriptor'] == 'Ljava/util/Set;' and load['reference'] and load['storage_bytes'] == 8
            and load['label'] == 'boom_field_map' + str(load['map_id']), 'Expected a Set reference')
    require(call['PC'] == 11 and call['kind'] == 'virtual-dispatch' and call['defining_class'] == method['Class']
            and call['member'] == dict(owner=load['field']['owner'], name=factory,
                                       descriptor=method['descriptor'], interface=False)
            and call['label'] == f"boom_batch_call_{method['Class']}_{call['constant']}_182",
            'Wrong view factory')
    for item in (load, call, store):
        pc = item['PC']
        require(item['caller'] == method['UID'] and item['end_PC'] == pc + 3 and item['opcode'] == code[pc]
                and item['constant'] == int.from_bytes(code[pc+1:pc+3], 'big') > 0, 'Wrong view operand')
    return [load, call, store]


def _path(body, spans):
    def block(pc):
        _, lo, hi = spans[pc]
        return body[lo:hi]

    def slot(offset):
        return struct.pack('<i', offset)

    def move(src, dst):
        return bytes.fromhex('488b8424') + src + bytes.fromhex('48898424') + dst

    require(len(block(0)) == 16, 'Missing initial receiver')
    base = struct.unpack_from('<i', block(0), 4)[0]
    require(128 <= base <= 2**31 - 40 and base % 8 == 0, 'Invalid frame base')
    owner, cache, value, target, copy = [slot(base+n) for n in range(0, 40, 8)]
    require(block(0) == block(9) == move(owner, value) and block(10) == move(owner, target)
            and block(1).startswith(bytes.fromhex('488b8c24') + value)
            and block(1).endswith(bytes.fromhex('488b0048898424') + value)
            and block(4) == move(value, cache) and block(5) == block(21) == move(cache, value),
            'Wrong cache receiver or local')
    branch = block(6)
    require(len(branch) == 15 and branch[:11] == bytes.fromhex('4883bc24') + value + bytes.fromhex('000f85')
            and spans[6][2] + struct.unpack_from('<i', branch, 11)[0] == spans[18][2],
            'Cache hit does not return the saved value')
    require(bytes.fromhex('488b8424') + target + bytes.fromhex('4889442440') in block(11)
            and block(11).endswith(bytes.fromhex('48898424') + target), 'Different factory argument or result')
    # dup_x1 moves the view underneath the receiver before putfield consumes both operands.
    reorder = (bytes.fromhex('488b8424') + value + bytes.fromhex('4889442440488b8424') + target
               + bytes.fromhex('4889442448488b44244848898424') + value
               + bytes.fromhex('488b44244048898424') + target
               + bytes.fromhex('488b44244848898424') + copy)
    require(block(14) == reorder and block(15).startswith(bytes.fromhex('488b8c24') + target)
            and block(15).endswith(bytes.fromhex('4c8bd8488b8424') + copy + bytes.fromhex('498903')),
            'Returned view differs from stored view')
    jump = block(18)
    require(len(jump) == 2 and jump[0] == 0xeb
            and spans[18][2] + struct.unpack_from('<b', jump, 1)[0] == spans[21][2]
            and body[spans[21][2]:].startswith(bytes.fromhex('c78424'))
            and body[spans[21][2]+11:].startswith(bytes.fromhex('488b8424') + value),
            'Cache miss must skip the stale local and return the new view')


def verify(image, symbols, material, method, assembly, fields, call):
    steps = STEPS.verify(image, symbols, material, method, assembly, plan(method, fields, call))
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, PCS, assembly)
    _path(body, spans)
    return dict(verified=True, UID=uid, field_map=fields[0]['map_id'], steps=steps, execution_inferred=False,
                hit_RVA=start + spans[18][2], return_RVA=start + spans[21][2])


def allocations(image, symbols, steps, requests):
    """Check both PC-local helper calls and their independent RIP-relative data operands."""
    labels = ('boom_class_ensure32', 'boom_object_new')
    by_position = {}
    for step in steps:
        if step['label'] in labels:
            by_position.setdefault((step['caller'], step['PC']), []).append(step)
    result = []
    for item in requests:
        key = item['caller'], item['PC']
        pair = by_position.pop(key, [])
        require([s['label'] for s in pair] == list(labels) and pair[0]['call_RVA'] < pair[1]['call_RVA']
                and item['label'] == labels[1] and all(s['end_PC'] == item['end_PC'] for s in pair),
                'Missing allocation pair')
        cid = item['target_type']
        for step, prefix, start, context in zip(pair, ('boom_class', 'boom_layout'), ('488d0d', '488d15'),
                                                 ('488b542430', '4c8b442430'), strict=True):
            address = step['call_RVA']
            code = image.at(address - 12, 12)
            require(len(code) == 12 and code[:3] == bytes.fromhex(start) and code[7:] == bytes.fromhex(context)
                    and address - 5 + struct.unpack_from('<i', code, 3)[0] == symbols[prefix + str(cid)] > 0,
                    'Missing exact allocation class, layout or context')
        result.append(dict(item, ensure_RVA=pair[0]['call_RVA'], new_RVA=pair[1]['call_RVA']))
    require(result and not by_position, 'Unaccounted object allocation')
    return result
