"""Check x64 field reads and reference type tests against their original bytecode positions."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('typed_read_getter', Path(__file__).with_name('original-int-getter-linked.py'))
GETTER = module_from_spec(spec)
spec.loader.exec_module(GETTER)
FIELDS, STEPS, require = GETTER.FIELDS, GETTER.STEPS, GETTER.require
TYPE_CALLS = {192: 'boom_runtime_cast', 193: 'boom_runtime_instanceof'}


def _field_load(site):
    """Bind the load from the field helper's address to the packed JVM field."""
    desc = site['field']['descriptor']
    reference = desc.startswith(('L', '['))
    require(site['opcode'] == 180 and (reference or desc == 'I')
            and site['reference'] is reference and site['storage_bytes'] == (8 if reference else 4),
            'Expected a packed int or reference read')
    # mov rax, [rax] for an object or array, mov eax, [rax] for an int.
    return b'\x48\x8b\x00' if reference else b'\x8b\x00'


def plan(method, sources, layouts, maps):
    """Collect static references, instance int and reference reads, and non-array type checks."""
    uid, cid = method['UID'], method['Class']
    fields = FIELDS.plan_resolved(method, sources, layouts, maps)
    host = sources.classes[cid]
    raw = sources.raw(host)
    body = raw.code(raw.methods[method['declared_slot']])
    require(not method['original_handlers'] and not body['handlers']
            and all(body[k] == method[k] for k in ('max_locals', 'max_stack')),
            'Expected an original method with a common exception exit')
    static, types, records = [], [], {}
    for site in fields:
        _field_load(site)
        record, = [m for m in maps if m['id'] == site['map_id']]
        records[str(site['map_id'])] = record['rows']
    for op in FIELDS.IR.stream(body['bytes']):
        opcode, pc = op['opcode'], op['pc']
        if opcode == 178:
            member = raw.member(op['operand']['Constant'])
            hits = [i for i, f in enumerate(raw.fields)
                    if f['name'] == member['name'] and f['descriptor'] == member['descriptor']]
            require(member['owner'] == raw.name and len(hits) == 1
                    and member['descriptor'].startswith(('L', '['))
                    and raw.fields[hits[0]]['access'] & 0x48 == 8,
                    'Expected a nonvolatile static reference declared in the caller')
            static.append(dict(PC=pc, index=hits[0], member=member, label=f'boom_s{cid}_{hits[0]}'))
        elif opcode in TYPE_CALLS:
            name = raw.class_name(op['operand']['Constant'])
            cls = sources.lookup(host['origin']['loader'], name)
            require(cls and not name.startswith('[') and cls['name'] == name
                    and cls == sources.classes[cls['id']] and not cls['origin'].get('generated')
                    and sources.raw(cls).name == name, 'Unresolved original reference type')
            types.append(dict(caller=uid, PC=pc, end_PC=op['next'], opcode=opcode,
                              type=cls['id'], label=TYPE_CALLS[opcode]))
    calls = sorted(FIELDS.calls(fields) + types, key=lambda row: row['PC'])
    require(calls, 'Expected a field or type helper call')
    return dict(UID=uid, code=method['Code_SHA256'], fields=fields, static=static,
                types=types, calls=calls, records=records)


def _relative(code, start, offset, prefix):
    end = offset + len(prefix)
    require(code[offset:end] == prefix and end + 4 <= len(code), 'Wrong RIP-relative operand')
    return start + end + 4 + struct.unpack_from('<i', code, end)[0]


def _operand(code, prefix, method):
    require(code.startswith(prefix) and len(code) >= 8, 'Wrong operand move')
    slot = struct.unpack_from('<I', code, 4)[0]
    first = 192 + 8 * method['max_locals']
    require(first <= slot < first + 8 * method['max_stack'] and not slot % 8,
            'Operand outside the method stack')
    return slot


def _result(body, start, call, end, uid, pc, slot, load):
    # Both helpers set Context32 on failure. The two branches must preserve the
    # trace coordinates and bypass the load or spill on the exceptional edge.
    code = body[call+5:end]
    check = bytes.fromhex('4c8b542430 41833a00 74')
    require(code.startswith(check) and len(code) >= 29, 'Missing helper status check')
    branch = len(check) + 1
    tag = b'\x41\xc7\x42\x04' + struct.pack('<I', pc) + b'\x41\xc7\x42\x08' + struct.pack('<I', uid)
    require(code[branch:branch+16] == tag, 'Wrong field or type exception coordinates')
    jump = branch + 16
    if code[jump] == 0xeb:
        resume = jump + 2
        dest = resume + struct.unpack_from('<b', code, jump+1)[0]
    else:
        resume = jump + 5
        dest = _relative(code, 0, jump, b'\xe9')
    store = load + b'\x48\x89\x84\x24' + struct.pack('<I', slot)
    require(branch + code[branch-1] == resume and code[resume:] == store,
            'Wrong normal branch, field width or result slot')
    throw = call + 5 + dest
    require(end <= throw and throw + 10 <= len(body)
            and body[throw:throw+6] == bytes.fromhex('488b4c2430 e8'), 'Missing exception exit')
    return start + throw


def verify(image, symbols, materialized, method, assembly, proof):
    """Bind all planned reads and type operands to the linked code and shared exception helper."""
    uid = method['UID']
    require(uid == proof['UID'] and method['Code_SHA256'] == proof['code'], 'Different method')
    steps = STEPS.verify(image, symbols, materialized, method, assembly, proof['calls'])
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in materialized['runtime_functions'] if lo == start]
    body = image.at(start, end-start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    fields = {site['PC']: site for site in proof['fields']}
    types = {site['PC']: site for site in proof['types']}
    require(len(fields) + len(types) == len(steps) and not fields.keys() & types.keys()
            and {step['PC'] for step in steps} == fields.keys() | types.keys(),
            'Incomplete linked field or type call set')
    reads, maps, exits = [], {}, set()
    for item in proof['static']:
        _, lo, hi = spans[item['PC']]
        ref = symbols[item['label']]
        require(ref > 0 and ref % 8 == 0 and image.virtual_section(ref, 8)['flags'] & 0xa0000000 == 0x80000000
                and hi-lo == 15 and _relative(body, start, lo, b'\x48\x8b\x05') == ref,
                'Different static reference cell')
        slot = _operand(body[lo+7:hi], b'\x48\x89\x84\x24', method)
        reads.append(dict(PC=item['PC'], cell_RVA=ref, slot=slot))
    for edge in steps:
        pc, call = edge['PC'], edge['call_RVA'] - start
        _, lo, hi = spans[pc]
        slot = _operand(body[lo:call], b'\x48\x8b\x8c\x24', method)
        if pc in fields:
            item = fields[pc]
            load = _field_load(item)
            key = str(item['map_id'])
            require(edge['label'] == item['label'] == 'boom_field_map' + key
                    and body[lo+8:call] == bytes.fromhex('488b542430'), 'Wrong field call operands')
            if key not in maps:
                maps[key] = GETTER._field_map(image, symbols, item, proof['records'][key])
        else:
            item = types[pc]
            load = b''
            require(edge['label'] == TYPE_CALLS[item['opcode']]
                    and _relative(body, start, lo+8, b'\x48\x8d\x15') == symbols['boom_runtime_type_map']
                    and _relative(body, start, lo+15, b'\x4c\x8d\x05') == symbols['boom_t' + str(item['type'])]
                    and body[lo+22:call] == bytes.fromhex('4c8b4c2430'), 'Wrong type call operands')
        exits.add(_result(body, start, call, hi, uid, pc, slot, load))
    require(len(exits) == 1, 'Inconsistent exception exits')
    throw, = exits
    require(_relative(body, start, throw-start+5, b'\xe8') == symbols['boom_exception_materialize'],
            'Wrong exception helper')
    return dict(verified=True, UID=uid, calls=steps, static=reads, maps=maps,
                throw_RVA=throw, execution_inferred=False)
