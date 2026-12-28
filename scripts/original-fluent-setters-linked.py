"""Check x64 field writes, receiver maps and return paths of original Java setters."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('setter_getter', Path(__file__).with_name('original-int-getter-linked.py'))
GETTER = module_from_spec(spec)
spec.loader.exec_module(GETTER)
STEPS = GETTER.STEPS
require = STEPS.require


def _slot(op, address):
    return bytes.fromhex(op) + struct.pack('<I', address)


def _relative(block, offset, pc, opcode):
    require(block.startswith(opcode, offset), 'Unexpected relative instruction')
    end = offset + len(opcode) + 4
    require(len(block) >= end, 'Truncated relative instruction')
    return pc + end + struct.unpack_from('<i', block, end - 4)[0]


def _value(block, pc, symbols, source, value):
    op = source['value_opcode']
    save = _slot('48898424', value)
    if op == 178:
        require(len(block) >= 31 and block.endswith(save)
                and _relative(block, 0, pc, b'\x48\x8d\x0d') == symbols[source['static_class']]
                and block[7:12] == bytes.fromhex('488b542430')
                and _relative(block, 12, pc, b'\xe8') == symbols['boom_class_ensure32']
                and block[17:20] == bytes.fromhex('85c074')
                and 21 + block[20] == len(block) - 15
                and _relative(block, len(block) - 15, pc, b'\x48\x8b\x05') == symbols[source['static_field']],
                'Wrong class initialization or static reference load')
    else:
        require(op in (3, 4, 35, 43) or (op == 27 and source['field']['descriptor'] in ('Z', 'I')),
                'Unsupported setter value')
        load = (b'\x48\xc7\xc0' + struct.pack('<I', op - 3)
                if op in (3, 4) else _slot('488b8424', 200))
        require(block == load + save, 'Wrong setter argument or boolean constant')


def _conversion(block, pc, target, value, throw):
    """Check the one-reference call, both exception branches and the result slot."""
    before = _slot('488b8424', value) + bytes.fromhex('4889442440 488b4c2430 488d542440')
    require(block.startswith(before) and _relative(block, len(before), pc, b'\xe8') == target,
            'Wrong setter conversion argument or target')
    offset = len(before) + 5
    for check in ('4c8b542430 41833a00', '49837a1000'):
        status = bytes.fromhex(check)
        require(block.startswith(status, offset), 'Wrong setter conversion status')
        offset += len(status)
        if block.startswith(b'\x75', offset):
            require(len(block) >= offset + 2, 'Truncated setter conversion branch')
            offset += 2
            destination = pc + offset + struct.unpack_from('b', block, offset - 1)[0]
        else:
            destination = _relative(block, offset, pc, b'\x0f\x85')
            offset += 6
        require(destination == throw >= pc + len(block), 'Wrong setter conversion exception destination')
    require(block[offset:] == _slot('48898424', value), 'Wrong setter conversion result')
    return pc + len(before)


def _store(block, method, field, receiver, value, throw_offset):
    prefix = _slot('488b8c24', receiver) + bytes.fromhex('488b542430e8')
    desc = field['field']['descriptor']
    width = field['storage_bytes']
    if desc == 'Z':
        require(width == 1 and not field['reference'], 'Invalid boolean field')
        store = bytes.fromhex('83e001418803')
    elif desc in ('F', 'I'):
        require(width == 4 and not field['reference'], 'Invalid 32-bit field')
        store = bytes.fromhex('418903')
    else:
        require(desc.startswith(('L', '[')) and width == 8 and field['reference'], 'Invalid reference field')
        store = bytes.fromhex('498903')
    suffix = bytes.fromhex('4c8bd8') + _slot('488b8424', value) + store
    status = bytes.fromhex('4c8b54243041833a0074')
    failure = _slot('41c74204', field['PC']) + _slot('41c74208', method)
    at = len(prefix) + 4
    require(block.startswith(prefix) and block[at:].startswith(status) and block.endswith(suffix),
            'Wrong receiver, field status check or store')
    branch = at + len(status)
    failed = block[branch + 1:len(block) - len(suffix)]
    require(branch < len(block) and block[branch] == len(failed) and failed.startswith(failure)
            and ((len(failed) == len(failure) + 2 and failed[-2] == 0xeb)
                 or (len(failed) == len(failure) + 5 and failed[-5] == 0xe9)),
            'Failed field resolution must report the original PC and skip the store')
    width = 1 if len(failed) == len(failure) + 2 else 4
    destination = branch + 1 + len(failed) + int.from_bytes(failed[-width:], 'little', signed=True)
    require(destination == throw_offset >= len(block), 'Wrong setter exception destination')
    return len(prefix) - 1


def bind_receivers(method, site, rows, receivers, sources, layouts):
    """Check a putfield map against each packed receiver layout before verifying its machine code."""
    owner = method['Class']
    field = site['field']
    required = set(receivers)
    require(site['caller'] == method['UID'] and site['opcode'] == 181 and required and rows
            and sources.classes[owner]['name'] == field['owner'], 'Different setter or field owner')
    width, reference = site['storage_bytes'], site['reference']
    require((field['descriptor'], width, reference) in (('Z', 1, False), ('F', 4, False), ('I', 4, False))
            or (field['descriptor'].startswith(('L', '[')) and width == 8 and reference is True),
            'Invalid setter field storage')
    seen = set()
    for row in rows:
        cid, offset = row['receiver_class'], row['offset']
        require(type(cid) is int and 0 <= cid < len(sources.classes) and cid not in seen and cid in layouts,
                'Missing or duplicate receiver layout')
        seen.add(cid)
        cls, layout = sources.classes[cid], layouts[cid]
        require(cls and cls['id'] == cid and layout['defining_loader'] == cls['origin']['loader']
                and not cls['origin'].get('generated') and not cls['origin'].get('transformed'),
                'Different original setter receiver')
        _, _, data, _, prefix = GETTER.FIELDS._layout(cid, sources.raw(cls), layout, cls['origin']['sha256'])
        matches = [f for f in data['fields']
                   if f['member']['owner'] == owner and f['member']['index'] == site['index']]
        require(len(matches) == 1, 'Missing or ambiguous setter field in receiver')
        slot = matches[0]
        member = slot['member']
        require((member['name'], member['descriptor']) == (field['name'], field['descriptor'])
                and slot['storage_bytes'] == width and slot['reference'] is reference
                and type(offset) is int and offset == slot['offset'] and 0 <= offset <= data['payload_bytes'] - width
                and offset % width == 0 and (offset + width <= prefix if reference else offset >= prefix),
                'Setter field map differs from packed receiver layout')
    require(required <= seen and dict(receiver_class=owner, offset=site['offset']) in rows,
            'Setter map omits a dispatch receiver or declaring field')
    return dict(site, rows=rows)


def verify(image, symbols, materialized, assembly, method, fields, writes):
    """Verify each putfield at its own traced PC, including repeated writes to one receiver."""
    return _verify(image, symbols, materialized, assembly, method, fields, writes, returns_void=False)


def project_void(sources, method, layouts, maps, receivers):
    """Rebuild a void setter from its original class and packed receiver layouts."""
    cid, slot = method['Class'], method['declared_slot']
    require(type(cid) is int and 0 <= cid < len(sources.classes) and type(slot) is int,
            'Invalid setter class or method slot')
    owner = sources.classes[cid]
    require(owner and not owner['origin'].get('transformed') and not owner['origin'].get('generated'),
            'Expected an original setter class')
    raw = sources.raw(owner)
    require(0 <= slot < len(raw.methods), 'Missing setter declaration')
    decl = raw.methods[slot]
    writes = GETTER._load('original-fluent-setter-batch').void_write(raw, decl)
    require(writes and all(raw.code(decl)[k] == method[k] for k in ('max_stack', 'max_locals'))
            and not method['original_handlers'], 'Expected a void argument setter')
    sites = GETTER.FIELDS.plan_resolved(method, sources, layouts, maps)
    require(len(sites) == 1 and sites[0]['field'] == writes[0]['field'], 'Different setter field')
    site = sites[0]
    rows = next(m['rows'] for m in maps if m['id'] == site['map_id'])
    field = bind_receivers(method, site, rows, receivers, sources, layouts)
    return dict(fields=[field], writes=writes)


def verify_void(image, symbols, materialized, assembly, method, *, sources, layouts, maps, receivers):
    """Verify the source, every receiver and the complete linked write and return sequence."""
    plan = project_void(sources, method, layouts, maps, receivers)
    return _verify(image, symbols, materialized, assembly, method, **plan, returns_void=True)


def _void_return(body, marker, throw):
    # The two-local Win64 frame returns zero and jumps over exception materialization.
    trace = _slot('c78424', 248) + struct.pack('<I', 5)
    require(body[marker:throw] in (trace + bytes.fromhex('33c0 eb0c'),
                                   trace + bytes.fromhex('33c0 e90c000000'))
            and body.startswith(_slot('48898424', 272), throw + 12),
            'Void setter must skip the handler and save zero in the return slot')


def _verify(image, symbols, materialized, assembly, method, fields, writes, *, returns_void):
    uid = method['UID']
    pcs = method['emitted_PCs']
    converted = [w for w in writes if 'conversion' in w]
    if returns_void:
        require(pcs == [0, 1, 2, 5] and method['max_locals'] == 2 and not converted,
                'Different void setter frame')
    require(method['max_stack'] == 2 and method['max_locals'] in (1, 2) and not method['original_handlers']
            and len(fields) == len(writes) in (1, 2)
            and len(pcs) == 3 * len(fields) + (1 if returns_void else 2) + len(converted)
            and (not converted or (len(writes) == 1 and method['max_locals'] == 2)),
            'Different setter stack, handlers or field count')
    calls = STEPS.verify(image, symbols, materialized, method, assembly, GETTER.FIELDS.calls(fields))
    start = symbols[f'boom_m{uid}_body']
    end, = [e for a, e, _ in materialized['runtime_functions'] if a == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, pcs, assembly)
    # A failed resolution must jump to the shared exception path of this method.
    marker = bytes.fromhex('488b4c2430e8')
    throw = body.find(marker, spans[pcs[-2]][2])
    require(throw >= 0 and _relative(body, throw + 5, start, b'\xe8') == symbols['boom_exception_materialize']
            and body[throw + 10:throw + 12] == b'\x33\xc0', 'Missing setter exception handler')
    receiver = 192 + 8 * method['max_locals']
    value = receiver + 8
    load_this = _slot('488b8424', 192) + _slot('48898424', receiver)
    results = []
    for i, (site, source, call) in enumerate(zip(fields, writes, calls, strict=True)):
        pc, at = pcs[3*i:3*i + 2]
        put = pcs[3*i + 2 + len(converted)]
        require(site['caller'] == uid and put == site['PC'] == source['PC'] and site['opcode'] == 181
                and site['field'] == source['field'] and at == source['value_PC']
                and site['label'] == 'boom_field_map' + str(site['map_id'])
                and dict(receiver_class=method['Class'], offset=site['offset']) in site['rows'],
                'Different field, method or receiver layout')
        require(body[slice(*spans[pc][1:])] == load_this, 'Store must target this')
        _, lo, hi = spans[at]
        _value(body[lo:hi], start + lo, symbols, source, value)
        if converted:
            edge = source['conversion']
            require(source['value_opcode'] == 43 and site['reference'] and edge['kind'] == 'selected'
                    and edge['caller'] == uid and edge['opcode'] == 184 and edge['PC'] == pcs[2],
                    'Wrong setter conversion site')
            step = dict(edge, end_PC=put, label='boom_m' + str(edge['target']))
            linked, = STEPS.verify(image, symbols, materialized, method, assembly, [step])
            _, lo, hi = spans[edge['PC']]
            address = _conversion(body[lo:hi], start + lo, symbols[step['label']], value, start + throw)
            require(linked['call_RVA'] == address, 'Setter conversion moved')
            call = dict(call, conversion=linked)
        _, lo, hi = spans[put]
        offset = _store(body[lo:hi], uid, site, receiver, value, throw - lo)
        require(start + lo + offset == call['call_RVA'], 'Field resolution call moved')
        mapping = GETTER._field_map(image, symbols, site, site['rows'])
        results.append(dict(call, field_map=mapping, width=site['storage_bytes']))
    _, lo, hi = spans[pcs[-2]]
    if returns_void:
        _void_return(body, hi, throw)
    else:
        # Win64 trace stores use an 11-byte [rsp+disp32] encoding for this frame.
        require(body[lo:hi] == load_this and body.startswith(_slot('488b8424', receiver), hi + 11),
                'Setter must return this')
    return results
