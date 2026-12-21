"""Verify the packed field lookup and returned value of a linked Java field reader."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('int_getter_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIELDS = _load('original-instance-field-calls')
GETTER = _load('original-field-getter-source')
STEPS = _load('original-method-steps-linked')
require = FIELDS.require


def _public_loader(method, name, sources):
    """Bind a widened result to the loader that defined this implementation."""
    cid, slot = method['Class'], method['declared_slot']
    require(type(cid) is int and 0 <= cid < len(sources.classes) and method['access'] & 7 == 1,
            'Expected a public field reader')
    owner = sources.classes[cid]
    require(owner['id'] == cid and owner['name'] == name
            and owner['origin']['sha256'] == method['Class_SHA256']
            and type(slot) is int and 0 <= slot < len(owner['method_ids'])
            and owner['method_ids'][slot] == method['UID'], 'Different field reader declaration')
    return owner['origin']['loader']


def project(method, raw, layout, maps, *, sources=None):
    """Bind a field reader to its exact bytecode, declared field and storage type."""
    loader = _public_loader(method, raw.name, sources) if sources is not None else None
    return _project(method, raw, layout, maps, sources=sources, public_loader=loader)


def project_package_virtual(method, raw, layout, maps, *, sources, call, site, table):
    """Check a package-private override reached through a replayed invokevirtual."""
    cid, uid = method['Class'], method['UID']
    classes = sources.classes
    dispatch = site['dispatch']
    host = site['caller_class']
    member = call['member']
    require(call['kind'] == 'virtual-dispatch' and call['opcode'] == site['opcode'] == 182
            and call['label'] == site['label'] == f"boom_batch_call_{host}_{call['constant']}_182"
            and call['constant'] == site['constant'] and call['caller'] in site['caller_methods']
            and site['diagnostic'] is None and table['diagnostic'] is None
            and member['interface'] is dispatch['interface'] is table['interface'] is False
            and call['target'] == site['resolved_method'] == table['resolved_method']
            and site['table'] == table['id'] and member['name'] == method['name']
            and site['descriptor'] == member['descriptor'] == method['descriptor'],
            'Different virtual field reader or dispatch site')
    require(host == call['defining_class'] == dispatch['symbolic_owner'] == dispatch['resolved_owner']
            and host == dispatch['receiver_constraint'] and 0 <= host < len(classes)
            and 0 <= cid < len(classes), 'Expected a call on the declaring class')
    owner, receiver = classes[host], classes[cid]
    index, slot = dispatch['resolved_index'], method['declared_slot']
    require(owner['id'] == host and receiver['id'] == cid and call['caller'] in owner['method_ids']
            and owner['name'] == member['owner'] and receiver['name'] == raw.name
            and owner['origin']['sha256'] == site['class_sha256']
            and receiver['origin']['sha256'] == method['Class_SHA256']
            and owner['origin']['loader'] == receiver['origin']['loader']
            and owner['name'].rpartition('/')[0] == raw.name.rpartition('/')[0]
            and 0 <= index < len(owner['method_ids']) and owner['method_ids'][index] == call['target']
            and 0 <= slot < len(receiver['method_ids']) and receiver['method_ids'][slot] == uid,
            'Wrong runtime package or method slot')
    require([(r['target'], r['error']) for r in table['rows'] if r['receiver'] == cid] == [(uid, 0)],
            'Missing, ambiguous or failed getter receiver')
    return _project(method, raw, layout, maps, sources=sources, package_loader=receiver['origin']['loader'])


def _project(method, raw, layout, maps, *, sources=None, package_loader=None, public_loader=None):
    sites = FIELDS.plan(method, raw, layout, maps)
    kind = GETTER.shape(method['descriptor'])
    getter = GETTER.reader(raw, raw.methods[method['declared_slot']], sources=sources,
                           package_loader=package_loader, public_loader=public_loader)
    require(getter is not None and kind is not None and method['max_stack'] == kind.slots
            and method['max_locals'] == 1 and method['original_handlers'] == [] and len(sites) == 1,
            'Expected a direct field reader with one local and no handlers')
    site, = sites
    require(site['field'] == getter[0] and site['reference'] is kind.reference
            and site['storage_bytes'] == kind.width, 'Unexpected getter field type')
    record, = [m for m in maps if m['id'] == site['map_id']]
    return dict(site=site, rows=record['rows'], owner=method['Class'], code=method['Code_SHA256'])


def project_static_int(method, raw, layout, maps):
    """Bind (LOwner;)I to aload_0, getfield on Owner and ireturn."""
    sites = FIELDS.plan(method, raw, layout, maps)
    code = raw.code(raw.methods[method['declared_slot']])
    require(method['access'] & 0x528 == 8 and method['descriptor'] == f'(L{raw.name};)I'
            and method['max_stack'] == code['max_stack'] == 1
            and method['max_locals'] == code['max_locals'] == 1
            and not method['original_handlers'] and not code['handlers']
            and len(sites) == 1 and len(code['bytes']) == 5
            and code['bytes'][:2] == b'\x2a\xb4' and code['bytes'][-1] == 0xac,
            'Expected a static int reader taking its declaring type')
    site, = sites
    require(site['field']['descriptor'] == 'I' and not site['reference']
            and site['storage_bytes'] == 4, 'Expected a declared int field')
    record, = [m for m in maps if m['id'] == site['map_id']]
    return dict(site=site, rows=record['rows'], owner=method['Class'], code=method['Code_SHA256'],
                static_receiver=raw.name)


def _static_entry(image, symbols, materialized, method):
    """Follow initialization, including its failure exit, before forwarding argv."""
    name = f"boom_m{method['UID']}"
    start = symbols[name]
    code = bytearray.fromhex('4883ec48 48894c2430 4889542438 488d0d')

    def relative(target):
        code.extend(struct.pack('<i', symbols[target] - start - len(code) - 4))

    relative(f"boom_class{method['Class']}")
    code.extend(bytes.fromhex('488b542430 e8'))
    relative('boom_class_ensure32')
    code.extend(bytes.fromhex('85c0 7404 33c0 eb0f 488b4c2430 488b542438 e8'))
    relative(name + '_body')
    code.extend(bytes.fromhex('4883c448 c3'))
    ends = [hi for lo, hi, _ in materialized['runtime_functions'] if lo == start]
    require(start > 0 and ends == [start + len(code)]
            and image.virtual_section(start, len(code))['flags'] & 0xa0000000 == 0x20000000
            and image.at(start, len(code)) == code, 'Wrong static field reader entry')
    return start


def _field_map(image, symbols, site, rows):
    """Check the actual RIP-relative adapter operands and all runtime receiver offsets."""
    start = symbols[site['label']]
    record = symbols['boom_batch_field_record' + str(site['map_id'])]
    runtime = symbols['boom_runtime_type_map']
    helper = symbols['boom_field_address']
    require(image.virtual_section(start, 19)['flags'] & 0xa0000000 == 0x20000000
            and image.virtual_section(helper, 1)['flags'] & 0xa0000000 == 0x20000000,
            'Expected executable field adapter and runtime helper')
    adapter = image.at(start, 19)
    for offset, op, target in ((0, b'\x4c\x8d\x05', record), (7, b'\x4c\x8d\x0d', runtime),
                               (14, b'\xe9', helper)):
        end = offset + len(op) + 4
        require(adapter[offset:end-4] == op
                and start + end + struct.unpack_from('<i', adapter, end-4)[0] == target,
                'Wrong linked field adapter operand')
    require(rows and record % 8 == 0 and image.virtual_section(record, 32)['flags'] & 0xe0000000 == 0x40000000,
            'Expected a read-only field record')
    data = image.at(record, 32)
    require(struct.unpack_from('<6I', data) ==
            (0x464d4150, 1, len(rows), site['storage_bytes'], int(site['reference']), 0),
            'Unexpected field map header')
    table = struct.unpack_from('<Q', data, 24)[0] - image.base
    size = len(rows) * 8
    require(table > 0 and table % 4 == 0 and image.virtual_section(table, size)['flags'] & 0xe0000000 == 0x40000000,
            'Expected read-only field offsets')
    actual = list(struct.iter_unpack('<2I', image.at(table, size)))
    require(actual == [(r['receiver_class'], r['offset']) for r in rows],
            'Receiver identities or packed offsets differ')
    return dict(record_RVA=record, table_RVA=table, rows=len(rows), helper_RVA=helper)


def verify(image, symbols, materialized, method, assembly, plan, *, sources=None):
    """Match the current one-local x64 frame through the normal return and exception branch."""
    site = plan['site']
    static = 'static_receiver' in plan
    if static:
        owner = plan['static_receiver']
        require(method['access'] & 0x528 == 8 and method['descriptor'] == f'(L{owner};)I'
                and site['field']['owner'] == owner and method['max_locals'] == 1
                and not method['original_handlers'], 'Different static reader or receiver')
        result_type = 'I'
    else:
        require(not method['access'] & 8 and method['descriptor'].startswith('()'),
                'Expected an instance reader')
        result_type = method['descriptor'][2:]
    kind = GETTER.shape('()' + result_type)
    loader = None
    if sources is not None and not static and method['access'] & 7 == 1:
        loader = _public_loader(method, site['field']['owner'], sources)
    elif sources is not None and not method['access'] & 7 and not static:
        owner = sources.classes[method['Class']]
        require(owner['origin']['sha256'] == method['Class_SHA256'] and owner['name'] == site['field']['owner'],
                'Wrong field reader class')
        loader = owner['origin']['loader']
    require(kind is not None and kind.slots == method['max_stack'] and site['reference'] is kind.reference
            and site['storage_bytes'] == kind.width
            and GETTER.valid_return(site['field']['descriptor'], result_type, sources=sources, loader=loader),
            'Getter return type differs from the linked field plan')
    require(method['UID'] == site['caller'] and method['Class'] == plan['owner']
            and method['Code_SHA256'] == plan['code'] and method['emitted_PCs'] == [0, 1, 4]
            and site['label'] == 'boom_field_map' + str(site['map_id'])
            and dict(receiver_class=method['Class'], offset=site['offset']) in plan['rows'],
            'Inconsistent getter plan')
    edge, = STEPS.verify(image, symbols, materialized, method, assembly, FIELDS.calls([site]))
    field_map = _field_map(image, symbols, site, plan['rows'])
    uid = method['UID']
    start = symbols[f'boom_m{uid}_body']
    end, = [b for a, b, _ in materialized['runtime_functions'] if a == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    _, lo, hi = spans[0]
    if static:
        _static_entry(image, symbols, materialized, method)
        # Copy argv[0] into the only local immediately before the PC 0 marker.
        require(body[:lo].endswith(bytes.fromhex('488b9424 08010000 488b02 48898424 c0000000 '
                                               'c78424 e8000000 00000000')),
                'Static field receiver is not the first argument')
    # The single receiver local is at +192, the operand at +200 and Context32 at +48.
    require(body[lo:hi] == bytes.fromhex('488b8424 c0000000 48898424 c8000000'),
            'Different receiver local or operand')
    _, lo, hi = spans[1]
    call = edge['call_RVA'] - start
    require(body[lo:call] == bytes.fromhex('488b8c24 c8000000 488b542430'),
            'Different field receiver or context')
    # A boolean occupies one byte in the object, but ireturn uses EAX.
    # Validate the zero extension separately from the width of the return.
    rex = b'\x48' if kind.width == 8 else b''
    read = bytes.fromhex('0fb600') if kind.width == 1 else rex + bytes.fromhex('8b00')
    load = read + bytes.fromhex('48898424 c8000000')
    # ireturn narrows a Java boolean to its low bit before the shared return path.
    narrow = bytes.fromhex('83e001') if kind.width == 1 else b''
    result = rex + bytes.fromhex('8b8424 c8000000') + narrow + bytes.fromhex('eb0c')
    return_at = hi + (lo - spans[0][2])
    throw_at = return_at + len(result)
    check = bytes.fromhex('4c8b542430 41833a00 7412 41c74204 01000000 41c74208')
    check += struct.pack('<I', uid) + b'\xeb'
    require(0 < throw_at - hi + len(load) < 128, 'Expected a short exception branch')
    check += bytes([throw_at - hi + len(load)])
    require(body[call+5:hi] == check + load, 'Unexpected field exception path or load')
    require(body[return_at:throw_at] == result, 'Different return value or normal branch')
    # The return spill follows the operand stack and the first 48 trace bytes.
    tail = body[throw_at:]
    spill = 200 + kind.slots * 8 + 48
    require(len(tail) >= 20 and tail[:6] == bytes.fromhex('488b4c2430 e8')
            and start + throw_at + 10 + struct.unpack_from('<i', tail, 6)[0] == symbols['boom_exception_materialize']
            and tail[10:20] == bytes.fromhex('33c0 48898424') + struct.pack('<I', spill),
            'Different throw target or result spill')
    return dict(verified=True, UID=uid, call=edge, field=field_map, load_RVA=start+hi-len(load),
                return_RVA=start+return_at, execution_inferred=False)
