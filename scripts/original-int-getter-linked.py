"""Verify the packed field lookup and returned value of a linked Java int getter."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('int_getter_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FIELDS = _load('original-instance-field-calls')
STEPS = _load('original-method-steps-linked')
require = FIELDS.require


def project(method, raw, layout, maps):
    """Accept only an instance method whose entire Code is aload_0, getfield, ireturn."""
    sites = FIELDS.plan(method, raw, layout, maps)
    original = raw.code(raw.methods[method['declared_slot']])
    code = original['bytes']
    require(method['descriptor'] == '()I' and not method['access'] & 0x28
            and original['max_stack'] == method['max_stack'] == 1
            and original['max_locals'] == method['max_locals'] == 1
            and original['handlers'] == method['original_handlers'] == []
            and len(code) == 5 and code[:2] == b'\x2a\xb4' and code[-1] == 0xac and len(sites) == 1,
            'Expected a direct int getter with one local and no handlers')
    site, = sites
    require(site['field']['descriptor'] == 'I' and not site['reference'] and site['storage_bytes'] == 4,
            'Expected a declared int field')
    record, = [m for m in maps if m['id'] == site['map_id']]
    return dict(site=site, rows=record['rows'], owner=method['Class'], code=method['Code_SHA256'])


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
    require(struct.unpack_from('<6I', data) == (0x464d4150, 1, len(rows), 4, 0, 0),
            'Unexpected integer field map header')
    table = struct.unpack_from('<Q', data, 24)[0] - image.base
    size = len(rows) * 8
    require(table > 0 and table % 4 == 0 and image.virtual_section(table, size)['flags'] & 0xe0000000 == 0x40000000,
            'Expected read-only field offsets')
    actual = list(struct.iter_unpack('<2I', image.at(table, size)))
    require(actual == [(r['receiver_class'], r['offset']) for r in rows],
            'Receiver identities or packed offsets differ')
    return dict(record_RVA=record, table_RVA=table, rows=len(rows), helper_RVA=helper)


def verify(image, symbols, materialized, method, assembly, plan):
    """Match the current one-local x64 frame through the normal return and exception branch."""
    site = plan['site']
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
    # The single receiver local is at +192, the operand at +200 and Context32 at +48.
    require(body[lo:hi] == bytes.fromhex('488b8424 c0000000 48898424 c8000000'),
            'Different receiver local or operand')
    _, lo, hi = spans[1]
    call = edge['call_RVA'] - start
    require(body[lo:call] == bytes.fromhex('488b8c24 c8000000 488b542430'),
            'Different field receiver or context')
    # A pending exception must skip the load. The normal edge reads exactly 32 bits.
    check = bytes.fromhex('4c8b542430 41833a00 7412 41c74204 01000000 41c74208')
    check += struct.pack('<I', uid) + bytes.fromhex('eb1e')
    load = bytes.fromhex('8b00 48898424 c8000000')
    require(body[call+5:hi] == check + load, 'Unexpected field exception path or integer load')
    # PC 4 is the final trace store. The earlier steps check its slot and uniqueness.
    return_at = hi + (lo - spans[0][2])
    tail = body[return_at:]
    require(len(tail) >= 29 and tail[:14] == bytes.fromhex('8b8424 c8000000 eb0c 488b4c2430') and tail[14:15] == b'\xe8'
            and start + return_at + 19 + struct.unpack_from('<i', tail, 15)[0] == symbols['boom_exception_materialize']
            and tail[19:29] == bytes.fromhex('33c0 48898424 00010000'),
            'Different ireturn value, throw target or result spill')
    return dict(verified=True, UID=uid, call=edge, field=field_map, load_RVA=start+hi-len(load),
                return_RVA=start+return_at, execution_inferred=False)
