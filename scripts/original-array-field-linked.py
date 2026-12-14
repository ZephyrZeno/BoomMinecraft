"""Check constant-length primitive array field initializers in original constructors."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('array_field_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-dispatch-callers-linked')
IR = _load('verify-translation-ir')
require = CALLS.require
ELEMENTS = dict(enumerate('ZCFDBSIJ', 4))


def _length(code, op):
    opcode, pc = op['opcode'], op['pc']
    if 3 <= opcode <= 8:
        return opcode - 3
    require(opcode in (16, 17), 'Expected constant primitive array length')
    value = int.from_bytes(code[pc + 1:op['next']], 'big', signed=True)
    require(value >= 0, 'Negative array length')
    return value


def plan(method, raw, layout, maps):
    """Match aload_0, constant, newarray and putfield to the original declared reference."""
    uid, cid, slot = method['UID'], method['Class'], method['declared_slot']
    require(0 <= slot < len(raw.methods), 'Missing original constructor')
    decl = raw.methods[slot]
    require(decl['name'] == method['name'] == '<init>' and decl['descriptor'] == method['descriptor']
            and decl['access'] == method['access'] and not decl['access'] & 0x508,
            'Expected original instance constructor')
    original = raw.code(decl)
    code = original['bytes']
    require(original['max_stack'] == method['max_stack'] >= 2 and original['max_locals'] == method['max_locals'] >= 1,
            'Different original frame shape')
    require(code.hex() == method['Code_hex'] and sha256(code).hexdigest() == method['Code_SHA256']
            and layout['class_id'] == cid and layout['name'] == raw.name
            and layout['source_sha256'] == method['Class_SHA256'] and not layout['diagnostic'],
            'Different original code or layout')
    candidate = layout['candidate']
    ops = list(IR.stream(code))
    require(candidate['class'] == cid and [o['pc'] for o in ops] == method['emitted_PCs'],
            'Different class or source positions')
    sites = []
    for pos, op in enumerate(ops):
        if op['opcode'] != 188:
            continue
        require(2 <= pos < len(ops) - 2 and ops[pos - 2]['opcode'] == 42
                and ops[pos + 1]['opcode'] == 181, 'Expected array assigned directly to this')
        pc = op['pc']
        kind = code[pc + 1]
        length = _length(code, ops[pos - 1])
        store = op['next']
        cp = int.from_bytes(code[store + 1:store + 3], 'big')
        field = raw.member(cp)
        require(kind in ELEMENTS and field['owner'] == raw.name and field['descriptor'] == '[' + ELEMENTS[kind],
                'Array type differs from declared field')
        slots = [i for i, f in enumerate(raw.fields) if f['name'] == field['name']
                 and f['descriptor'] == field['descriptor'] and not f['access'] & 8]
        require(len(slots) == 1, 'Missing declared instance field')
        index = slots[0]
        member = dict(owner=cid, index=index, name=field['name'], descriptor=field['descriptor'],
                      access=raw.fields[index]['access'])
        fields = [r for r in candidate['fields'] if r['member'] == member]
        require(len(fields) == 1 and fields[0]['reference'] is True and fields[0]['storage_bytes'] == 8,
                'Missing reference in the original instance layout')
        offset = fields[0]['offset']
        require(offset % 8 == 0 and 0 <= offset < candidate['reference_prefix'] * 8
                and offset + 8 <= candidate['payload_bytes'], 'Invalid reference offset')
        matches = [m for m in maps if m['declaring_class'] == cid and m['declaring_field'] == index]
        require(len(matches) == 1, 'Missing or duplicate field map')
        item = matches[0]
        rows = item['rows']
        require(type(item['id']) is int and item['id'] >= 0 and item['storage_bytes'] == 8
                and item['reference'] is True and len({r['receiver_class'] for r in rows}) == len(rows)
                and dict(receiver_class=cid, offset=offset) in rows, 'Field map differs from class layout')
        sites.append(dict(caller=uid, stack=method['max_stack'], locals=method['max_locals'],
                          receiver_PC=ops[pos - 2]['pc'], length_PC=ops[pos - 1]['pc'],
                          array_PC=pc, store_PC=store, end_PC=ops[pos + 1]['next'], kind=kind, length=length,
                          field=field, offset=offset, map_id=item['id'], rows=rows))
    require(sites, 'No primitive array field initialization')
    return sites


def targets(sites):
    return [dict(caller=site['caller'], PC=pc, end_PC=end, label=label)
            for site in sites for pc, end, label in (
                (site['array_PC'], site['store_PC'], 'boom_array_new'),
                (site['store_PC'], site['end_PC'], f"boom_field_map{site['map_id']}"))]


def _linked_field(image, symbols, site):
    """Verify the field resolver thunk and its immutable receiver/offset pairs."""
    fid = site['map_id']
    start = symbols[f'boom_field_map{fid}']
    record = symbols[f'boom_batch_field_record{fid}']
    count = len(site['rows'])
    size = 32 + count * 8
    require(start > 0 and image.virtual_section(start, 19)['flags'] & 0xa0000000 == 0x20000000
            and record > 0 and record % 8 == 0 and not image.virtual_section(record, size)['flags'] & 0xa0000000,
            'Expected executable resolver and immutable field map')
    data = image.at(record, size)
    require(struct.unpack_from('<6IQ', data) == (0x464d4150, 1, count, 8, 1, 0, image.base + record + 32)
            and list(struct.iter_unpack('<II', data[32:])) ==
            [(row['receiver_class'], row['offset']) for row in site['rows']], 'Wrong field record')
    expected = (b'\x4c\x8d\x05' + struct.pack('<i', record - start - 7)
                + b'\x4c\x8d\x0d' + struct.pack('<i', symbols['boom_runtime_type_map'] - start - 14)
                + b'\xe9' + struct.pack('<i', symbols['boom_field_address'] - start - 19))
    require(image.at(start, 19) == expected, 'Wrong field resolver target')
    return record


def verify(image, symbols, materialized, sites):
    """Verify Win64 frame slots and `newarray` arguments in the actual linked caller."""
    calls = CALLS.verify(image, symbols, materialized, targets(sites))
    results = []
    for i, site in enumerate(sites):
        alloc, store = calls[i * 2:i * 2 + 2]
        start = symbols[f"boom_m{site['caller']}_body"]
        end, = [end for begin, end, _ in materialized['runtime_functions'] if begin == start]
        body = image.at(start, end - start)
        marks = [CALLS._marker(body, site[key]) for key in
                 ('receiver_PC', 'length_PC', 'array_PC', 'store_PC', 'end_PC')]
        require(all(a[1] < b[0] and a[2] == b[2] for a, b in zip(marks, marks[1:])), 'Different trace frames')
        load, constant, array, field = [body[a[1]:b[0]] for a, b in zip(marks, marks[1:])]
        # The batch emitter reserves sixteen outgoing slots or max_stack,
        # whichever is larger. All three referenced frame offsets exceed 127.
        local = 64 + max(16, site['stack']) * 8
        receiver = local + site['locals'] * 8
        value = receiver + 8
        require(marks[0][2] == receiver + site['stack'] * 8 + 24, 'Unexpected trace slot')
        disp = lambda n: struct.pack('<I', n)
        save = b'\x48\x89\x84\x24' + disp(value)
        require(load == b'\x48\x8b\x84\x24' + disp(local) + b'\x48\x89\x84\x24' + disp(receiver)
                and constant == b'\x48\xc7\xc0' + disp(site['length']) + save, 'Wrong receiver or length')
        at = start + marks[2][1]
        args = (b'\x48\x8b\x0d' + struct.pack('<i', symbols['boom_heap_ptr'] - at - 7)
                + b'\x8b\x94\x24' + disp(value) + b'\x41\xb8' + disp(site['kind']) + b'\x4c\x8b\x4c\x24\x30')
        require(array.startswith(args) and alloc['call_RVA'] == at + len(args) and array.endswith(save),
                'Different heap, primitive array type or result slot')
        obj = b'\x48\x8b\x8c\x24' + disp(receiver) + b'\x48\x8b\x54\x24\x30'
        write = b'\x4c\x8b\xd8\x48\x8b\x84\x24' + disp(value) + b'\x49\x89\x03'
        require(field.startswith(obj) and store['call_RVA'] == start + marks[3][1] + len(obj)
                and field.endswith(write), 'Different receiver or field value')
        record = _linked_field(image, symbols, site)
        results.append(dict(site, record_RVA=record, allocation=alloc, store=store))
    return results
