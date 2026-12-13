"""Check original Supplier getters against the shared call site and linked field maps."""
from hashlib import sha256
import re
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def original(source, owner, record, site):
    """Resolve getfield, invokeinterface and checkcast from the declaring class."""
    uid, cid = record['UID'], record['Class']
    slot = record['declared_slot']
    require(owner['id'] == cid and source.name == owner['name']
            and 0 <= slot < len(source.methods) and owner['method_ids'][slot] == uid,
            'Getter does not belong to this class')
    method = source.methods[slot]
    code = source.code(method)
    require(code and not code['handlers'] and not method['access'] & 8
            and method['name'] == record['name'] and method['descriptor'] == record['descriptor'],
            'Expected original instance getter')
    raw = code['bytes']
    require(len(raw) == 13 and raw[:2] == b'\x2a\xb4' and raw[4] == 185
            and raw[7:10] == b'\x01\x00\xc0' and raw[12] == 176
            and raw.hex() == record['Code_hex'] and sha256(raw).hexdigest() == record['Code_SHA256']
            and record['emitted_PCs'] == [0, 1, 4, 9, 12], 'Wrong Supplier getter instructions')
    field_cp, call_cp, cast_cp = (int.from_bytes(raw[p:p + 2], 'big') for p in (2, 5, 10))
    field = source.member(field_cp)
    require(field == dict(owner=source.name, name=field['name'], descriptor='Ljava/util/function/Supplier;'),
            'Expected Supplier field declared on the getter owner')
    matches = [i for i, f in enumerate(source.fields)
               if (f['name'], f['descriptor']) == (field['name'], field['descriptor']) and not f['access'] & 8]
    require(len(matches) == 1, 'Missing or ambiguous instance field')
    target = source.class_name(cast_cp)
    require(method['descriptor'] == '()L' + target + ';', 'Checkcast differs from getter return type')
    descriptor = '()Ljava/lang/Object;'
    require(source.member(call_cp) == dict(owner='java/util/function/Supplier', name='get',
                                           descriptor=descriptor, interface=True)
            and site['opcode'] == 185 and site['constant'] == call_cp and site['caller_class'] == cid
            and site['class_sha256'] == record['Class_SHA256'] and uid in site['caller_methods']
            and site['descriptor'] == descriptor and site['dispatch']['interface'] and site['diagnostic'] is None
            and site['label'] == f'boom_batch_call_{cid}_{call_cp}_185', 'Wrong shared Supplier call site')
    return dict(uid=uid, owner=cid, slot=matches[0], field=field['name'], result=target,
                label=site['label'], table=site['table'])


def bind(getter, fields, types, assembly):
    """Require each body to use its own declared field and result type even when the site is shared."""
    found = [f for f in fields if (f['declaring_class'], f['declaring_field']) == (getter['owner'], getter['slot'])]
    require(len(found) == 1 and found[0]['reference'] and found[0]['storage_bytes'] == 8,
            'Expected one original reference field')
    field = found[0]
    casts = [t['id'] for t in types if t['name'] == getter['result']]
    require(len(casts) == 1, 'Missing or ambiguous result class')
    name = 'boom_m' + str(getter['uid']) + '_body'
    bodies = re.findall(r'^' + name + r' PROC FRAME\n(.*?)^' + name + r' ENDP$', assembly, re.M | re.S)
    require(len(bodies) == 1, 'Expected a unique getter body')
    uses = re.findall(r'^\s*(?:call\s+|lea\s+r8,\s*)(boom_(?:field_map\d+|batch_call_\w+|t\d+|runtime_cast))\s*$',
                      bodies[0], re.M)
    require(uses == ['boom_field_map' + str(field['id']), getter['label'],
                     'boom_t' + str(casts[0]), 'boom_runtime_cast'], 'Getter uses the wrong field, dispatch or cast')
    offsets = [(r['receiver_class'], r['offset']) for r in field['rows']]
    require(offsets and getter['owner'] in {r for r, _ in offsets}
            and [r for r, _ in offsets] == sorted({r for r, _ in offsets})
            and all(n >= 0 and n % 8 == 0 for _, n in offsets), 'Invalid receiver field offsets')
    return dict(getter, field_id=field['id'], cast_id=casts[0], offsets=offsets)


def verify_linked(image, symbols, plan):
    """Read the exported field directory and verify every inherited receiver offset."""
    def read(at, size):
        require(at > 0 and at % 8 == 0 and not image.virtual_section(at, size)['flags'] & 0xa0000000,
                'Expected aligned read-only field data')
        return image.at(at, size)

    slot = symbols['boom_batch_field_records'] + plan['field_id'] * 8
    at = struct.unpack('<Q', read(slot, 8))[0] - image.base
    rows = plan['offsets']
    data = read(at, 32 + 8 * len(rows))
    require(struct.unpack_from('<6IQ', data) == (0x464d4150, 1, len(rows), 8, 1, 0, image.base + at + 32),
            'Unexpected reference field header')
    require(list(struct.iter_unpack('<II', data[32:])) == list(map(tuple, rows)),
            'Linked field receiver or offset differs from the original layout')
    return dict(uid=plan['uid'], slot=slot, record=at, receivers=len(rows))
