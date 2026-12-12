"""Verify both Lookup call encodings at the addresses used by linked x64 code."""
import hashlib
import struct


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _request(image, symbols, label):
    address = symbols[label]
    lea = image.at(address, 7)
    _require(lea[:3] == b'\x4c\x8d\x05', 'Expected RIP-relative request load into r8')
    return address + 7 + struct.unpack_from('<i', lea, 3)[0]


def _spread(image, address, site, expected, table):
    args = site['user_parameter_type_ids']
    count = len(args)
    _require(expected['request_ABI'] == 'MHSI64/1' and not expected['complete_BSGN']
             and expected['mode'] == site['mode'] == 2 and count == site['user_argument_count']
             and args == expected['full_user_argument_ids'] and site['return_type_id'] == expected['result'],
             'Spread operands must match the qualified call')
    packet = image.at(address, 64)
    _require(struct.unpack_from('<8I', packet) ==
             (0x4953484D, 1, 64, 2, count, expected['result'], expected['caller'], expected['CP']),
             'Raw call header differs from the source')
    vector, epoch, token, reserved = struct.unpack_from('<4Q', packet, 32)
    _require((epoch, token, reserved) == (table['source_epoch'], table['namespace_token'], 0),
             'Raw caller must share the exact final signature namespace')
    _require(vector >= image.base and image.at(vector - image.base, count * 4) == struct.pack(f'<{count}I', *args),
             'Raw call vector differs from the source')
    return dict(request_ABI='MHSI64/1', return_type=expected['result'], user_count=count, vector_RVA=vector-image.base)


def _static(image, address, symbols, site, expected, table, validate):
    model = site['key_model']
    packet = validate(model)
    args = expected['full_parameter_type_IDs']
    result = table['canonical_type_ids']['Object']
    _require(expected['complete_BSGN'] and expected['signature_kind'] == site['signature_kind'] == 2
             and result == expected['full_return_type_ID'] == site['return_type_id']
             and len(args) == site['raw_argument_count'] and args == site['raw_parameter_type_ids']
             and args[:-1] == site['user_parameter_type_ids'] and args[-1] == table['canonical_type_ids']['MemberName']
             and len(args) == site['user_argument_count'] + 1 and model['caller']['id'] == expected['caller'],
             'Static arguments, control operand or reference result differ from the source')
    _require(address == symbols[site['key_symbol']] and image.at(address, len(packet)) == packet
             and hashlib.sha256(packet).hexdigest() == expected['raw_key_SHA256'],
             'Static call must address the exact verified key')
    _require(struct.unpack_from('<8I2Q2IQ', packet) ==
             (0x4E475342, 1, 64, len(packet), 2, len(args), model['parameter_slots'], result, table['source_epoch'],
              table['namespace_token'], table['type_capacity'], 1, 0)
             and list(struct.unpack_from(f'<{len(args)}I', packet, 64)) == args,
             'Static call must use the final type table')
    return dict(request_ABI='complete_BSGN', return_type=result, user_count=len(args)-1,
                raw_count=len(args), bytes=len(packet), key_SHA256=expected['raw_key_SHA256'])


def verify(io, image, symbols, namespace, static, spread, validate):
    """Consume the two independent source reviews and visit every caller/CP exactly once."""
    _require(static['new_BSPC'] == spread['new_BSPC'], 'Different final type tables')
    table = io.read(static['new_BSPC'])
    ns = io.read(namespace)
    _require(table['type_capacity'] == ns['type_capacity'] and len(ns['slots']) == 16,
             'Both eight-slot Lookup reservations are required')
    records = []
    for index, review in enumerate((static, spread)):
        is_static = index == 0
        _require(review['verified'] and review['namespace'] == namespace and review['complete_BSGN'] is is_static
                 and review['raw_MHSI'] is not is_static and len(review['groups']) == 1, 'Incorrect review family')
        group, = review['groups']
        expected = {(r['caller'], r['CP']): r for r in review['requests']}
        callers = [r['type_id'] for r in ns['slots'][8*index:8*index+8]]
        _require(len(expected) == len(review['requests']) == (8 if is_static else 16)
                 and group['requests'] == review['requests'] and group['group']['ordinal'] == index,
                 'Duplicate or missing source call')
        carrier = io.read(group['carrier'])
        _require([s['definition']['runtime_type_id'] for s in carrier['slots']] == callers,
                 'Caller order differs from the reserved namespace')
        for cid, slot in zip(callers, carrier['slots']):
            _require(len(slot['call_sites']) == (1 if is_static else 2), 'Incomplete caller')
            for site in slot['call_sites']:
                key = (cid, site['constant'])
                _require(site['caller_type_id'] == cid and key in expected, 'Unknown or repeated call site')
                request = expected.pop(key)
                _require(request['original_call_PCs'] == site['occurrences'], 'Original call PCs differ')
                address = _request(image, symbols, site['label'])
                if is_static:
                    row = _static(image, address, symbols, site, request, table, validate)
                else:
                    row = _spread(image, address, site, request, table)
                records.append(dict(row, label=site['label'], RVA=address, caller=cid, CP=site['constant']))
        _require(not expected, 'Every source call must be checked')
    _require(len({r['label'] for r in records}) == len(records), 'Each caller requires its own thunk')
    return records
