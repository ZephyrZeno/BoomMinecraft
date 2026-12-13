"""Check original method entry points in the linked MethodHandle directory.

The code selection and the receiver inventory must come from the same build.
The verifier reads the pool header and records from the executable, without
using addresses from a previous link. Pending diagnostics are never callable
Java methods. Only requested groups are checked.
"""
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(image, symbols, model, method_ids, selected):
    """Verify one group of original methods whose definitions or diagnostics must survive a link."""
    ids = list(method_ids)
    require(ids and all(type(uid) is int and uid >= 0 for uid in ids)
            and len(ids) == len(set(ids)), 'Distinct original method IDs required')
    require(model['schema'] == 'mhn_raw_Java_call_target_source_v1'
            and model['ABI'] == 1 and model['pool_bytes'] == 128 and model['row_bytes'] == 32,
            'Unknown method directory format')
    header = image.at(symbols['boom_mhn_call_target_pool'], 128)
    require(struct.unpack_from('<4I', header) == (0x5443484D, 1, 128, len(model['rows'])),
            'Unexpected method directory header')
    start = struct.unpack_from('<Q', header, 48)[0] - image.base
    require(start > 0 and start % 8 == 0, 'Invalid method directory pointer')
    requested = set(ids)
    found = {}
    for index, row in enumerate(model['rows']):
        uid = row[0]
        if uid not in requested:
            continue
        require(uid not in found, 'Duplicate method directory row')
        _, owner, flags, state, entry, diagnostic = row
        name = f'boom_m{uid}'
        require(name in symbols and symbols[name] > 0, 'Missing linked symbol ' + name)
        address = image.base + symbols[name]
        if str(uid) in selected:
            method = selected[str(uid)]
            require(method['class_id'] == owner and method['name'] not in ('<init>', '<clinit>')
                    and method['code_sha256'] and method['source_sha256'],
                    'Wrong original Code selection for ' + name)
            require((state, entry, diagnostic) == (1, name, None),
                    'Selected method must have a ready entry for ' + name)
            pointers = address, 0
        else:
            require((state, entry, diagnostic) == (2, None, name),
                    'Unselected method must retain its diagnostic for ' + name)
            pointers = 0, address
        offset = start + index * 32
        require(struct.unpack('<4I2Q', image.at(offset, 32)) == (uid, owner, flags, state, *pointers),
                'Linked call target differs for ' + name)
        found[uid] = dict(UID=uid, Class=owner, index=index, state=state, row_RVA=offset,
                          entry_RVA=symbols[name] if entry else 0,
                          diagnostic_RVA=symbols[name] if diagnostic else 0)
    require(found.keys() == requested, 'Incomplete method group in linked directory')
    return [found[uid] for uid in ids]
