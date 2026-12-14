"""Verify retained x64 Class-literal loaders against the selected original sites."""
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(image, symbols, proof, sites):
    """Check pool, type argument and tail call after complete owner verification."""
    require(proof['verified'] and proof['Source_only'] and proof['requires_actual_retained_Class_owner_PE']
            and proof['selected_original_sites'] == len(proof['sites']) == len(sites) > 0
            and proof['new_functions'] == proof['new_Class_rows'] == proof['new_namespace_IDs'] == 0,
            'Expected retained Class-literal sites')
    pool, loader = symbols.get('boom_java_class_pool'), symbols.get('boom_java_class_load')
    require(pool and loader and pool > 0 and loader > 0
            and not image.virtual_section(pool, 1)['flags'] & 0x20000000
            and image.virtual_section(loader, 1)['flags'] & 0x20000000,
            'Expected Class-pool data and executable Class loader')
    entries, checked = [], set()
    for row in proof['sites']:
        site = row['site']
        name, target = site['label'], site['type_id']
        require(name not in checked and sites.get(name) == site and not site['diagnostic']
                and name == f"boom_batch_literal_load_{site['caller_class']}_{site['constant']}"
                and type(target) is int and 0 <= target <= 0xffffffff
                and target == row['represented_type']['id'] == row['original_Class_row']['type_id']
                and row['selected_callers'] and set(row['selected_callers']) <= set(site['caller_methods']),
                'Different Class literal or selected caller')
        checked.add(name)
        start = symbols.get(name)
        require(start and start > 0 and image.virtual_section(start, 15)['flags'] & 0x20000000,
                'Missing executable Class-literal procedure')
        # verify-batch-classes.literal_body passes the pool in RDX and type ID in R8D.
        code = image.at(start, 15)
        require(code[:3] == bytes.fromhex('488d15')
                and start + 7 + struct.unpack_from('<i', code, 3)[0] == pool,
                'Unexpected Class pool')
        require(code[7:13] == bytes.fromhex('41b8') + struct.pack('<I', target),
                'Unexpected Class-literal type or argument register')
        require(code[13] in (0xeb, 0xe9), 'Expected a direct tail jump')
        size, fmt = (15, '<b') if code[13] == 0xeb else (18, '<i')
        require(image.virtual_section(start, size)['flags'] & 0x20000000
                and start + size + struct.unpack_from(fmt, image.at(start, size), 14)[0] == loader,
                'Wrong Class loader address')
        entries.append(dict(label=name, site=start, callers=row['selected_callers'],
                            type_id=target, pool=pool, loader=loader))
    return entries
