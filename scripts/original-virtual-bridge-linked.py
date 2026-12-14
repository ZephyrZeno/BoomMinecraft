"""Check the Win64 bridges from original virtual and interface calls to dispatch data."""
import struct


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(image, symbols, sites):
    """Match the two RIP-relative argument loads and tail jump in each linked stub."""
    require(sites, 'Original virtual or interface sites required')
    invoke = symbols['boom_batch_virtual_invoke']
    require(invoke > 0 and image.virtual_section(invoke, 1)['flags'] & 0x20000000,
            'Virtual invocation target must be executable')
    records = []
    used = {invoke}
    for label, site in sites.items():
        opcode = site['opcode']
        require(opcode in (182, 185) and site['diagnostic'] is None
                and site['dispatch']['interface'] is (opcode == 185)
                and label == site['label'] == f"boom_batch_call_{site['caller_class']}_{site['constant']}_{opcode}",
                'Expected a matching invokevirtual or invokeinterface instruction')
        start = symbols[label]
        require(start > 0 and start not in used, 'Missing or aliased virtual bridge')
        used.add(start)
        code = image.at(start, 16)
        require(code[:3] == b'\x4c\x8d\x05' and code[7:10] == b'\x4c\x8d\x0d',
                'Expected LEA R8, table followed by LEA R9, constraints')
        table = start + 7 + struct.unpack_from('<i', code, 3)[0]
        constraints = start + 14 + struct.unpack_from('<i', code, 10)[0]
        require(table == symbols['boom_batch_vtable' + str(site['table'])]
                and constraints == symbols['boom_batch_vconstraints_' + label] and table != constraints,
                'Virtual bridge references different dispatch data')
        require(code[14] in (0xe9, 0xeb), 'Expected direct virtual tail jump')
        length, fmt = (19, '<i') if code[14] == 0xe9 else (16, '<b')
        section = image.virtual_section(start, length)
        require(section['flags'] & 0x20000000 and not section['flags'] & 0x80000000,
                'Expected non-writable executable bridge')
        target = start + length + struct.unpack_from(fmt, image.at(start, length), 15)[0]
        require(target == invoke, 'Wrong virtual invocation target')
        records.append(dict(label=label, opcode=opcode, start=start, length=length, table=table,
                            constraints=constraints, invoke=invoke))
    return records
