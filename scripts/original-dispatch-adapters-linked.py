"""Bind original JVM invoke sites to their x64 dispatch adapters in one linked image."""
import struct


def require(value, message):
    if not value:
        raise ValueError(message)


def _code(image, start, size):
    require(start > 0 and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
            'Expected read-only executable dispatch code')
    return image.at(start, size)


def _relative(code, start, offset, prefix):
    end = offset + len(prefix)
    require(code[offset:end] == prefix, 'Unexpected dispatch instruction')
    return start + end + 4 + struct.unpack_from('<i', code, end)[0]


def verify_adapter(image, symbols, site):
    """Check the shared x64 thunk independently of each caller's constant pool."""
    label = site['label']
    require(site['diagnostic'] is None
            and label == f"boom_batch_call_{site['caller_class']}_{site['constant']}_{site['opcode']}",
            'Mismatched adapter identity')
    adapter = symbols[label]
    helper = symbols['boom_batch_virtual_invoke']
    _code(image, helper, 1)
    # The Windows x64 adapter loads table and constraints into R8 and R9, then tail-calls the runtime.
    code = _code(image, adapter, 19)
    table = symbols['boom_batch_vtable' + str(site['table'])]
    constraint = symbols['boom_batch_vconstraints_' + label]
    require(_relative(code, adapter, 0, b'\x4c\x8d\x05') == table
            and _relative(code, adapter, 7, b'\x4c\x8d\x0d') == constraint
            and _relative(code, adapter, 14, b'\xe9') == helper,
            'Dispatch adapter references different data or helper')
    return dict(adapter_RVA=adapter, table_RVA=table, constraint_RVA=constraint)


def verify(image, symbols, calls, sites):
    """Check every call and each shared adapter once. The table verifier checks the data itself."""
    require(calls and sites, 'Missing original dispatch calls or sites')
    helper = symbols['boom_batch_virtual_invoke']
    positions, addresses, adapters = set(), set(), {}
    for call in calls:
        label, caller, pc = call['label'], call['caller'], call['PC']
        site = sites.get(label)
        require(site and label == site['label'] and site['diagnostic'] is None
                and caller in site['caller_methods'] and (caller, pc) not in positions,
                'Unknown or repeated dispatch source position')
        opcode, constant = site['opcode'], site['constant']
        require(opcode in (182, 185) and site['dispatch']['interface'] is (opcode == 185)
                and call['opcode'] == opcode and call['constant'] == constant
                and call['end_PC'] == pc + (5 if opcode == 185 else 3)
                and label == f"boom_batch_call_{site['caller_class']}_{constant}_{opcode}",
                'Different bytecode dispatch site')
        positions.add((caller, pc))
        address, adapter = call['call_RVA'], call['adapter_RVA']
        require(address not in addresses and adapter == symbols[label]
                and _relative(_code(image, address, 5), address, 0, b'\xe8') == adapter,
                'Missing, repeated or misdirected dispatch call')
        addresses.add(address)
        if label not in adapters:
            adapters[label] = verify_adapter(image, symbols, site)
    require(adapters.keys() == sites.keys(), 'Missing linked dispatch site')
    return dict(verified=True, calls=len(addresses), adapters=adapters, helper_RVA=helper,
                execution_inferred=False)
