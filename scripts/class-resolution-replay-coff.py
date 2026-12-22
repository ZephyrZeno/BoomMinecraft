"""Verify the complete AMD64 shim object against the original resolution sites."""
import re
import struct


def require(value, message):
    if not value:
        raise ValueError(message)


def verify(coff, plan):
    """Accept only leaf tail calls that preserve RCX and load the intended row and loader."""
    service = 'boom_class_resolution_missing'
    pool = service + '_pool'
    require(plan['schema'] == 'original_replay_missing_Class_bindings_v1' and plan['verified'] is True
            and plan['service'] == service and plan['pool_symbol'] == pool
            and plan['negative_proof_qualified'] is False and plan['actual_graph_installed'] is False,
            'Expected unbound resolution imports')
    text = coff.text
    rows, shims = plan['rows48'], plan['shims']
    labels = [s['label'] for s in shims]
    require(shims and labels == sorted(set(labels)) == coff.ordered
            and text and text['size'] == len(text['raw']) == 24 * len(shims)
            and text['flags'] & 0xe0000000 == 0x60000000
            and all(s is text or not s['size'] or
                    (s['name'] == '.debug$S' and s['flags'] & 0xa2000000 == 0x02000000)
                    for s in coff.sections.values()),
            'Unexpected shim sections, permissions, code length or symbols')
    require(set(coff.symbols) == {*labels, service, pool}, 'Wrong service or pool imports')
    expected, sites, seen = [], set(), set()
    for i, shim in enumerate(shims):
        label, row, target = shim['label'], shim['row'], shim['target']
        start = 24 * i
        loader = target['initiating_loader_key']
        require(type(row) is int and 0 <= row < len(rows) and type(loader) is int and loader in (0, 1, 2)
                and rows[row]['internal_name'] == target['internal_name']
                and rows[row]['initiating_loader_key'] == loader and rows[row]['negative_proof_qualified'] == 0,
                'Invalid resolution row or initiating loader')
        seen.add(row)
        require(label == f"boom_batch_missing_class_{target['class_id']}_{target['constant']}_{target['opcode']}"
                and re.fullmatch(r'boom_batch_missing_class_\d+_\d+_\d+', label)
                and coff.functions[label] == (start, start + 24) and coff.symbols[label]['storage'] == 2
                and shim['tail_jump'] is True and shim['preserves_caller_Context'] is True and shim['original_sites'],
                'Different original import, procedure span or entry contract')
        for site in shim['original_sites']:
            key = site['UID'], site['PC']
            require(key not in sites, 'Multiple resolutions at the same original site')
            sites.add(key)
        # lea rdx,[rip+pool] / mov r8d,row / mov r9d,loader / jmp service.
        code = b'\x48\x8d\x15' + bytes(4) + b'\x41\xb8' + struct.pack('<I', row)
        code += b'\x41\xb9' + struct.pack('<I', loader) + b'\xe9' + bytes(4)
        require(text['raw'][start:start+24] == code, 'Changed resolution code, row, loader or relocation addend')
        expected.extend([(start + 3, pool), (start + 20, service)])
    require(seen == set(range(len(rows))) and len(sites) == plan['actual_original_call_sites'],
            'Incomplete resolution row or caller coverage')
    require(len(text['reloc']) == len(expected), 'Missing or extra resolution relocation')
    for (offset, idx, kind), (position, name) in zip(text['reloc'], expected, strict=True):
        symbol = coff.index[idx]
        require(symbol and kind == 4 and offset == position and symbol['name'] == name
                and symbol['section'] == symbol['value'] == 0 and symbol['storage'] == 2,
                'Wrong resolution REL32 target or location')
    return dict(procedures=len(shims), relocations=len(expected), sites=len(sites), rows=len(rows),
                negative_proof_qualified=False, linked=False, executed=False)
