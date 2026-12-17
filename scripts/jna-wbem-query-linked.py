"""Verify the counted WMI query selector in the linked Windows x64 provider.

Use only bytes and addresses from the current image. The generated query
source and the import thunk for SysStringLen are verified by the caller.
This check supports the specific ML64 layout of jna_wbem_query_policy.asm.inc.
"""
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def _destination(code, base, at, opcode, trailing=0):
    """Decode an x64 relative address. A store can have an immediate after disp32."""
    require(code.startswith(opcode, at), 'Unexpected instruction in WMI query path')
    end = at + len(opcode) + 4
    require(end + trailing <= len(code), 'Truncated WMI instruction')
    return base + end + trailing + struct.unpack_from('<i', code, end - 4)[0]


def _section(image, owner, name, flags):
    matches = [s for s in owner['sections'] if s['section'] == name and s.get('bytes')]
    require(len(matches) == 1 and matches[0]['all_bytes_and_named_targets_exact'],
            'Expected one verified provider section ' + name)
    section = matches[0]
    base, size = section['rva'], section['bytes']
    require(base > 0 and image.virtual_section(base, size)['flags'] & 0xe0000000 == flags,
            'Wrong provider section permissions')
    return base, image.at(base, size)


def _statements(code, base, data, const, texts):
    require(len(texts) == 3 and [len(t) for t in texts] == [39, 87, 81]
            and all(t.isascii() and '\0' not in t for t in texts), 'Unexpected query lengths')
    # test rcx / reject null, then compare EDX and branch to the three LEAs.
    prefix = bytes.fromhex('4885c9744b83fa27741981fa57000000741a81fa510000007536')
    require(code.count(prefix) == 1, 'Missing or ambiguous WMI length selector')
    pos = code.index(prefix)
    compare = bytes.fromhex('4533c9430fb7044866423b0449750e41ffc1443bca72ecb801000000c333c0c3')
    require(code[pos+33:pos+35] == b'\xeb\x10' and code[pos+42:pos+44] == b'\xeb\x07'
            and code.startswith(compare, pos+51), 'Changed UTF-16 comparison or match result')
    locations = []
    for text, offset in zip(texts, (35, 44, 26), strict=True):
        raw = (text + '\0').encode('utf-16-le')
        address = _destination(code, base, pos + offset, b'\x4c\x8d\x05')
        require(address % 2 == 0 and data.count(raw) == 1 and address == const + data.index(raw),
                'Wrong query text, alignment or selector target')
        locations.append(address)
    return base + pos, locations


def verify(image, symbols, owner, policy):
    """Bind the assembly selector to the checked service path, including both rejection edges."""
    require(owner['role'] == 'JNA-Context32-shared-library'
            and owner['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
            and policy['language'] == 'WQL' and policy['flags'] == 48, 'Wrong query provider')
    base, code = _section(image, owner, '.text$mn', 0x60000000)
    const, data = _section(image, owner, '.rdata', 0x40000000)
    matcher, texts = _statements(code, base, data, const, policy['statements'])
    report = symbols['boom_jna_wbem_query_report']
    require(image.at(report, 112) == struct.pack('<4I', 0x58514e4a, 1, 112, 20) + bytes(96),
            'Wrong initial ExecQuery report')
    # The same query pointer from [rsp+64] is used for both calls.
    header = b'\x0a\0\0\0\x48\x8b\x4c\x24\x40\xe8'
    require(code.count(header) == 1, 'Expected a single statement check in stage 10')
    at = code.index(header) - 6
    require(at >= 6 and _destination(code, base, at, b'\xc7\x05', 4) == report + 108
            and _destination(code, base, at + 15, b'\xe8') == symbols['SysStringLen']
            and code[at+20:at+27] == b'\x8b\xd0\x48\x8b\x4c\x24\x40'
            and _destination(code, base, at + 27, b'\xe8') == matcher
            and code[at+32:at+34] == b'\x85\xc0', 'Unbound WMI query selector')
    rejected = _destination(code, base, at + 34, b'\x0f\x84')
    require(rejected == _destination(code, base, at - 6, b'\x0f\x85')
            and _destination(code, base, at + 40, b'\xff\x05') == report + 100
            and _destination(code, base, at + 46, b'\xc7\x05', 4) == report + 108
            and code[at+52:at+56] == b'\x0b\0\0\0', 'Changed query rejection or admission path')
    require(sum(base <= start <= base + at - 6 < base + at + 56 < rejected < end <= base + len(code)
                for start, end, _ in owner['runtime_functions']) == 1,
            'Query admission and retirement must share an unwind region')
    return dict(verified=True, selector=matcher, call=base + at + 27, reject=rejected,
                statements=texts, report=report, execution_inferred=False)
