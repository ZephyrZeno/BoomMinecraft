"""Verify the Class::isInstance adapter and its compiled callers in a linked image."""
from bisect import bisect_left
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def _relative(code, offset, start):
    return start + offset + 4 + struct.unpack_from('<i', code, offset)[0]


def verify(image, symbols, method_ids, type_count):
    """Check the guards, canonical Class pool, service argument and SAM call edges."""
    methods = list(method_ids)
    require(methods and all(type(uid) is int and uid >= 0 for uid in methods)
            and len(set(methods)) == len(methods), 'Distinct generated methods required')
    bridge = symbols['boom_handle_Class_isInstance']
    pool = symbols['boom_java_class_pool']
    query = symbols['boom_java_class_query']
    runtime = symbols['boom_runtime_type_map']
    require(image.virtual_section(bridge, 38)['flags'] & 0x20000000
            and image.virtual_section(query, 6)['flags'] & 0x20000000,
            'Expected executable Class adapter and query thunk')
    for address, size in ((pool, 144), (runtime, 48)):
        require(address > 0 and address % 8 == 0
                and not image.virtual_section(address, size)['flags'] & 0x20000000,
                'Class and runtime pools must be aligned data')
    # JCLS owns the canonical Class mirrors. Its RTYP lookup uses the same type IDs.
    data = image.at(pool, 144)
    magic, abi, _, count = struct.unpack_from('<4I', data)
    require((magic, abi, count) == (0x4a434c53, 1, type_count) and 0 < count <= 1 << 20
            and struct.unpack_from('<Q', data, 40)[0] == image.base + runtime,
            'Wrong Class pool or runtime type map')
    magic, abi, rows, size = struct.unpack('<4I', image.at(runtime, 16))
    require((magic, abi, size) == (0x52545950, 2, count) and 0 < rows <= 1 << 20,
            'Expected indexed runtime type map with matching type count')
    code = image.at(bridge, 38)
    # Each early return skips dispatch and leaves Context32 untouched.
    require(code[:20] == bytes.fromhex('4885c9 741e 833900 7519 4883791000 7512 4c8d05')
            and _relative(code, 20, bridge) == pool
            and code[24:31] == bytes.fromhex('41b907000000 e9')
            and _relative(code, 31, bridge) == query and code[35:] == bytes.fromhex('33c0c3'),
            'Unexpected Class::isInstance guard, pool, operation or query service')
    calls = []
    for uid in methods:
        start = symbols[f'boom_m{uid}_body']
        i = bisect_left(image.frame_starts, start)
        require(i < len(image.frames) and image.frames[i][0] == start, 'Missing SAM unwind entry')
        end = image.frames[i][1]
        body = image.at(start, end - start)
        # The compiler stores the current UID before forwarding Context32 and argv.
        prefix = b'\xc7\x43\x08' + struct.pack('<I', uid) + bytes.fromhex('488bcb 488d542440 e8')
        pos = body.find(prefix)
        offset = pos + len(prefix)
        require(pos >= 0 and body.count(prefix) == 1 and offset + 4 <= len(body)
                and _relative(body, offset, start) == bridge, 'SAM does not call the Class adapter')
        calls.append(dict(UID=uid, call_RVA=start + offset - 1))
    return dict(verified=True, bridge=bridge, pool=pool, query=query, operation=7,
                calls=calls, execution_inferred=False)
