"""Read-only FLUP80 calls against the actual MASM service and projected catalogue."""
import ctypes as C
import struct


def verify(dll, payload, cid, fields, inherited):
    function = dll.boom_source_field_lookup
    function.argtypes = (C.c_void_p, C.c_uint32, C.c_void_p, C.c_void_p)
    function.restype = C.c_uint32
    base = C.addressof(C.c_ubyte.in_dll(dll, 'boom_source_field_lookup_index'))
    if C.string_at(base, len(payload)) != payload:
        raise ValueError('Unexpected readonly field lookup image')
    checks = []

    def lookup(owner, name, descriptor, status, result=None, reserved=0):
        a, b = (C.create_string_buffer(s.encode('utf-16-le')) for s in (name, descriptor))
        q = struct.pack('<QQIIQ', C.addressof(a), C.addressof(b), len(name), len(descriptor), reserved)
        query = C.create_string_buffer(q, len(q))
        out = C.create_string_buffer(b'\xa5'*64, 64)
        actual = function(base, owner, C.addressof(query), C.addressof(out)+16)
        body = b'\xa5'*32 if result is None else struct.pack('<8I', *result)
        if actual != status or out.raw != b'\xa5'*16+body+b'\xa5'*16 or query.raw != q:
            raise ValueError(f'Field lookup mismatch for {owner} {name} {descriptor}, returned {actual}')
        checks.append(dict(owner=owner, name=name, descriptor=descriptor, status=status, result=result))

    for row in fields:
        result = [cid, row['id'], row['index'], row['access'], row['type_id'], row['storage_bytes'], row['kind'], 0]
        lookup(cid, row['name'], row['descriptor'], 0, result)
        lookup(cid, row['name'], 'J', 1)
        lookup(cid, row['name']+'_absent', row['descriptor'], 1)
        lookup(cid, row['name'], row['descriptor'], 3, reserved=1)
        for other in (cid-1, cid+1, 0xffffffff):
            lookup(other, row['name'], row['descriptor'], 2)
    for row in inherited:
        lookup(cid, row['name'], row['descriptor'], 0, row['result'])
        lookup(row['result'][0], row['name'], row['descriptor'], 0, row['result'])
    if not inherited or C.string_at(base, len(payload)) != payload:
        raise ValueError('Expected inherited-field coverage and an unchanged catalogue')
    return checks
