"""Test the four NIO volume adapters with real heap objects and Win64 calls.

The exception peer records the exact GetLastError value. A second DLL keeps
the adapters and object code unchanged, but supplies fixed OS boundary values.
No volume names, serial numbers or free-space measurements are logged.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import argparse
import ctypes as c
import importlib.util
import json
import os
import struct


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('wvi_path', Path(__file__).with_name('windows_volume_path_native.py'))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
A, S, M = V.A, V.S, V.M
F = V.load('wvi_source', ROOT/'scripts/windows-volume-info-source.py')
P, Q, U = c.c_void_p, c.c_uint64, c.c_uint32
UIDS = (138210, 138212, 138215, 138216)
ENTRIES = ['boom_m'+str(uid)+'_native' for uid in UIDS]
PEERS = V.PEERS.removesuffix('END\n') + """
.data
ALIGN 8
PUBLIC boom_heap_ptr,boom_layout15015,boom_layout15012
boom_heap_ptr QWORD 0
boom_layout15015 DWORD 04F424A43h,2
 QWORD 24
 DWORD 2,4
boom_layout15012 DWORD 04F424A43h,2
 QWORD 32
 DWORD 0,4
""" + ''.join(f'PUBLIC boom_trace_method{i}\nboom_trace_method{i} QWORD 0\n' for i in UIDS)

# Test-only alternatives for boundary values unlikely to occur on the local drive.
FIXED = """
.code
PUBLIC GetVolumeInformationW,GetDriveTypeW,GetDiskFreeSpaceExW,GetDiskFreeSpaceW
GetVolumeInformationW PROC
 cmp r8d,261
 jne bad_args
 cmp DWORD PTR [rsp+64],261
 jne bad_args
 mov WORD PTR [rdx],076D8h
 mov WORD PTR [rdx+2],0
 mov DWORD PTR [r9],0F1234567h
 mov r10,QWORD PTR [rsp+40]
 mov DWORD PTR [r10],255
 mov r10,QWORD PTR [rsp+48]
 mov DWORD PTR [r10],080001234h
 mov r10,QWORD PTR [rsp+56]
 ; 260 UTF-16 units plus a terminator exactly at the end.
 xor eax,eax
fill_name:
 mov WORD PTR [r10+rax*2],00394h
 inc eax
 cmp eax,260
 jb fill_name
 mov WORD PTR [r10+520],0
 mov eax,1
 ret
bad_args:
 ud2
GetVolumeInformationW ENDP
GetDriveTypeW PROC
 xor eax,eax
 ret
GetDriveTypeW ENDP
GetDiskFreeSpaceExW PROC
 mov rax,0100000001h
 mov QWORD PTR [rdx],rax
 mov rax,08000000000000001h
 mov QWORD PTR [r8],rax
 mov rax,07FFFFFFFFFFFFFFEh
 mov QWORD PTR [r9],rax
 mov eax,1
 ret
GetDiskFreeSpaceExW ENDP
GetDiskFreeSpaceW PROC
 mov DWORD PTR [rdx],8
 mov DWORD PTR [r8],0F0000001h
 mov DWORD PTR [r9],1234
 mov r10,QWORD PTR [rsp+40]
 mov DWORD PTR [r10],5678
 mov eax,1
 ret
GetDiskFreeSpaceW ENDP
"""


def reference(op, path):
    win = c.WinDLL('kernel32', use_last_error=True)
    query = getattr(win, F.QUERIES[op][1]+'W')
    text = c.c_wchar_p(path)
    if op == 0:
        volume, fs = c.create_unicode_buffer(261), c.create_unicode_buffer(261)
        serial, component, flags = U(), U(), U()
        ok = query(text, volume, 261, c.byref(serial), c.byref(component), c.byref(flags), fs, 261)
        values = (fs.value, volume.value, serial.value, flags.value)
    elif op == 1:
        return 0, query(text)
    else:
        data = (Q*3)() if op == 2 else (U*4)()
        step = c.sizeof(data._type_)
        ok = query(text, *(c.byref(data, i*step) for i in range(len(data))))
        values = tuple(data) if op == 2 else data[1]
    return (0, values) if ok else (c.get_last_error(), None)


def test_calls(path, root, runtime, fixed):
    rt = c.WinDLL(str(runtime))
    api = M.API(path)
    dll, owner = api.dll, api.owner()
    strings = V.Strings(rt, dll)
    heap = Q.in_dll(dll, 'boom_heap_ptr')
    heap.value = strings.heap
    unsafe = (Q*4).in_dll(dll, 'boom_provider_owned_unsafe_pool')
    unsafe[1] = c.addressof(owner)
    pool = (U*16).in_dll(dll, F.POOL)
    roots = (Q*256).in_dll(dll, 'boom_windows_nio_attributes_throwable_roots')
    adapters = [S.fn(dll, name, Q, P, P) for name in ENTRIES]
    create = S.fn(rt, 'boom_object_new', P, P, P, P)
    layouts = [c.addressof(U.in_dll(dll, 'boom_layout'+str(cid))) for cid in (15015, 15012)]
    fixed_values = [('Δ'*260, '盘', 0xf1234567, 0x80001234), 0,
                    (0x100000001, 0x8000000000000001, 0x7ffffffffffffffe), 0xf0000001]

    def read_string(oop):
        units = strings.decode(oop)
        return struct.pack('<'+'H'*len(units), *units).decode('utf-16-le')

    def case(op, label, *, name=root, error=None, wrong=False, invalid=False, nul=True, pending=0):
        data = name.encode('utf-16-le') + (bytes(2) if nul else b'')
        ctx = (Q*4)(23 << 32, 71 | (4 << 32), pending, 0xfedcba9876543210)
        before = list(ctx)
        address = api.alloc(owner, len(data))
        try:
            api.put(owner, address, data)
            if op == 1:
                args = (Q*1)(address)
            else:
                index = int(op != 0) ^ wrong
                obj = create(heap.value, layouts[index], ctx)
                assert obj and list(ctx) == before
                size = (24, 32)[index]
                if index:
                    c.memset(obj, 0xa5, size)
                initial = c.string_at(obj, size)
                args = (Q*2)(address, 1 if invalid else obj)
            original = list(args)
            status, expected = ((error, None) if error is not None else
                                (0, fixed_values[op]) if fixed else reference(op, name))
            result = adapters[op](ctx, args)
            assert ctx[0] == (23 << 32) | status and list(ctx)[1:] == before[1:], (op, label, ctx[0] & 0xffffffff)
            assert list(args) == original and api.bytes(owner, address, len(data)) == data
            if expected is None:
                assert result == 0
                if op != 1:
                    assert c.string_at(obj, size) == initial
            elif op == 1:
                assert result == expected
            elif op == 0:
                fs, volume, serial, flags = struct.unpack('<QQII', c.string_at(obj, 24))
                assert result == 0 and (read_string(fs), read_string(volume), serial, flags) == expected
            elif op == 2:
                current = struct.unpack('<4Q', c.string_at(obj, 32))
                assert not result and current[3] == 0xa5a5a5a5a5a5a5a5
                if fixed:
                    assert current[:3] == expected
                else:
                    # Other writers may change free space between consecutive real queries.
                    assert current[1] == expected[1] > 0 and current[0] <= current[2] <= current[1]
            else:
                assert not result and c.string_at(obj, 24) == initial[:24]
                assert Q.from_address(obj+24).value == expected
            return dict(operation=op, case=label, status=status, checked_result=expected is not None)
        finally:
            api.call(owner, 2, address)

    try:
        results = [case(op, 'controlled' if fixed else 'Win32') for op in range(4)]
        assert all(r['checked_result'] for r in results)
        if not fixed:
            mask = c.WinDLL('kernel32').GetLogicalDrives()
            assert mask
            missing = next(chr(65+i)+':\\' for i in reversed(range(26)) if not mask & (1 << i))
            for op in range(4):
                failure = case(op, 'missing drive', name=missing)
                assert bool(failure['status']) == (op != 1)
                results.extend([failure, case(op, 'unterminated input', nul=False, error=7),
                                case(op, 'existing throwable', pending=31, error=0)])
                if op != 1:
                    results.extend([case(op, 'wrong result class', wrong=True, error=7),
                                    case(op, 'invalid result address', invalid=True, error=7)])
            strings.cell.value = 0
            results.append(case(0, 'unbound string heap', error=20))
            strings.cell.value = strings.heap
            with ThreadPoolExecutor(max_workers=4) as workers:
                parallel = list(workers.map(lambda i: case(i % 4, 'concurrent'), range(12)))
            assert all(r['checked_result'] for r in parallel)
            results.extend(parallel)
        assert not any(roots) and pool[10] == pool[11] == pool[14] == pool[15] == 0
        assert owner.live == owner.active == 0
        return results
    finally:
        unsafe[1] = heap.value = 0
        assert api.close(c.byref(owner)) == 0
        strings.close()


def run(machine, image, output):
    assert os.name == 'nt' and __debug__
    out = output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    proof = A.artifact(machine)
    data = json.loads(A.checked(proof).read_bytes())
    assert data['verified'] and data['complete_COFF_equal']
    unit, = [u for u in data['units'] if u['role'] == 'Windows-NIO-attributes-context']
    assert unit['complete_COFF_equal'] and set(ENTRIES) <= set(unit['exports'])
    out.mkdir(parents=True)
    tool = M.TOOLS
    pins = [proof, unit['object'], unit['assembly'], unit['canonical_object']]
    pins += [A.artifact(p) for p in [__file__, F.__file__, M.__file__, F.KERNEL, M.SDK, tool/'ml64.exe', tool/'link.exe']]
    build = A.artifact(image)
    meta = json.loads(A.checked(build).read_bytes())
    assert meta['verified'] and meta['machine'] == proof
    runtime = A.checked(meta['runtime'])
    lib, = [Path(s.strip('"')) for s in A.checked(meta['link_response']).read_text().splitlines()
            if s.lower().endswith('boom-runtime.lib"')]
    sync = M.SDK.with_name('Synchronization.lib')
    props = ROOT/'native/runtime/java_properties.asm'
    pins.extend([build, meta['runtime'], meta['link_response'], *[A.artifact(p) for p in
                 (lib, sync, props, S.__file__, V.D.__file__, V.__file__)]])
    sources = {'properties': props.read_text('utf8')}
    for name, relative in [('owner', 'kernels/native_memory_owner64.asm.inc'),
                           ('literal', 'kernels/java_string_literals.inc'),
                           ('borrow', 'providers/native_memory_borrowed_span.asm.inc')]:
        path = ROOT/'native'/relative
        pins.append(A.artifact(path))
        sources[name] = 'option casemap:none\n'+path.read_text('utf8')+'\nEND\n'
    objects = []

    def assemble(name, text):
        asm, obj = out/(name+'.asm'), out/(name+'.obj')
        asm.write_text(text, 'utf8', newline='\n')
        S.tool([tool/'ml64.exe', '/nologo', '/c', '/Fo'+str(obj), asm], out/(name+'.log'))
        pins.extend([A.artifact(asm), A.artifact(obj)])
        return obj

    exports = M.EXPORTS + ENTRIES + ['boom_java_string_literal', 'boom_java_platform_properties_pool,DATA',
        'boom_heap_ptr,DATA', 'boom_layout15012,DATA', 'boom_layout15015,DATA', F.POOL+',DATA',
        'boom_provider_owned_unsafe_pool,DATA', 'boom_windows_nio_attributes_throwable_roots,DATA']
    objects = [assemble(k, text) for k, text in sources.items()]
    results = []
    for tag, extra in [('win32', ''), ('fixed', FIXED)]:
        peers = assemble('peers-'+tag, PEERS+extra+'\nEND\n')
        dll = out/(tag+'.dll')
        S.tool([tool/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                '/noimplib', '/noexp', '/out:'+str(dll), A.checked(unit['object']), peers,
                *objects, M.SDK, lib, sync, *['/export:'+n for n in exports]], out/('link-'+tag+'.log'))
        pins.append(A.artifact(dll))
        results.extend(test_calls(dll, out.anchor, runtime, bool(extra)))
    for ref in pins:
        A.checked(ref)
    M.write(out/'verification.json', dict(verified=True, machine=proof, isolated=True, native_results=results,
        real_Win32_queries=4, controlled_queries=4, real_memory_owner_and_spans=True, Java_error_boundary_only=True,
        assembly_heap_and_string=True, inputs=pins, full_game_ready=False))
    print('Windows volume results', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.image, args.output)
