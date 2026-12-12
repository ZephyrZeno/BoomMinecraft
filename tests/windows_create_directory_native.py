"""Run the paired Win64 native entry against an isolated test directory.

The fixture observes the error at the boundary to the Java exception helper.
It does not exercise the Java constructor or establish game startup.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import argparse
import ctypes as c
import importlib.util
import json
import os
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('wcd_test_artifacts', ROOT/'scripts/original-source-delta.py')
M = load('wcd_test_memory', ROOT/'tests/native_memory_owner.py')
F = load('wcd_test_contract', ROOT/'scripts/windows-create-directory-source.py')

# The real native entry loads its own WFAT pool. No Java frames are invoked.
# An unexpected call into the Java adapter helpers terminates the fixture.
PEERS = """option casemap:none
.data
ALIGN 8
PUBLIC boom_provider_owned_unsafe_pool
boom_provider_owned_unsafe_pool DWORD 04E574F55h,1
 QWORD 0
 DWORD 1,32
 QWORD 0
PUBLIC boom_class15008
PUBLIC boom_trace_method138176
PUBLIC boom_trace_pool
boom_class15008 BYTE 0
boom_trace_method138176 BYTE 0
boom_trace_pool BYTE 0
.code
PUBLIC boom_class_ensure32
PUBLIC boom_trace_enter
PUBLIC boom_trace_leave
boom_class_ensure32 PROC
 ud2
boom_class_ensure32 ENDP
boom_trace_enter PROC
 ud2
boom_trace_enter ENDP
boom_trace_leave PROC
 ud2
boom_trace_leave ENDP
PUBLIC boom_windows_nio_throw_error
boom_windows_nio_throw_error PROC
 ; Record the exact Win32 error and require an empty exception root.
 test r8,r8
 jz wcd_test_unexpected
 cmp QWORD PTR [r8],0
 jne wcd_test_unexpected
 mov DWORD PTR [rcx],edx
 ret
wcd_test_unexpected:
 ud2
boom_windows_nio_throw_error ENDP
END
"""


def test_calls(dll, folder):
    api = M.API(dll)
    owner = api.owner()
    unsafe = (c.c_uint64*4).in_dll(api.dll, 'boom_provider_owned_unsafe_pool')
    unsafe[1] = c.addressof(owner)
    pool = (c.c_uint32*16).in_dll(api.dll, F.POOL)
    roots = (c.c_uint64*256).in_dll(api.dll, 'boom_windows_nio_attributes_throwable_roots')
    native = api.dll.boom_m138176_native
    native.argtypes = [c.c_void_p, c.c_void_p]
    native.restype = c.c_uint64
    opaque = 0x123456789ABCDEF
    results = []

    def call(label, path, expected, *, descriptor=0, termination=True, offset=0, kind=0, pending=0):
        assert path.parent == folder or path.parent.parent == folder
        data = str(path).encode('utf-16-le') + (bytes(2) if termination else b'')
        address = api.alloc(owner, len(data))
        try:
            api.put(owner, address, data)
            context = (c.c_uint64*4)((23 << 32) | kind, 41 | (5 << 32), pending, opaque)
            before = list(context)
            args = (c.c_uint64*2)(address+offset, descriptor)
            result = native(context, args)
            status = context[0] & 0xffffffff
            assert result == 0 and (expected is None or status == expected), (label, result, status)
            assert context[0] >> 32 == 23 and list(context)[1:] == before[1:]
            assert list(args) == [address+offset, descriptor]
            assert api.bytes(owner, address, len(data)) == data
            return dict(case=label, status=status)
        finally:
            api.call(owner, 2, address)

    made = folder/'目录-Δ'
    invalid = folder/'not-created'
    race = folder/'same-directory'
    try:
        results.append(call('unicode', made, 0))
        assert made.is_dir()
        results.append(call('already exists', made, 183))
        results.append(call('missing parent', invalid/'child', 3))
        results.append(call('no terminator within lease', invalid, 7, termination=False))
        results.append(call('odd address', invalid, 7, offset=1))
        results.append(call('nondefault descriptor', invalid, 20, descriptor=1))
        results.append(call('pending throwable', invalid, 0, pending=17))
        results.append(call('existing context error', invalid, 11, kind=11))
        assert not invalid.exists()
        with ThreadPoolExecutor(max_workers=4) as workers:
            rows = list(workers.map(lambda i: call('same path '+str(i), race, None), range(8)))
        assert sorted(row['status'] for row in rows) == [0]+[183]*7 and race.is_dir()
        results.extend(rows)
        assert not any(roots) and pool[10] == pool[11] == pool[14] == pool[15] == 0
        assert owner.live == owner.active == 0
    finally:
        unsafe[1] = 0
        assert api.close(c.byref(owner)) == 0
        for created in (made, race):
            if created.is_dir() and created.resolve().parent == folder:
                created.rmdir()
    return results


def run(machine, output):
    assert os.name == 'nt' and __debug__
    out = output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    proof = A.artifact(machine)
    data = json.loads(A.checked(proof).read_bytes())
    assert data['verified'] and data['complete_COFF_equal']
    unit, = [u for u in data['units'] if u['role'] == 'Windows-NIO-attributes-context']
    assert unit['complete_COFF_equal'] and 'boom_m138176_native' in unit['exports']
    out.mkdir(parents=True)
    tool = M.TOOLS
    pins = [proof, unit['object'], unit['assembly'], unit['canonical_object']]
    pins += [A.artifact(p) for p in [__file__, F.__file__, M.__file__, F.KERNEL, M.SDK, tool/'ml64.exe', tool/'link.exe']]
    sources = {'peers': PEERS}
    for name, relative in [('owner', 'kernels/native_memory_owner64.asm.inc'),
                           ('borrow', 'providers/native_memory_borrowed_span.asm.inc')]:
        path = ROOT/'native'/relative
        pins.append(A.artifact(path))
        sources[name] = 'option casemap:none\n'+path.read_text('utf8')+'\nEND\n'
    objects = []

    def invoke(stage, args):
        log = out/(stage+'.log')
        with log.open('xb') as stream:
            result = subprocess.run([str(v) for v in args], cwd=out, stdout=stream, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert not result.returncode, log
        pins.append(A.artifact(log))

    for name, text in sources.items():
        path, obj = out/(name+'.asm'), out/(name+'.obj')
        path.write_text(text, 'utf8', newline='\n')
        invoke(name, [tool/'ml64.exe', '/nologo', '/c', '/Fo'+str(obj), path])
        objects.append(obj)
        pins.extend((A.artifact(path), A.artifact(obj)))
    dll = out/'native-test.dll'
    exports = M.EXPORTS+['boom_m138176_native', 'boom_provider_owned_unsafe_pool,DATA',
                         F.POOL+',DATA', 'boom_windows_nio_attributes_throwable_roots,DATA']
    invoke('link', [tool/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:'+str(dll), A.checked(unit['object']), *objects, M.SDK, *['/export:'+n for n in exports]])
    pins.append(A.artifact(dll))
    results = test_calls(dll, out)
    for ref in pins:
        A.checked(ref)
    M.write(out/'verification.json', dict(verified=True, machine=proof, isolated=True, native_results=results,
        real_CreateDirectoryW=True, real_memory_owner_and_spans=True, Java_error_boundary_only=True,
        default_security_only=True, inputs=pins, full_game_ready=False))
    print('Windows native results', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
