"""Compare the x64 NIO entry with GetVolumePathNameW and decode the actual heap String.

The exception peer records the OS error at the Java constructor boundary.
No account, JVM, filesystem changes to the queried paths or game launch.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import argparse
import ctypes as c
import importlib.util
import json
import os
import struct
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


D = load('wvp_directory', ROOT/'tests/windows_create_directory_native.py')
S = load('wvp_string', ROOT/'tests/process_environment_block_native.py')
F = load('wvp_source', ROOT/'scripts/windows-volume-path-source.py')
A, M = D.A, D.M

# Keep the existing trace and exception peers. String construction, memory
# ownership and Win32 calls use their production implementations.
PEERS = D.PEERS.removesuffix('END\n') + """\
.data
ALIGN 8
PUBLIC boom_trace_method138218
boom_trace_method138218 QWORD 0
PUBLIC boom_java_platform_properties_pool
boom_java_platform_properties_pool QWORD 14 DUP(0)
END
"""


class Strings:
    decode = S.Arena.decode

    def __init__(self, rt, dll):
        self.rt = rt
        self.heap = S.fn(rt, 'boom_heap_create', c.c_void_p, c.c_uint64)(1 << 20)
        assert self.heap
        self.cell = c.c_uint64(self.heap)
        self.layout = c.create_string_buffer(struct.pack('<IIQII', 0x4f424a43, 2, 14, 1, 4))
        self.pool = c.create_string_buffer(80)
        struct.pack_into('<4I', self.pool, 0, 0x4a534c50, 1, 0, 1)
        struct.pack_into('<Q4I', self.pool, 40, c.addressof(self.layout), 0, 12, 8, 13)
        self.prop = (c.c_uint64*14).in_dll(dll, 'boom_java_platform_properties_pool')
        self.prop[0] = (2 << 32) | 0x50524f50
        self.prop[2], self.prop[3] = c.addressof(self.cell), c.addressof(self.pool)
        self.prop[13] = c.cast(dll.boom_java_string_literal, c.c_void_p).value

    def close(self):
        c.memset(c.addressof(self.prop), 0, c.sizeof(self.prop))
        assert S.fn(self.rt, 'boom_heap_destroy', c.c_uint32, c.c_void_p)(self.heap) == 1


def test_calls(dll, folder, runtime):
    strings = Strings(c.WinDLL(str(runtime)), c.WinDLL(str(dll)))
    win = c.WinDLL('kernel32', use_last_error=True)
    query = S.fn(win, 'GetVolumePathNameW', c.c_int, c.c_wchar_p, c.c_wchar_p, c.c_uint32)
    api = M.API(dll)
    owner = api.owner()
    unsafe = (c.c_uint64*4).in_dll(api.dll, 'boom_provider_owned_unsafe_pool')
    unsafe[1] = c.addressof(owner)
    pool = (c.c_uint32*16).in_dll(api.dll, F.POOL)
    roots = (c.c_uint64*256).in_dll(api.dll, 'boom_windows_nio_attributes_throwable_roots')
    native = api.dll.boom_m138218_native
    native.argtypes = [c.c_void_p, c.c_void_p]
    native.restype = c.c_uint64
    opaque = 0x123456789ABCDEF
    results = []

    def reference(path):
        buf = c.create_unicode_buffer(261)
        if query(path, buf, len(buf)):
            return 0, buf.value
        error = c.get_last_error()
        assert error
        return error, None

    def call(label, path, expected=None, *, prefix=b'', termination=True, offset=0, kind=0, pending=0):
        status, text = reference(path) if expected is None else (expected, None)
        data = prefix + path.encode('utf-16-le') + (bytes(2) if termination else b'')
        address = api.alloc(owner, len(data))
        try:
            api.put(owner, address, data)
            context = (c.c_uint64*4)((23 << 32) | kind, 41 | (5 << 32), pending, opaque)
            before = list(context)
            args = (c.c_uint64*1)(address+offset+len(prefix))
            result = native(context, args)
            assert (context[0] & 0xffffffff) == status, (label, status, context[0] & 0xffffffff)
            assert context[0] >> 32 == 23 and list(context)[1:] == before[1:]
            assert args[0] == address+offset+len(prefix)
            assert api.bytes(owner, address, len(data)) == data
            if text is None:
                assert not result, label
            else:
                assert result and text, label
                units = strings.decode(result)
                assert struct.pack('<'+'H'*len(units), *units) == text.encode('utf-16-le'), label
            return dict(case=label, status=status, string_verified=text is not None)
        finally:
            api.call(owner, 2, address)

    path = str(folder)
    try:
        results.append(call('existing folder', path))
        results.append(call('volume root', folder.anchor))
        results.append(call('unicode path', path+'\\目录-Δ-🌲'))
        results.append(call('interior pointer', path, prefix=b'ABCD'))
        assert all(r['string_verified'] for r in results)
        # Only use a local, nonexistent drive. Do not probe network shares.
        mask = win.GetLogicalDrives()
        assert mask
        missing = next(chr(65+i)+':\\' for i in reversed(range(26)) if not mask & (1 << i))
        results.append(call('Windows error', missing))
        assert results[-1]['status'] and not results[-1]['string_verified']
        results.append(call('no NUL within lease', path, 7, termination=False))
        results.append(call('odd address', path, 7, offset=1))
        results.append(call('pending throwable', path, 0, pending=17))
        results.append(call('prior failure', path, 11, kind=11))
        strings.cell.value = 0
        results.append(call('unbound heap', path, 20))
        strings.cell.value = strings.heap
        with ThreadPoolExecutor(max_workers=4) as workers:
            rows = list(workers.map(lambda i: call('concurrent '+str(i), path), range(8)))
        assert all(r['string_verified'] for r in rows)
        results.extend(rows)
        assert not any(roots) and pool[10] == pool[11] == pool[14] == pool[15] == 0
        assert owner.live == owner.active == 0
    finally:
        unsafe[1] = 0
        assert api.close(c.byref(owner)) == 0
        strings.close()
    return results


def run(machine, image, output):
    assert os.name == 'nt' and __debug__
    out = output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    proof = A.artifact(machine)
    data = json.loads(A.checked(proof).read_bytes())
    assert data['verified'] and data['complete_COFF_equal']
    unit, = [u for u in data['units'] if u['role'] == 'Windows-NIO-attributes-context']
    assert unit['complete_COFF_equal'] and 'boom_m138218_native' in unit['exports']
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
                 (lib, sync, props, S.__file__, D.__file__)]])
    sources = {'peers': PEERS, 'properties': props.read_text('utf8')}
    for name, relative in [('owner', 'kernels/native_memory_owner64.asm.inc'),
                           ('literal', 'kernels/java_string_literals.inc'),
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
    exports = M.EXPORTS+['boom_m138218_native', 'boom_provider_owned_unsafe_pool,DATA',
                         'boom_java_string_literal', 'boom_java_platform_properties_pool,DATA',
                         F.POOL+',DATA', 'boom_windows_nio_attributes_throwable_roots,DATA']
    invoke('link', [tool/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:'+str(dll), A.checked(unit['object']), *objects, M.SDK, lib, sync, *['/export:'+n for n in exports]])
    pins.append(A.artifact(dll))
    results = test_calls(dll, out, runtime)
    for ref in pins:
        A.checked(ref)
    M.write(out/'verification.json', dict(verified=True, machine=proof, isolated=True, native_results=results,
        real_GetVolumePathNameW=True, real_memory_owner_and_spans=True, Java_error_boundary_only=True,
        assembly_heap_and_string=True, inputs=pins, full_game_ready=False))
    print('Windows native results', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('image', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.image, args.output)
