"""Exercise the actual load and ABI COFF against isolated Java callback fixtures."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import os
import re
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('jna_dispatch_source', 'scripts/jna-dispatch-source.py')
M = load('jna_dispatch_tools', 'tests/native_memory_owner.py')
IDS = load('jna_ids_provider', 'scripts/jna-init-ids-assembly.py')
A = F.A


def peers(unit, proof, ids=None):
    """Supply Java-only peers. Keep the loader, hash, heap, object and exception code intact."""
    names = set(unit['imports'])
    data = []
    procs = []
    if ids:
        ctor, peer = IDS.validate(ids)
        callback = f"boom_m{ctor['method']}"
        names.remove(callback)
        layouts = {}
        for row in ids['fields']:
            cid = row['class_id']
            layouts[cid] = max(layouts.get(cid, 0), row['offset'] + row['width'])
        for cid, size in layouts.items():
            data.append(f'PUBLIC boom_layout{cid}\nboom_layout{cid} DWORD 04F424A43h,2\n QWORD {size}\n DWORD 0,1\n')
        data.append('PUBLIC failCtor,calledCtor\nfailCtor DWORD 0\ncalledCtor DWORD 0\n')
        procs.append(f"""PUBLIC {callback}
{callback} PROC
 inc calledCtor
 mov eax,calledCtor
 cmp eax,failCtor
 je fail_pointer
 mov rax,[rdx]
 mov r8,[rdx+8]
 mov [rax+{peer['offset']}],r8
 xor eax,eax
 ret
fail_pointer:
 mov DWORD PTR [rcx],16
 mov rax,[rdx]
 mov QWORD PTR [rcx+16],rax
 xor eax,eax
 ret
{callback} ENDP
""")
    for name in sorted(names):
        if re.fullmatch(r'boom_t\d+', name):
            data.append(f'PUBLIC {name}\n{name} DWORD 054595045h,1,1,0\n QWORD 0,0,0\n')
        if re.fullmatch(r'boom_(class\d+|trace_method\d+|s\d+_\d+)', name):
            data.append(f'PUBLIC {name}\n{name} QWORD 0\n')
        if re.fullmatch(r'boom_m\d+', name) and name not in ('boom_m41919', 'boom_m43414', 'boom_m43942'):
            procs.append(f'PUBLIC {name}\n{name} PROC\n ud2\n{name} ENDP\n')
    for row in proof['fields']:
        layout = 'boom_layout' + str(row['class_id'])
        data.append(f"PUBLIC {layout}\n{layout} DWORD 04F424A43h,2\n QWORD {row['width']}\n DWORD 0,1\n")
    for name in ('boom_trace_enter', 'boom_trace_leave', 'boom_jimage_native_map_ready'):
        procs.append(f'PUBLIC {name}\n{name} PROC\n ud2\n{name} ENDP\n')
    return f"""option casemap:none
EXTERN boom_heap_alloc:PROC
.data
ALIGN 8
PUBLIC boom_heap_ptr,boom_runtime_type_map,boom_provider_thread_registry,boom_java_platform_properties_pool
PUBLIC boom_java_class_roots,boom_java_class_pool,boom_provider_jimage_native_map_pool,boom_trace_pool
boom_heap_ptr QWORD 0
boom_runtime_type_map QWORD 0
boom_provider_thread_registry QWORD 0
boom_java_platform_properties_pool QWORD 0
boom_java_class_pool QWORD 0
boom_java_class_roots QWORD 110000 DUP(0)
boom_provider_jimage_native_map_pool QWORD 0
boom_trace_pool QWORD 0
PUBLIC boom_layout4680,boom_layout12049,boom_layout4546,boom_layout4558,boom_layout4744
boom_layout4680 DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,4
boom_layout12049 DWORD 04F424A43h,2
 QWORD 29
 DWORD 2,5
boom_layout4546 DWORD 04F424A43h,2
 QWORD 8
 DWORD 1,1
boom_layout4558 QWORD 0
boom_layout4744 QWORD 0
{''.join(data)}
PUBLIC encodingPeer,fail_string,missClass,ensureCount
encodingPeer QWORD 0
fail_string DWORD 0
missClass DWORD -1
ensureCount DWORD 0
.code
PUBLIC boom_class_ensure32,boom_threads_current,boom_runtime_type,boom_type_assignable,boom_java_class_load
boom_class_ensure32 PROC
 lock inc ensureCount
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_threads_current PROC
 mov rax,rcx
 ret
boom_threads_current ENDP
boom_runtime_type PROC
 mov rax,rcx
 ret
boom_runtime_type ENDP
boom_type_assignable PROC
 lea rax,boom_t4460
 cmp rdx,rax
 setne al
 movzx eax,al
 ret
boom_type_assignable ENDP
boom_java_class_load PROC
 xor eax,eax
 cmp r8d,missClass
 je missing
 lea rdx,boom_java_class_roots
 mov rax,[rdx+r8*8]
missing:
 ret
boom_java_class_load ENDP
PUBLIC boom_m41919,boom_m43414,boom_m43942
boom_m41919 PROC
 mov rax,[rdx]
 mov r8,[rdx+8]
 mov [rax],r8
 ret
boom_m41919 ENDP
boom_m43414 PROC
 mov rax,[rdx]
 mov rax,[rax+16]
 ret
boom_m43414 ENDP
boom_m43942 PROC
 mov rax,encodingPeer
 ret
boom_m43942 ENDP
PUBLIC boom_java_property_copy
boom_java_property_copy PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 cmp fail_string,0
 jne fixture_fail
 mov rsi,r8
 mov DWORD PTR [rsp+32],r9d
 mov rcx,boom_heap_ptr
 lea rdx,[r9*2]
 xor r8d,r8d
 mov r9d,261
 call boom_heap_alloc
 test rax,rax
 jz fixture_fail
 mov rdi,rax
 mov ecx,DWORD PTR [rsp+32]
 rep movsw
 jmp fixture_return
fixture_fail:
 mov DWORD PTR [rbx],3
 xor eax,eax
fixture_return:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
boom_java_property_copy ENDP
{''.join(procs)}
END
"""


def exercise(dll, root, proof, raw, ids=None):
    lib = c.WinDLL(str(dll))
    ptr, dword, qword = c.c_void_p, c.c_uint32, c.c_uint64

    def proc(name, result, *args):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, args
        return fn

    def addr(name):
        return c.addressof(qword.in_dll(lib, name))

    def read(p):
        return qword.from_address(p).value

    create_heap = proc('boom_heap_create', ptr, qword)
    alloc = proc('boom_heap_alloc', ptr, ptr, qword, dword, ptr)
    destroy = proc('boom_heap_destroy', None, ptr)
    native = {uid: proc(f'boom_m{uid}_native', qword, ptr, ptr) for uid in (111941, 111942, 223761, 223762)}
    if ids:
        init = ids['entry']['method']
        native[init] = proc(f'boom_m{init}_native', qword, ptr, ptr)
    module = addr('boom_jna_dispatch_module')
    roots = addr('boom_java_class_roots')
    heap = create_heap(4 << 20)
    assert heap
    qword.in_dll(lib, 'boom_heap_ptr').value = heap
    results = []

    def write(p, value):
        qword.from_address(p).value = value

    def obj(cls, size, refs):
        result = alloc(heap, size, refs, addr(f'boom_layout{cls}'))
        assert result
        return result

    def string(path):
        value = str(path).encode('utf-16le')
        chars = alloc(heap, len(value), 0, 261)
        assert chars
        c.memmove(chars, value, len(value))
        # The old jimage router reads String.value and coder directly.
        # Keep the toCharArray callback's char[] separately at offset 16.
        compact = alloc(heap, len(value), 0, 264)
        assert compact
        c.memmove(compact, value, len(value))
        text = obj(4680, 24, 1)
        write(text, compact)
        c.c_uint8.from_address(text+12).value = 1
        write(text+16, chars)
        return text

    def decode(p):
        assert read(p-8) == 261
        return c.string_at(p, read(p-16)).decode('utf-16le')

    def mirror(cid):
        assert 0 <= cid < 110000
        cell = roots+cid*8
        if not read(cell):
            token = alloc(heap, 8, 0, 264)
            assert token
            write(cell, token)
        return read(cell)

    def instance(path, caller=26943):
        impl = obj(12049, 29, 2)
        write(impl, mirror(caller))
        write(impl+8, path)
        return impl

    def invoke(uid, *args, pending=0):
        ctx = (qword * 4)(pending, 0, 0, 0)
        result = native[uid](ctx, (qword * len(args))(*args))
        return result, list(ctx)

    def call(label, uid, *args, kind=0, pending=0):
        result, ctx = invoke(uid, *args, pending=pending)
        assert ctx == [kind, 0, 0, 0] and (not kind or not result), (label, result, ctx)
        results.append(label)
        return result

    def cold():
        assert not any(c.string_at(module, 48)), c.string_at(module, 48).hex()

    def reject(label, name, *, kind=20, caller=26943, different=False, builtin=0):
        arg = string(name)
        item = instance(string(name) if different else arg, caller)
        c.c_uint8.from_address(item+28).value = builtin
        call(label, 111941, item, arg, 0, 1, kind=kind)
        assert not read(item+16) and not dword.from_address(item+24).value
        cold()

    src = None
    try:
        thread = mirror(4708)
        write(addr('boom_provider_thread_registry'), thread)
        for row in proof['mirrors']:
            mirror(row['class_id'])
            if row['primitive'] is not None:
                write(addr(f"boom_s{row['class_id']}_{row['static_field']}"), mirror(row['primitive']))
        write(addr('encodingPeer'), string('UTF-8'))
        directory = root/'jna--123'
        directory.mkdir()
        path = directory/'jna01234567890123456789.dll'
        src = string(path)
        cold()
        if ids:
            call('init before load', init, kind=20)
        call('version before load', 223762, kind=20)
        call('sizeof before load', 223761, 0, kind=20)
        call('prior error', 111941, 0, 0, 0, 1, pending=7, kind=7)
        reject('missing file', path)
        path.write_bytes(raw[:-1])
        reject('short file', path)
        path.write_bytes(raw[:-1]+bytes([raw[-1] ^ 1]))
        reject('last byte changed', path)
        path.write_bytes(raw)
        reject('different Java caller', path, caller=4591)
        reject('different name reference', path, different=True)
        reject('mismatched builtin flag', path, builtin=1)
        reject('embedded NUL', str(path)+'\0extra')
        other = directory/'other.dll'
        other.write_bytes(raw)
        reject('foreign basename', other)
        reject('relative traversal', str(directory)+'\\..\\'+directory.name+'\\'+path.name)
        reject('outside registered temp', root/'jna0.dll')
        write(addr('boom_provider_thread_registry'), 0)
        reject('unattached thread', path)
        write(addr('boom_provider_thread_registry'), thread)
        last = proof['mirrors'][-1]
        dword.in_dll(lib, 'missClass').value = last['class_id']
        reject('missing final mirror', path)
        dword.in_dll(lib, 'missClass').value = 0xffffffff
        cell = addr(f"boom_s{last['class_id']}_{last['static_field']}")
        write(cell, mirror(4591))
        reject('wrong primitive mirror', path)
        write(cell, mirror(last['primitive']))
        dword.in_dll(lib, 'fail_string').value = 1
        reject('failed property callback', path, kind=3)
        dword.in_dll(lib, 'fail_string').value = 0
        path.write_bytes(raw)
        libobj = instance(src)
        count = dword.in_dll(lib, 'ensureCount')
        start = count.value
        assert call('bound dispatch', 111941, libobj, src, 0, 1) == 1
        assert count.value-start == 21
        assert read(libobj+16) == module and dword.from_address(libobj+24).value == 0x10004
        assert read(module) == (0x10004 << 32) + 2 and read(module+8) and read(module+40) == 5
        for i, name in enumerate(('jna_core_classes', 'jna_core_methods', 'jna_core_fields')):
            assert read(module+16+i*8) == addr(name)
        try:
            with path.open('r+b'):
                raise AssertionError('file pin did not deny writes')
        except PermissionError:
            pass
        call('duplicate handle', 111941, libobj, src, 0, 1, kind=20)
        call('second module', 111941, instance(src), src, 0, 1, kind=20)
        call('different path unload', 111942, string(other), 0, module, kind=20)
        call('unknown handle unload', 111942, src, 0, module+8, kind=20)
        assert decode(call('version', 223762)) == proof['release']['version']
        for number, size in enumerate(proof['release']['sizes']):
            assert call('sizeof '+str(number), 223761, number) == size
        for index in (-2147483648, -1, 6, 2147483647):
            result, ctx = invoke(223761, index)
            assert not result and ctx[0] == 16 and ctx[2] and read(ctx[2]-8) == addr('boom_layout4546'), ctx
            assert decode(read(ctx[2])) == 'Invalid sizeof type ' + str(index)
            results.append('invalid size '+str(index))
        if ids:
            cells = [addr(f"boom_s{r['class_id']}_{r['index']}") for r in ids['pointers']]
            sizes = [addr(f"boom_s{r['class_id']}_{r['index']}") for r in ids['sizes']]
            mirrors = [mirror(r['class_id']) for r in ids['classes']]
            assert all(mirrors) and len(set(cells)) == 13
            called = dword.in_dll(lib, 'calledCtor')
            fail = dword.in_dll(lib, 'failCtor')
            ready = dword.from_address(module+44)
            call('prior init error', init, pending=7, kind=7)
            for i, size in enumerate(proof['release']['sizes']):
                call('missing ABI size '+str(i), init, kind=20)
                dword.from_address(sizes[i]).value = size
            dword.in_dll(lib, 'missClass').value = ids['classes'][-1]['class_id']
            call('missing FFITypes', init, kind=20)
            dword.in_dll(lib, 'missClass').value = 0xffffffff
            write(cells[-1], mirrors[-1])
            call('occupied destination', init, kind=20)
            assert read(cells[-1]) == mirrors[-1] and called.value == ready.value == 0
            write(cells[-1], 0)
            for i in (1, 7, 13):
                called.value = 0
                fail.value = i
                result, ctx = invoke(init)
                assert not result and ctx[0] == 16 and ctx[2] and called.value == i, ctx
                assert read(ctx[2]-8) == addr('boom_layout' + str(ids['classes'][0]['class_id']))
                assert not ready.value and not any(map(read, cells)) and read(module) == (0x10004 << 32) + 2
                results.append('rollback constructor failure '+str(i))
            called.value = fail.value = 0
            with ThreadPoolExecutor(max_workers=8) as pool:
                runs = list(pool.map(lambda _: invoke(init), range(8)))
            assert runs.count((0, [0, 0, 0, 0])) == 1 and runs.count((0, [20, 0, 0, 0])) == 7, runs
            assert ready.value == 1 and called.value == 13
            results.append('concurrent initIDs')
            objects = list(map(read, cells))
            assert all(objects) and len(set(objects)) == 13
            _, peer = IDS.validate(ids)
            for p, t in zip(objects, ids['types'], strict=True):
                descriptor = read(p + peer['offset'])
                assert descriptor == addr('jna_id_ffi_types') + 24 * t['storage']
                assert read(descriptor) == t['size'] and read(descriptor+8) == t['alignment'] + (t['kind'] << 16)
                assert read(descriptor+16) == 0
                results.append('ffi_type_' + t['name'])
            call('repeat initIDs', init, kind=20)
            assert list(map(read, cells)) == objects and ready.value == 1 and called.value == 13
        call('unload', 111942, string(path), 0, module)
        cold()
        if ids:
            call('init after unload', init, kind=20)
        call('after unload', 223761, 3, kind=20)
        items = [instance(src) for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            runs = list(pool.map(lambda v: invoke(111941, v, src, 0, 1), items))
        assert runs.count((1, [0, 0, 0, 0])) == 1 and runs.count((0, [20, 0, 0, 0])) == 7, runs
        assert sum(read(v+16) == module for v in items) == 1
        results.append('concurrent registration')
        call('final unload', 111942, src, 0, module)
        cold()
        with path.open('r+b'):
            pass
        assert path.read_bytes() == raw
    finally:
        if src and dword.from_address(module).value == 2:
            dword.in_dll(lib, 'fail_string').value = 0
            invoke(111942, src, 0, module)
        destroy(heap)
    return results


def run(machine, output):
    assert __debug__
    out = output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    ref = A.artifact(machine)
    data = json.loads(A.checked(ref).read_bytes())
    native = json.loads(A.checked(data['native_Source']).read_bytes())
    selection = json.loads(A.checked(data['selection_source']).read_bytes())
    unit, = [u for u in data['units'] if u['role'] == 'JNA-Context32-shared-library']
    assert data['verified'] and unit['complete_COFF_equal'] and selection['native_Source'] == data['native_Source']
    ids = native if 'entry' in native else None
    extra = []
    if ids:
        native = json.loads(A.checked(ids['prior']).read_bytes())
        carrier = json.loads(A.checked(native['inputs'][0]).read_bytes())
        prior = F.project(A.checked(carrier['assembly']).read_text('utf8'), native)
        expected = IDS.project(prior, ids)
        extra.extend([ids['prior'], native['inputs'][0], carrier['assembly'], A.artifact(IDS.KERNEL)])
    else:
        expected = F.project(A.checked(unit['original_assembly']).read_text('utf8'), native)
    assert A.checked(unit['assembly']).read_text('utf8') == expected
    jar, = {r['path']: r for r in native['inputs'] if r['digest']['sha256'] == F.JAR_SHA}.values()
    with zipfile.ZipFile(A.checked(jar)) as archive:
        payload = archive.read(F.PAYLOAD)
    out.mkdir(parents=True)
    libs = [M.SDK, *(M.SDK.with_name(n+'.lib') for n in ('synchronization', 'ws2_32', 'bcrypt'))]
    pins = [ref, data['native_Source'], data['selection_source'], jar, A.artifact(IDS.__file__), *extra]
    for key in ('object', 'assembly', 'original_assembly', 'canonical_object', 'canonical_assembly'):
        A.checked(unit[key])
        pins.append(unit[key])
    pins.extend(A.artifact(p) for p in (__file__, M.__file__, F.__file__, *F.KERNELS,
                                        M.TOOLS/'ml64.exe', M.TOOLS/'link.exe', *libs))

    def invoke(name, args):
        log = out/(name + '.log')
        with log.open('xb') as stream:
            result = subprocess.run([str(v) for v in args], cwd=out, stdout=stream, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert not result.returncode, log
        pins.append(A.artifact(log))

    fixture = out/'fixture.asm'
    fixture.write_text(peers(unit, native, ids), encoding='utf8', newline='\n')
    objects = []
    modules = ['heap', 'objects', 'exceptions']
    for path in [fixture, *(ROOT/'native/runtime'/(m + '.asm') for m in modules)]:
        obj = out/(path.stem + '.obj')
        invoke(path.stem, [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), path])
        objects.append(obj)
        pins.extend((A.artifact(path), A.artifact(obj)))
    dll = out/'dispatch-test.dll'
    exports = ['boom_heap_create', 'boom_heap_alloc', 'boom_heap_destroy',
               *(f'boom_m{uid}_native' for uid in (111941, 111942, 223761, 223762))]
    exports.extend(n + ',DATA' for n in ['boom_heap_ptr', 'fail_string', 'missClass',
                   'boom_layout12049', 'boom_layout4680', 'boom_layout4546', 'boom_java_class_roots',
                   'boom_provider_thread_registry', 'boom_jna_dispatch_module', 'encodingPeer', 'ensureCount',
                   'jna_core_classes', 'jna_core_methods', 'jna_core_fields',
                   *(f"boom_s{r['class_id']}_{r['static_field']}" for r in native['mirrors'] if r['primitive'] is not None)])
    if ids:
        exports.append(f"boom_m{ids['entry']['method']}_native")
        exports.extend(name + ',DATA' for name in ('calledCtor', 'failCtor', 'jna_id_ffi_types',
                       'boom_layout' + str(ids['classes'][0]['class_id'])))
        exports.extend(f"boom_s{r['class_id']}_{r['index']},DATA" for r in ids['sizes'] + ids['pointers'])
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:' + str(dll), A.checked(unit['object']), *objects,
                    *libs, *['/export:' + n for n in exports]])
    pins.append(A.artifact(dll))
    with tempfile.TemporaryDirectory(dir=out) as directory:
        previous = {key: os.environ.get(key) for key in ('TMP', 'TEMP')}
        try:
            os.environ.update(TMP=directory, TEMP=directory)
            buf = c.create_unicode_buffer(32768)
            assert c.WinDLL('kernel32').GetTempPathW(len(buf), buf) and Path(buf.value) == Path(directory)
            results = exercise(dll, Path(directory), native, payload, ids)
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, machine=ref,
            real_assembly_heap=True, real_Win32_file_pin=True, original_COFF=True, external_DLL_invoked=False,
            fixture_Java_callbacks=True, fixture_registry=True, inputs=pins, full_game_ready=False))
    print('Native cases', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
