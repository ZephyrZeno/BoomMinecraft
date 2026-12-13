"""Test both linked assembly file providers with a real heap, FD registry and Win32 I/O."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('file_output_source', 'scripts/file-output-regular-source.py')
M = load('file_output_tools', 'tests/native_memory_owner.py')
A = F.A


# The fixture uses the pinned Java 21 layout aliases and checks the real COFF
# entries. Java String and exception constructors are isolated callback peers.
ERRORS = (4321, 4338, 4552, 4588, 4592)


def peers(units):
    names = set().union(*(u['imports'] for u in units))
    data = [f'PUBLIC {n}\n{n} QWORD 0\n' for n in sorted(names)
            if n.startswith(('boom_trace_method', 'boom_class4', 'boom_s4316_'))]
    rows = []
    for idx, cls in enumerate(ERRORS):
        data.append(f"""PUBLIC boom_layout{cls}
boom_layout{cls} DWORD 04F424A43h,2
 QWORD 16
 DWORD 2,2
type{cls} DWORD 054595045h,1,1,0
 QWORD OFFSET boom_t4737,OFFSET parents
 DWORD 1,0
""")
        rows.append(f""" QWORD OFFSET boom_layout{cls},OFFSET type{cls}
 DWORD {idx},0
 QWORD 16
 DWORD 2,0
""")
    callbacks = []
    for ident in (39445, 39577, 41936, 41937, 42370, 42371, 42400):
        reason = ' mov r8,[rdx+16]\n mov [rax+8],r8\n' if ident == 39445 else ''
        callbacks.append(f"""PUBLIC boom_m{ident}
boom_m{ident} PROC
 mov rax,[rdx]
 mov r8,[rdx+8]
 mov [rax],r8
{reason} ret
boom_m{ident} ENDP
""")
    for name in ('boom_trace_enter', 'boom_trace_leave', 'boom_java_string_literal', 'boom_field_map26545',
                 'boom_mirror_load', 'boom_mirror_typeid', 'boom_runtime_lookup_indexed'):
        callbacks.append(f'PUBLIC {name}\n{name} PROC\n ud2\n{name} ENDP\n')
    return f"""option casemap:none
EXTERN boom_heap_alloc:PROC
.data
ALIGN 8
PUBLIC boom_heap_ptr,boom_trace_pool,boom_java_properties_string_pool,boom_random_access_file_init_ids_pool
boom_heap_ptr QWORD 0
boom_trace_pool QWORD 0
boom_java_properties_string_pool QWORD 0
boom_random_access_file_init_ids_pool QWORD 0
PUBLIC boom_layout4316,boom_layout4319,boom_layout4322,boom_layout4680
boom_layout4316 DWORD 04F424A43h,2
 QWORD 40
 DWORD 3,7
boom_layout4319 DWORD 04F424A43h,2
 QWORD 8
 DWORD 1,1
boom_layout4322 DWORD 04F424A43h,2
 QWORD 8
 DWORD 1,1
boom_layout4680 DWORD 04F424A43h,2
 QWORD 16
 DWORD 1,2
PUBLIC boom_provider_file_bootstrap_pool
boom_provider_file_bootstrap_pool DWORD 04F49464Eh,1
 QWORD OFFSET inputFields,OFFSET outputFields,OFFSET fdFields
inputFields DWORD 05346504Ch,1
 QWORD OFFSET inputMap,OFFSET inputMap,0
inputMap DWORD 053465442h,1
 QWORD OFFSET boom_layout4319
 DWORD 0,8
 QWORD 0
outputFields DWORD 05346504Ch,1
 QWORD OFFSET outputMap,OFFSET outputMap,0
outputMap DWORD 053465442h,1
 QWORD OFFSET boom_layout4322
 DWORD 0,8
 QWORD 0
fdFields DWORD 04644504Ch,1
 QWORD OFFSET fdMap,OFFSET fdMap,0
fdMap DWORD 046445442h,1
 QWORD OFFSET boom_layout4316
 DWORD 32,4,24,8,37,1
PUBLIC boom_t4737,boom_runtime_type_map
boom_t4737 DWORD 054595045h,1,1,0
 QWORD 0,0,0
parents QWORD OFFSET boom_t4737
{''.join(data)}
errorRows LABEL QWORD
{''.join(rows)}
boom_runtime_type_map DWORD 052545950h,1,{len(rows)},{len(rows)}
 QWORD OFFSET errorRows,0
PUBLIC fail_string,fail_chars
fail_string DWORD 0
fail_chars DWORD 0
.code
PUBLIC boom_class_ensure32,boom_m43339,boom_m43414
boom_class_ensure32 PROC
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_m43339 PROC
 mov rax,[rdx]
 mov eax,[rax+8]
 ret
boom_m43339 ENDP
boom_m43414 PROC
 cmp fail_chars,0
 jne fail_path_callback
 mov rax,[rdx]
 mov rax,[rax]
 ret
fail_path_callback:
 mov DWORD PTR [rcx],3
 xor eax,eax
 ret
boom_m43414 ENDP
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
{''.join(callbacks)}
END
"""


def exercise(dll, root):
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
    entries = {uid: proc(f'boom_m{uid}_native', ptr, ptr, ptr)
               for uid in (39451, 39453, 39455, 39399, 39418)}
    drain = proc('boom_random_access_file_io_drain', dword)
    heap = create_heap(16 << 20)
    assert heap
    qword.in_dll(lib, 'boom_heap_ptr').value = heap
    results = []
    handles = qword.in_dll(lib, 'boom_file_input_live_handles')
    buffers = qword.in_dll(lib, 'boom_file_input_owned_buffers')
    roots, slots = addr('boom_file_input_owner_roots'), addr('boom_file_input_owners')
    invalid_handle = (1 << 64) - 1

    def obj(cls, size, refs):
        value = alloc(heap, size, refs, addr(f'boom_layout{cls}'))
        assert value
        return value

    def array(raw, tag=264):
        result = alloc(heap, len(raw), 0, tag)
        assert result
        c.memmove(result, raw, len(raw))
        return result

    def path_arg(path):
        raw = str(path).encode('utf-16le')
        result = obj(4680, 16, 1)
        qword.from_address(result).value = array(raw, 261)
        qword.from_address(result + 8).value = len(raw) // 2
        return result

    def stream(fd=None, cls=4322):
        if fd is None:
            fd = obj(4316, 40, 3)
            qword.from_address(fd + 24).value = invalid_handle
            dword.from_address(fd + 32).value = 0xffffffff
        result = obj(cls, 8, 1)
        qword.from_address(result).value = fd
        return result, fd

    def call(label, uid, *args, kind=0, error=None, pending=0):
        ctx = (qword * 4)(pending, 0, 0, 0)
        result = entries[uid](ctx, (qword * len(args))(*args))
        assert not result, (label, result)
        if error is None:
            assert list(ctx) == [kind, 0, 0, 0], (label, list(ctx))
        else:
            assert ctx[0] == 16 and ctx[2] and not ctx[1] and not ctx[3], (label, list(ctx))
            assert read(ctx[2] - 8) == addr(f'boom_layout{error}'), label
        results.append([label, uid, ctx[0], error])
        return ctx[2]

    def clean():
        assert handles.value == buffers.value == 0
        assert not any(c.string_at(roots, 4096 * 8))
        assert not any(c.string_at(slots, 4096 * 32))
        assert not read(addr('boom_file_output_standard_counters') + 32)
        assert not dword.from_address(addr('boom_provider_random_access_file_pool') + 20).value

    def until(test):
        deadline = time.monotonic() + 5
        while not test():
            assert time.monotonic() < deadline
            time.sleep(0.001)

    try:
        p = root / '测试-🧱.tmp'
        p.write_bytes(b'preserve on failure')
        path = path_arg(p)
        out, fd = stream()
        clean()
        call('pending', 39451, out, path, 0, pending=13, kind=13)
        call('bad mode', 39451, out, path, 2, kind=7)
        call('null path', 39451, out, 0, 0, kind=4)
        call('embedded NUL', 39451, out, path_arg(str(p) + '\0suffix'), 0, error=4321)
        bad = path_arg(root / 'nonexistent' / 'x')
        ex = call('missing parent', 39451, out, bad, 0, error=4321)
        assert read(ex) == bad and read(ex + 8)
        call('directory', 39451, out, path_arg(root), 0, error=4321)
        for flag, name in (('fail_string', 'reason'), ('fail_chars', 'path')):
            dword.in_dll(lib, flag).value = 1
            call(name + ' callback failure', 39451, out, bad, 0, kind=3)
            dword.in_dll(lib, flag).value = 0
            clean()
        for name in ('boom_s4316_8', 'boom_s4316_9'):
            qword.in_dll(lib, name).value = fd
            call('protect ' + name, 39451, out, path, 0, kind=20)
            qword.in_dll(lib, name).value = 0
        assert p.read_bytes() == b'preserve on failure'
        call('truncate', 39451, out, path, 0)
        assert p.read_bytes() == b'' and handles.value == 1 and not buffers.value
        assert read(roots) == fd and read(slots + 8) == read(fd + 24) != invalid_handle
        assert not c.c_byte.from_address(fd + 37).value
        call('low byte', 39453, out, 0x1234, 0)
        call('duplicate open', 39451, out, path, 0, kind=20)
        call('mismatched append', 39453, out, 42, 1, kind=20)
        raw = bytes(range(256)) * 48
        data = array(raw)
        call('null array', 39455, out, 0, 0, 0, 0, error=4588)
        call('negative start', 39455, out, data, -1, 0, 0, error=4552)
        call('negative count', 39455, out, data, 0, -1, 0, error=4552)
        call('past end', 39455, out, data, len(raw), 1, 0, error=4552)
        call('multi-page slice', 39455, out, data, 13, len(raw)-18, 0)
        expected = b'4' + raw[13:-5]
        assert p.read_bytes() == expected
        foreign, forged = stream()
        qword.from_address(forged + 24).value = read(fd + 24)
        call('cannot borrow copied handle', 39453, foreign, 42, 0, kind=20)
        call('cannot close copied handle', 39399, forged, kind=20)
        call('cannot open on copied handle', 39451, foreign, path, 0, kind=20)
        assert p.read_bytes() == expected and handles.value == 1
        call('explicit close', 39399, fd)
        call('second close', 39399, fd)
        assert read(fd + 24) == invalid_handle
        call('write after close', 39453, out, 1, 0, error=4338)
        call('zero length after close', 39455, out, data, len(raw), 0, 0)
        clean()

        first, one = stream()
        second, two = stream()
        call('append 1', 39451, first, path, 1)
        call('append 2', 39451, second, path, 1)
        assert c.c_byte.from_address(one + 37).value == 1
        call('append first', 39455, first, data, 7, 3, 1)
        call('append second', 39453, second, 0x142, 1)
        call('append first again', 39453, first, 0x43, 1)
        call('close second', 39399, two)
        expected += raw[7:10] + b'BC'
        assert p.read_bytes() == expected
        with ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(call, f'concurrent {i}', 39453, first, i, 1) for i in range(32)]
            for job in jobs:
                job.result(timeout=5)
        actual = p.read_bytes()
        assert actual.startswith(expected) and sorted(actual[len(expected):]) == list(range(32))
        # Hold the same IO lock to observe a real outstanding borrow while
        # close claims state 2. The writer must release before CloseHandle.
        kernel = c.WinDLL('kernel32')
        waits = qword.in_dll(lib, 'boom_file_input_close_waits')
        before = waits.value
        with ThreadPoolExecutor(max_workers=2) as pool:
            kernel.AcquireSRWLockExclusive(ptr(slots + 16))
            try:
                writing = pool.submit(call, 'borrow before close', 39453, first, 90, 1)
                until(lambda: dword.from_address(slots + 4).value == 1)
                closing = pool.submit(call, 'close waits', 39399, one)
                until(lambda: waits.value > before)
                assert not closing.done() and read(one + 24) == invalid_handle
            finally:
                kernel.ReleaseSRWLockExclusive(ptr(slots + 16))
            writing.result(timeout=5)
            closing.result(timeout=5)
        assert p.read_bytes() == actual + b'Z'
        clean()
        source, fd = stream(cls=4319)
        call('read-only descriptor', 39418, source, path)
        target, _ = stream(fd)
        call('read-only write error', 39453, target, 0, 0, error=4338)
        call('close read-only', 39399, fd)
        assert p.read_bytes() == actual + b'Z'
        clean()
        fresh, fd = stream()
        new_path = root / 'new.bin'
        call('append creates', 39451, fresh, path_arg(new_path), 1)
        call('write fresh', 39453, fresh, 65, 1)
        assert drain() == 0 and read(fd + 24) == invalid_handle
        assert new_path.read_bytes() == b'A'
        clean()
    finally:
        destroy(heap)
    return sorted(results)


def run(machine, output):
    assert __debug__
    out = output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    ref = A.artifact(machine)
    data = json.loads(A.checked(ref).read_bytes())
    native = json.loads(A.checked(data['native_Source']).read_bytes())
    selection = json.loads(A.checked(data['selection_source']).read_bytes())
    std, shared, _ = data['units']
    assert data['verified'] and native['native']['method'] == 39451
    assert std['role'] == 'FOS-Context32-shared-provider' and shared['role'] == 'RAF-Context32-shared-provider'
    assert selection['native_Source'] == data['native_Source']
    assert A.checked(std['assembly']).read_text('utf8') == F.project_output(
        A.checked(std['original_assembly']).read_text('utf8'), native)
    assert A.checked(shared['assembly']).read_text('utf8') == F.project_shared(
        A.checked(shared['original_assembly']).read_text('utf8'))
    out.mkdir(parents=True)
    sync = M.SDK.with_name('synchronization.lib')
    pins = [ref, data['native_Source'], data['selection_source']]
    for unit in (std, shared):
        # The paired assembler compares all non-debug sections, symbols and
        # relocations. The debug streams name the two distinct source files.
        assert unit['complete_COFF_equal'] and unit['canonical_assembly']['digest'] == unit['assembly']['digest']
        for key in ('object', 'assembly', 'original_assembly', 'canonical_object', 'canonical_assembly'):
            A.checked(unit[key])
            pins.append(unit[key])
    pins.extend(A.artifact(p) for p in (__file__, M.__file__, F.__file__, F.REGULAR, F.DISPATCH,
                                        M.TOOLS/'ml64.exe', M.TOOLS/'link.exe', M.SDK, sync))

    def invoke(name, args):
        log = out/(name + '.log')
        with log.open('xb') as stream:
            result = subprocess.run([str(v) for v in args], cwd=out, stdout=stream, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert not result.returncode, log
        pins.append(A.artifact(log))

    fixture = out/'fixture.asm'
    fixture.write_text(peers([std, shared]), encoding='utf8', newline='\n')
    objects = []
    modules = ['heap', 'objects', 'file_streams', 'exceptions', 'runtime_types', 'types']
    for path in [fixture, *(ROOT/'native/runtime'/(m + '.asm') for m in modules)]:
        obj = out/(path.stem + '.obj')
        invoke(path.stem, [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), path])
        objects.append(obj)
        pins.extend((A.artifact(path), A.artifact(obj)))
    dll = out/'file-output.dll'
    exports = ['boom_heap_create', 'boom_heap_alloc', 'boom_heap_destroy', 'boom_random_access_file_io_drain',
               *(f'boom_m{uid}_native' for uid in (39451, 39453, 39455, 39399, 39418))]
    exports.extend(n + ',DATA' for n in ['boom_heap_ptr', 'fail_string', 'fail_chars', 'boom_s4316_8', 'boom_s4316_9',
                   'boom_file_input_live_handles', 'boom_file_input_owned_buffers', 'boom_file_input_close_waits',
                   'boom_file_input_owner_roots', 'boom_file_input_owners', 'boom_file_output_standard_counters',
                   'boom_provider_random_access_file_pool', *(f'boom_layout{i}' for i in (4316, 4319, 4322, 4680, *ERRORS))])
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:' + str(dll), A.checked(std['object']), A.checked(shared['object']),
                    *objects, M.SDK, sync, *['/export:' + n for n in exports]])
    pins.append(A.artifact(dll))
    with tempfile.TemporaryDirectory(dir=out) as directory:
        results = exercise(dll, Path(directory))
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, machine=ref,
            real_assembly_heap=True, real_Win32_output=True, assembly_exception_propagation=True,
            fixture_Java_callbacks=True, verified_close_wait=True, quiescent_drain_verified=True,
            inputs=pins, full_game_ready=False))
    print('Native cases', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
