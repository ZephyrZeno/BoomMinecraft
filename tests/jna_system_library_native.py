"""Check the assembled JNA module service with real Windows module references."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import importlib.util
import json
from pathlib import Path
import subprocess
import threading


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('memory_peers', ROOT / 'tests/jna_dispatch_native.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
F = D.load('system_source', 'scripts/jna-system-library-source.py')
COFF = D.load('memory_coff', 'scripts/jimage-owner-candidate.py')
A, M = D.A, D.M
Q, U, P = c.c_uint64, c.c_uint32, c.c_void_p


def exercise(path, binding):
    dll = c.WinDLL(str(path))

    def proc(name, result, *args):
        f = getattr(dll, name)
        f.restype, f.argtypes = result, args
        return f

    module = (U * 12).in_dll(dll, F.J.MODULE)
    report = (U * 24).in_dll(dll, F.REPORT)
    drain = proc(F.DRAIN, U)
    create_heap = proc('boom_heap_create', P, Q)
    alloc = proc('boom_heap_alloc', P, P, Q, U, P)
    destroy = proc('boom_heap_destroy', None, P)
    service = proc(F.SERVICE, Q, P, P, P, U)
    native = {r['name']: proc(f"boom_m{r['method']}_native", Q, P, P) for r in binding['entries']}
    results = []
    heap = create_heap(4 << 20)
    assert heap
    Q.in_dll(dll, 'boom_heap_ptr').value = heap
    layout = c.addressof(Q.in_dll(dll, 'boom_layout4680'))
    error_layout = c.addressof(Q.in_dll(dll, 'boom_layout4744'))

    def string(name):
        data = name.encode('utf-16le')
        chars = alloc(heap, len(data), 0, 261)
        text = alloc(heap, 24, 1, layout)
        assert chars and text
        c.memmove(chars, data, len(data))
        Q.from_address(text+16).value = chars
        return text

    def call(name, *values, expected=0, pending=0, throwable=0):
        context = (Q * 4)(pending, 0, throwable, 0)
        result = native[name](context, (Q * len(values))(*values))
        assert context[0] == (pending or expected) and not context[1] and not context[3], list(context)
        if expected == 16:
            assert context[2] and Q.from_address(context[2]-8).value == error_layout
        else:
            assert context[2] == throwable
        assert not result or (name == 'open' and not (expected or pending or throwable))
        return result

    def check(label, passed):
        assert passed, label
        results.append(label)

    name = string('Kernel32')
    full = string('KeRnEl32.DlL')
    actual = c.WinDLL('kernel32.dll')._handle
    check('unregistered module', not call('open', name, -1, expected=20))
    module[0], module[1], module[2] = 2, 0x10004, 1
    check('uninitialized IDs', not call('open', name, -1, expected=20))
    module[11] = 1
    check('pending error', not call('open', name, -1, pending=6))
    check('pending throwable', not call('open', name, -1, throwable=1))
    check('no load for pending operations', report[4] == 0)
    context = (Q * 4)()
    check('foreign module', not service(context, (Q * 2)(name, 0), None, 6) and context[0] == 7)
    check('invalid flags', not call('open', name, 0x100, expected=20))
    check('embedded NUL', not call('open', string('Kernel32\x00x'), -1, expected=20))
    for invalid in ('Kernel3', 'kernel32.dll.x', 'kernel32.dll.dll', 'KERNEL32X',
                    '../kernel32.dll', 'C:/kernel32.dll', 'Kernel32', 'unknown.dll'):
        check('UnsatisfiedLinkError ' + invalid, not call('open', string(invalid), -1, expected=16))
    first = call('open', name, -1)
    second = call('open', full, 0)
    check('two system references', first == second == actual and report[11] == 2)
    check('close one handle', not call('close', first) and report[11] == 1)
    check('close second handle', not call('close', second) and report[11] == 0)
    check('duplicate release', not call('close', first, expected=7))
    check('reserved marker', not call('close', -1, expected=7))
    check('zero handle', not call('close', 0, expected=7))
    check('foreign handle', not call('close', 17, expected=7))
    current = call('open', 0, -1)
    check('current process', current and current != first and not call('close', current))
    check('system32 policy', call('open', full, 0x800) == first and not call('close', first))
    check('altered search request', call('open', full, 8) == first and not call('close', first))
    gate = threading.Barrier(8, timeout=20)

    def worker(_):
        for _ in range(8):
            assert call('open', name, -1) == actual
            gate.wait()
            assert not call('close', actual)
            gate.wait()
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        check('eight concurrent callers', all(pool.map(worker, range(8))))
    check('balanced concurrent references', report[11] == 0 and report[12] == 8)
    check('fill all slots', all(call('open', name, -1) == actual for _ in range(64)))
    check('capacity guard', not call('open', name, -1, expected=20) and report[11] == 64)
    check('drain retained references', drain() == 0 and report[7] == 64 and report[11] == 0)
    check('drain twice', drain() == 0 and report[7] == 64)
    check('late open', not call('open', name, -1, expected=20))
    check('late close', not call('close', actual, expected=20))
    decoded = F.decode(bytes(report))
    check('reference counts', decoded['opened'] == decoded['closed'] + decoded['drained']
          and decoded['rejected'] == 8 and not decoded['load_errors'] and not decoded['close_errors'])
    destroy(heap)
    return results


def run(machine, output):
    out = output.resolve()
    assert __debug__ and out.is_relative_to(ROOT / '.boom') and not out.exists()
    read = lambda r: json.loads(A.checked(r).read_bytes())
    ref = A.artifact(machine)
    info = read(ref)
    source, binding = read(info['selection_source']), read(info['native_Source'])
    ids = read(binding['ids'])
    native = read(ids['prior'])
    unit, = [r for r in info['units'] if r['role'] == 'JNA-Context32-shared-library']
    assert info['verified'] and unit['complete_COFF_equal'] and source['native_Source'] == info['native_Source']
    assert A.checked(unit['assembly']).read_text('utf8') == F.project(
        A.checked(unit['original_assembly']).read_text('utf8'), binding)
    core = info['native_memory_object']
    assert core == source['native_memory_object'] and core in read(info['link_plan'])['objects']
    # ML64 includes the output filename in .debug$S. Compare all nondebug sections,
    # symbols, unwind tables and relocation targets from both assemblies.
    actual = COFF.normalized_coff(A.checked(unit['object']))
    assert actual == COFF.normalized_coff(A.checked(unit['canonical_object']))
    out.mkdir(parents=True)
    libs = [M.SDK, *(M.SDK.with_name(s+'.lib') for s in ('synchronization', 'ws2_32', 'bcrypt'))]
    pins = [ref, core, info['selection_source'], info['native_Source'], info['link_plan'], binding['prior'], binding['ids'], ids['prior'],
            *[unit[key] for key in ('object', 'canonical_object', 'assembly', 'original_assembly')],
            *[A.artifact(p) for p in (__file__, COFF.__file__, F.__file__, F.KERNEL, D.__file__, M.__file__,
                                      M.TOOLS/'ml64.exe', M.TOOLS/'link.exe', *libs)]]

    def invoke(name, args):
        log = out/(name+'.log')
        with log.open('xb') as stream:
            result = subprocess.run(list(map(str, args)), cwd=out, stdout=stream, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert not result.returncode, log
        pins.append(A.artifact(log))

    fixture = out/'fixture.asm'
    text = D.peers(unit, native, ids)
    stub = 'boom_m44449 PROC\n ud2\nboom_m44449 ENDP'
    assert stub in text and 'boom_layout4744 QWORD 0' in text
    text = text.replace(stub, 'boom_m44449 PROC\n jmp boom_m41919\nboom_m44449 ENDP')
    text = text.replace('boom_layout4744 QWORD 0', 'boom_layout4744 DWORD 04F424A43h,2\n QWORD 8\n DWORD 1,1')
    assert text.count('.data\n') == 1
    text = text.replace('.data\n', f'.data\nALIGN 8\nPUBLIC {F.M.OWNER}\n{F.M.OWNER} BYTE 128 DUP(0)\n')
    fixture.write_text(text, encoding='utf8', newline='\n')
    objects = [A.checked(unit['object']), A.checked(core)]
    for path in [fixture, *(ROOT/'native/runtime'/(s+'.asm') for s in ('heap', 'objects', 'exceptions'))]:
        obj = out/(path.stem+'.obj')
        invoke(path.stem, [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(obj), path])
        objects.append(obj)
        pins.extend((A.artifact(path), A.artifact(obj)))
    dll = out/'system-test.dll'
    exports = [F.SERVICE, F.J.MODULE+',DATA', F.DRAIN, F.REPORT+',DATA', 'boom_heap_create', 'boom_heap_alloc',
               'boom_heap_destroy', 'boom_heap_ptr,DATA', 'boom_layout4680,DATA', 'boom_layout4744,DATA',
               'boom_native_memory_init', 'boom_native_memory_close',
               *(f"boom_m{r['method']}_native" for r in binding['entries'])]
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:'+str(dll), *objects, *libs, *['/export:'+n for n in exports]])
    pins.append(A.artifact(dll))
    results = exercise(dll, binding)
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, machine=ref, original_COFF=True,
            original_memory_core=True, fixture_Java_callbacks=True, fixture_module_state=True, real_windows_modules=True,
            external_JNA_DLL_invoked=False, inputs=pins, full_game_ready=False))
    print('Native cases', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
