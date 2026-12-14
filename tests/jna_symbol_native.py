"""Check the assembled JNA symbol lookup with real Windows module references."""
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
S = D.load('symbol_source', 'scripts/jna-symbol-source.py')
F = S.L
COFF = D.load('memory_coff', 'scripts/jimage-owner-candidate.py')
A, M = D.A, D.M
Q, U, P = c.c_uint64, c.c_uint32, c.c_void_p


def exercise(path, binding, libraries):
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
    counters = (U * 16).in_dll(dll, S.REPORT)
    service = proc(S.SERVICE, Q, P, P, P, U)
    native = {r['name']: proc(f"boom_m{r['method']}_native", Q, P, P) for r in libraries['entries'] + binding['entries']}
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
        assert not result or (name in ('open', 'findSymbol') and not (expected or pending or throwable))
        return result

    def check(label, passed):
        assert passed, label
        results.append(label)

    library = string('kernel32.dll')
    name = string('GetCurrentProcessId')
    win = c.WinDLL('kernel32.dll')
    actual = c.cast(win.GetCurrentProcessId, P).value
    assert actual
    check('unregistered module', not call('findSymbol', win._handle, name, expected=20))
    module[0], module[1], module[2] = 2, 0x10004, 1
    check('uninitialized IDs', not call('findSymbol', win._handle, name, expected=20))
    module[11] = 1
    check('not owned', not call('findSymbol', win._handle, name, expected=7))
    handle = call('open', library, -1)
    check('opened', handle == win._handle)
    check('pending error', not call('findSymbol', handle, name, pending=6))
    check('pending exception', not call('findSymbol', handle, name, throwable=1))
    context = (Q * 4)()
    check('wrong operation', not service(context, (Q * 2)(handle, name), module, 7) and context[0] == 7)
    check('no lookup while invalid', counters[4] == 0)
    for bad in (0, -1, 17):
        check('foreign handle ' + str(bad), not call('findSymbol', bad, name, expected=7))
    check('native address', call('findSymbol', handle, name) == actual)
    other = string('GetSystemTimeAsFileTime')
    check('second export', call('findSymbol', handle, other) == c.cast(win.GetSystemTimeAsFileTime, P).value)
    for bad in ('getcurrentprocessid', 'NoSuchBoomExport', 'x' * 1023):
        check('missing export ' + bad[:20], not call('findSymbol', handle, string(bad), expected=16))
    for bad in ('GetCurrentProcessId\x00x', 'ＧetCurrentProcessId', 'x' * 1024):
        check('invalid name ' + repr(bad[:20]), not call('findSymbol', handle, string(bad), expected=20))
    check('null string', not call('findSymbol', handle, 0, expected=7))
    process = call('open', 0, -1)
    check('process lookup is unsupported', not call('findSymbol', process, name, expected=20))
    check('close process reference', not call('close', process))
    check('close only reference', not call('close', handle))
    check('not owned after close', not call('findSymbol', handle, name, expected=7))

    # No worker releases its last reference before its own lookup returns.
    # Identical handles deliberately make the close and reader slots contend.
    gate = threading.Barrier(8, timeout=20)

    def worker(_):
        gate.wait()
        for _ in range(128):
            owned = call('open', library, -1)
            assert owned == handle and call('findSymbol', owned, name) == actual
            assert not call('close', owned)
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        check('eight concurrent callers', all(pool.map(worker, range(8))))
    check('all references closed', not report[11] and not report[20])
    check('open for shutdown', call('open', library, -1) == handle)
    check('drain', not drain() and report[7] == 1 and not report[11])
    check('no lookup during teardown', not call('findSymbol', handle, name, expected=20))
    stats = S.decode(bytes(counters))
    check('balanced lookups', stats['hits'] == 2 + 8*128 and stats['misses'] == 3
          and stats['rejected'] == 5 and not stats['wait_errors'] and not stats['active'])
    check('balanced references', F.decode(bytes(report))['closed'] == 2 + 8*128)
    destroy(heap)
    return results, stats


def run(machine, output):
    out = output.resolve()
    assert __debug__ and out.is_relative_to(ROOT / '.boom') and not out.exists()
    read = lambda r: json.loads(A.checked(r).read_bytes())
    ref = A.artifact(machine)
    info = read(ref)
    source, binding = read(info['selection_source']), read(info['native_Source'])
    libraries = read(binding['prior'])
    ids = read(binding['ids'])
    native = read(ids['prior'])
    unit, = [r for r in info['units'] if r['role'] == 'JNA-Context32-shared-library']
    assert info['verified'] and unit['complete_COFF_equal'] and source['native_Source'] == info['native_Source']
    assert A.checked(unit['assembly']).read_text('utf8') == S.project(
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
            *[A.artifact(p) for p in (__file__, COFF.__file__, S.__file__, S.KERNEL, F.__file__, F.KERNEL, D.__file__, M.__file__,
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
    dll = out/'symbol-test.dll'
    exports = [S.SERVICE, S.REPORT+',DATA', F.SERVICE, F.J.MODULE+',DATA', F.DRAIN, F.REPORT+',DATA', 'boom_heap_create', 'boom_heap_alloc',
               'boom_heap_destroy', 'boom_heap_ptr,DATA', 'boom_layout4680,DATA', 'boom_layout4744,DATA',
               'boom_native_memory_init', 'boom_native_memory_close',
               *(f"boom_m{r['method']}_native" for r in libraries['entries'] + binding['entries'])]
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/NOEXP', '/NOIMPLIB', '/machine:x64', '/nodefaultlib',
                    '/out:'+str(dll), *objects, *libs, *['/export:'+n for n in exports]])
    pins.append(A.artifact(dll))
    results, stats = exercise(dll, binding, libraries)
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, symbol_report=stats, machine=ref, original_COFF=True,
            original_memory_core=True, fixture_Java_callbacks=True, fixture_module_state=True, real_windows_modules=True,
            external_JNA_DLL_invoked=False, inputs=pins, full_game_ready=False))
    print('Native cases', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
