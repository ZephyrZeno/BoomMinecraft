"""Test the same scalar-store COFF and native memory core used by the server image."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import importlib.util
import json
from pathlib import Path
import subprocess
import threading


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('store_tests', ROOT / 'tests/jna_dispatch_native.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
F = D.load('store_binding', 'scripts/jna-scalar-store.py')
COFF = D.load('store_coff', 'scripts/jimage-owner-candidate.py')
A, M = D.A, D.M
Q, U, P = c.c_uint64, c.c_uint32, c.c_void_p


def exercise(path, binding):
    dll = c.WinDLL(str(path))

    def proc(name, result, *args):
        f = getattr(dll, name)
        f.restype, f.argtypes = result, args
        return f

    module = (U * 12).in_dll(dll, F.J.MODULE)
    owner = (Q * 16).in_dll(dll, F.M.OWNER)
    report = (U * 16).in_dll(dll, F.REPORT)
    init = proc('boom_native_memory_init', U, P, U, U, Q)
    close = proc('boom_native_memory_close', U, P)
    service = proc(F.M.MEMORY, U, P)
    route = proc(F.SERVICE, Q, P, P, P, U)
    methods = {r['name']: proc(f"boom_m{r['method']}_native", Q, P, P) for r in binding['entries']}
    counts = {name: 0 for name in methods}
    results = []

    def check(label, ok):
        assert ok, label
        results.append(label)

    def call(name, peer, offset, value, kind=0, pending=0, throwable=0):
        ctx = (Q * 4)(pending, 0, throwable, 0)
        assert not methods[name](ctx, (Q * 4)(0, peer, offset, value))
        assert list(ctx) == [kind or pending, 0, throwable, 0], (name, kind, list(ctx))

    def job(op, peer=0, length=0):
        data = (Q * 16)(c.addressof(owner), peer, length)
        data[9] = op
        return data

    call('setInt', 0, 0, 1, kind=20)
    module[0], module[1], module[2] = 2, 0x10004, 1
    call('setInt', 0, 0, 1, kind=20)
    module[11] = 1
    call('setInt', 0, 0, 1, kind=20)
    check('inactive module, IDs and owner', report[11] == 3)
    assert not init(owner, 128, 16, 4096)
    allocation = job(0, length=128)
    assert not service(allocation)
    p = allocation[5]
    check('owned block', p and owner[4] == 1 and owner[6] == 128)
    baseline = bytearray(c.string_at(p, 128))
    for op, args, target in [(0, allocation, module), (8, allocation, module),
                             (4, None, module), (4, allocation, owner)]:
        ctx = (Q * 4)()
        assert not route(ctx, args, target, op)
        check(f'invalid ABI {len(results)}', list(ctx) == [7, 0, 0, 0])
    call('setInt', p, 0, 123, pending=9)
    call('setInt', p, 0, 123, throwable=13)
    check('pending error preserved', c.string_at(p, 128) == baseline and report[11] == 7)
    values = [0x1234ff, 0xffff8001, 0x128fff, 0xffffffff80000000, 0xfedcba9876543210,
              0x7fc0abcd, 0xfff80000baadc0de]
    for index, ((suffix, _, size, _), value) in enumerate(zip(F.TYPES, values, strict=True)):
        name = 'set' + suffix
        for offset, bits in [(1 + 12 * index, value), (128 - size, 1 << (8 * size - 1))]:
            call(name, p + 33, offset - 33, bits)
            counts[name] += 1
            baseline[offset:offset + size] = bits.to_bytes(8, 'little')[:size]
            check(f'{name} bit pattern at {offset}', c.string_at(p, 128) == baseline)
        call(name, p, 129 - size, value, kind=20)
        check(name + ' does not cross end', c.string_at(p, 128) == baseline)
    for peer, offset, kind in [(p, -1, 20), (0, 0, 20), (-1, p + 1, 7), (1, -2, 7), (1, -(1 << 63), 7)]:
        call('setInt', peer, offset, 8, kind=kind)
        check(f'address check {offset}', c.string_at(p, 128) == baseline)
    lease = job(8, p, 128)
    lease[8] = 1 << 32
    assert not service(lease) and lease[6]
    call('setInt', p, 1, 9, kind=20)
    check('read lease protects payload', c.string_at(p, 128) == baseline and owner[5] == 1)
    lease[8], lease[9] = 0, 9
    assert not service(lease) and not owner[5]
    barrier = threading.Barrier(4)

    def worker(i):
        barrier.wait(timeout=15)
        for seq in range(256):
            call('setInt', p, 4 * i, (i << 16) | seq)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(worker, range(4)))
    counts['setInt'] += 1024
    for i in range(4):
        baseline[4*i:4*i+4] = ((i << 16) | 255).to_bytes(4, 'little')
    check('four simultaneous disjoint writers', c.string_at(p, 128) == baseline)
    assert not service(job(2, p))
    call('setInt', p, 0, 7, kind=20)
    check('released block rejected', not owner[4] and not owner[6])
    assert not close(owner)
    call('setInt', p, 0, 9, kind=20)
    totals = F.decode(bytes(report))
    check('owner and result counters', totals == dict(completed=counts, rejected=22))
    return results, totals


def run_fixture(machine, output, provider, exercise_case, test_source, *, heap=False):
    out = output.resolve()
    assert __debug__ and out.is_relative_to(ROOT / '.boom') and not out.exists()
    ref = A.artifact(machine)
    info = json.loads(A.checked(ref).read_bytes())
    binding = json.loads(A.checked(info['native_Source']).read_bytes())
    unit, = [u for u in info['units'] if u['role'] == provider.ROLE]
    assert info['verified'] and unit['complete_COFF_equal']
    assert A.checked(unit['assembly']).read_text('utf8') == provider.project(binding)
    assert COFF.normalized_coff(A.checked(unit['object'])) == COFF.normalized_coff(A.checked(unit['canonical_object']))
    core = info['native_memory_object']
    out.mkdir(parents=True)
    libs = [M.SDK, M.SDK.with_name('synchronization.lib')]
    pins = [ref, core, info['native_Source'], *[unit[k] for k in ('object', 'canonical_object', 'assembly')],
            *[A.artifact(p) for p in (__file__, test_source, COFF.__file__, provider.__file__, provider.KERNEL, D.__file__, M.__file__,
                                      M.TOOLS/'ml64.exe', M.TOOLS/'link.exe', *libs)]]

    def invoke(name, args):
        log = out / (name + '.log')
        with log.open('xb') as stream:
            result = subprocess.run(list(map(str, args)), cwd=out, stdout=stream, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert not result.returncode, log
        pins.append(A.artifact(log))

    # Exercise the _native entries only. Class and trace callbacks must never be reached here.
    fixture = out / 'fixture.asm'
    text = ['option casemap:none', '.data']
    for symbol in unit['imports']:
        if symbol == provider.M.MEMORY or (heap and symbol == 'boom_heap_contains'):
            continue
        if symbol in ('boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave'):
            text += ['.code', 'PUBLIC ' + symbol, symbol + ' PROC', ' int 3', ' ret', symbol + ' ENDP', '.data']
        else:
            text += ['ALIGN 8', 'PUBLIC ' + symbol, symbol + ' BYTE 128 DUP(0)']
    fixture.write_text('\n'.join(text + ['END', '']), encoding='utf8', newline='\n')
    obj = out / 'fixture.obj'
    invoke('fixture', [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(obj), fixture])
    extra = []
    if heap:
        for name in ('heap', 'arrays'):
            source = ROOT / 'native/runtime' / (name + '.asm')
            target = out / (name + '.obj')
            invoke(name, [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(target), source])
            extra.append(target)
            pins.extend([A.artifact(source), A.artifact(target)])
    dll = out / ('array-test.dll' if heap else 'scalar-test.dll')
    exports = [provider.SERVICE, provider.REPORT+',DATA', provider.J.MODULE+',DATA', provider.M.OWNER+',DATA', provider.M.MEMORY,
               'boom_native_memory_init', 'boom_native_memory_close',
               *(f"boom_m{r['method']}_native" for r in binding['entries'])]
    if heap:
        exports += ['boom_heap_ptr,DATA', 'boom_heap_create', 'boom_heap_destroy', 'boom_array_new']
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:'+str(dll), A.checked(unit['object']), A.checked(core), obj, *extra, *libs,
                    *['/export:'+n for n in exports]])
    pins.extend(A.artifact(p) for p in (fixture, obj, dll))
    results, totals = exercise_case(dll, binding)
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, totals=totals, machine=ref,
            original_COFF=True, original_memory_core=True, assembly_heap=heap, fixture_Java_callbacks=True, fixture_module_state=True,
            fixture_owner_storage=True, inputs=pins, full_game_ready=False))
    print('Native cases', len(results), totals, flush=True)


def run(machine, output):
    run_fixture(machine, output, F, exercise, __file__)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
