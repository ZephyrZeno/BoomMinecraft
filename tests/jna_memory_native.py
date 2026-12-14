"""Run the projected JNA COFF and the process owner's actual memory core on Windows."""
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
F = D.load('memory_source', 'scripts/jna-memory-source.py')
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
    owner = (Q * 16).in_dll(dll, F.OWNER)
    init = proc('boom_native_memory_init', U, P, U, U, Q)
    close = proc('boom_native_memory_close', U, P)
    service = proc(F.MEMORY, U, P)
    route = proc(F.SERVICE, Q, P, P, P, U)
    native = {r['name']: proc(f"boom_m{r['method']}_native", Q, P, P) for r in binding['entries']}
    results = []

    def call(name, *values, kind=0, pending=0, throwable=0):
        ctx = (Q * 4)(pending, 0, throwable, 0)
        result = native[name](ctx, (Q * len(values))(*values))
        assert list(ctx) == [kind or pending, 0, throwable, 0], (name, values, list(ctx))
        assert not result or name == 'malloc' and not (kind or pending or throwable)
        return result

    def check(label, passed):
        assert passed, label
        results.append(label)

    check('unregistered module', not call('malloc', 16, kind=20))
    # Test module only. The original game has to complete the real initIDs flow.
    module[0], module[1], module[2] = 2, 0x10004, 1
    check('IDs not yet committed', not call('malloc', 16, kind=20))
    module[11] = 1
    check('uninitialized owner', not call('malloc', 16, kind=20))
    assert init(owner, 128, 8, 4096) == 0
    check('preserve error', not call('malloc', 12, pending=16))
    check('preserve pending throwable', not call('malloc', 12, throwable=7))
    for field, value in [(0, 5), (1, 0), (2, 0), (11, 2)]:
        old, module[field] = module[field], value
        check(f'module field {field}', not call('malloc', 32, kind=20))
        module[field] = old
    for label, target, op, args in [('wrong module', owner, 3, owner), ('unknown operation', module, 6, owner),
                                    ('null argv', module, 3, None)]:
        ctx = (Q * 4)()
        check(label, not route(ctx, args, target, op) and list(ctx) == [7, 0, 0, 0])
    check('null context', not route(None, owner, module, 3))
    check('no speculative allocations', not owner[4] and not owner[12])
    for size in (-1, 1 << 63, (1 << 63)-1, 4097):
        check(f'null result {size}', not call('malloc', size))
    zero = call('malloc', 0)
    check('freeable zero-size result', zero and owner[6] == 1)
    call('free', zero)
    check('null free', not call('free', 0) and owner[4] == 0)
    p = call('malloc', 284)
    check('284-byte allocation', p and p % 16 == 0 and owner[6] == 284)
    call('setMemory', 0, p, 0, 284, 0x11)
    call('setMemory', 0, p+12, -8, 7, -2)
    expected = b'\x11'*4 + b'\xfe'*7 + b'\x11'*273
    check('offset and signed byte', c.string_at(p, 284) == expected)
    call('setMemory', 0, p, 284, 0, 1)
    for start, offset, count, kind in [(p, 283, 2, 20), (p, 0, -1, 20), (p, 284, 1, 20),
                                       (-1, p+1, 1, 7), (1, -2, 1, 7)]:
        call('setMemory', 0, start, offset, count, 99, kind=kind)
        check(f'rejected fill {offset} {count}', c.string_at(p, 284) == expected)
    call('free', p+1, kind=20)
    check('interior free rejected', owner[4] == 1 and owner[6] == 284)
    job = (Q * 16)(c.addressof(owner), p, 284)
    job[8], job[9] = 1 << 32, 8
    assert service(job) == 0 and job[6]
    call('free', p, kind=20)
    call('setMemory', 0, p, 0, 284, 0, kind=20)
    check('read lease protects payload', owner[5] == 1 and c.string_at(p, 284) == expected)
    job[8], job[9] = 0, 9
    assert service(job) == 0 and not owner[5]
    call('setMemory', 0, p, 0, 284, 0)
    check('clear after lease release', not any(c.string_at(p, 284)))
    call('free', p)
    call('free', p, kind=20)
    check('double free rejected', not owner[4] and not owner[6] and owner[12] == owner[13])

    gate = threading.Barrier(8, timeout=15)

    def worker(i):
        addr = call('malloc', 128)
        assert addr
        call('setMemory', 0, addr, 0, 128, i+1)
        gate.wait()
        assert not call('malloc', 1)
        gate.wait()
        assert c.string_at(addr, 128) == bytes([i+1])*128
        call('free', addr)
        return addr, threading.get_native_id()

    with ThreadPoolExecutor(max_workers=8) as pool:
        jobs = list(pool.map(worker, range(8)))
    check('eight concurrently live blocks', len({r[0] for r in jobs}) == len({r[1] for r in jobs}) == 8)
    check('balanced releases', not owner[4] and not owner[6] and owner[12] == owner[13] == 10)
    assert call('malloc', 4096)
    check('capacity budget reached', not call('malloc', 1))
    check('close reclaims live block', close(owner) == 0 and not owner[4] and not owner[6]
          and owner[12] == owner[13] == 11)
    check('closed owner', not call('malloc', 1, kind=20))
    return results


def run(machine, output):
    out = output.resolve()
    assert __debug__ and out.is_relative_to(ROOT / '.boom') and not out.exists()
    read = lambda r: json.loads(A.checked(r).read_bytes())
    ref = A.artifact(machine)
    info = read(ref)
    source, binding = read(info['selection_source']), read(info['native_Source'])
    ids = read(binding['prior'])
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
    pins = [ref, core, info['selection_source'], info['native_Source'], info['link_plan'], binding['prior'], ids['prior'],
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
    assert text.count('.data\n') == 1
    text = text.replace('.data\n', f'.data\nALIGN 8\nPUBLIC {F.OWNER}\n{F.OWNER} BYTE 128 DUP(0)\n')
    fixture.write_text(text, encoding='utf8', newline='\n')
    objects = [A.checked(unit['object']), A.checked(core)]
    for path in [fixture, *(ROOT/'native/runtime'/(s+'.asm') for s in ('heap', 'objects', 'exceptions'))]:
        obj = out/(path.stem+'.obj')
        invoke(path.stem, [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(obj), path])
        objects.append(obj)
        pins.extend((A.artifact(path), A.artifact(obj)))
    dll = out/'memory-test.dll'
    exports = [F.SERVICE, F.J.MODULE+',DATA', F.OWNER+',DATA', F.MEMORY,
               'boom_native_memory_init', 'boom_native_memory_close',
               *(f"boom_m{r['method']}_native" for r in binding['entries'])]
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:'+str(dll), *objects, *libs, *['/export:'+n for n in exports]])
    pins.append(A.artifact(dll))
    results = exercise(dll, binding)
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, machine=ref, original_COFF=True,
            original_memory_core=True, fixture_Java_callbacks=True, fixture_module_state=True, fixture_owner_storage=True,
            external_JNA_DLL_invoked=False, inputs=pins, full_game_ready=False))
    print('Native cases', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
