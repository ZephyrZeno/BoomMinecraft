"""Check the assembled JNA version and processor adapters with isolated Java peers."""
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
S = D.load('int_source', 'scripts/jna-invoke-int-source.py')
E = D.load('error_source', 'scripts/jna-last-error-source.py')
F = S.S.L
COFF = D.load('memory_coff', 'scripts/jimage-owner-candidate.py')
A, M = D.A, D.M
Q, U, P = c.c_uint64, c.c_uint32, c.c_void_p


def exercise(path, binding, libraries, symbols, processor=None, last_error=None):
    dll = c.WinDLL(str(path))

    def proc(name, result, *args):
        f = getattr(dll, name)
        f.restype, f.argtypes = result, args
        return f

    module = (U * 12).in_dll(dll, F.J.MODULE)
    drain = proc(F.DRAIN, U)
    create_heap = proc('boom_heap_create', P, Q)
    alloc = proc('boom_heap_alloc', P, P, Q, U, P)
    destroy = proc('boom_heap_destroy', None, P)
    counters = (U * 24).in_dll(dll, S.REPORT)
    service = proc(S.SERVICE, Q, P, P, P, U)
    native = {r['name']: proc(f"boom_m{r['method']}_native", Q, P, P) for r in libraries['entries'] + symbols['entries'] + binding['entries']}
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
        assert not result or (name in ('open', 'findSymbol', 'invokeInt', 'getLastError') and not (expected or pending or throwable))
        return result

    def check(label, passed):
        assert passed, label
        results.append(label)

    layouts = binding['layout']
    offsets = layouts['offsets']

    def address(name):
        return c.addressof(Q.in_dll(dll, name))

    def block(key, size, references=0):
        tag = address('boom_layout' + str(layouts['classes'][key]))
        obj = alloc(heap, size, references, tag)
        assert obj
        return obj

    def put(obj, key, value):
        Q.from_address(obj + offsets[key]).value = value

    def box(key, value, kind):
        obj = block(key, c.sizeof(kind))
        kind.from_address(obj).value = value
        return obj

    def args(*values, tag=None):
        arr = alloc(heap, 8 * len(values), len(values), tag or address('boom_t' + str(layouts['args'])))
        assert arr
        for i, item in enumerate(values):
            Q.from_address(arr + i * 8).value = item
        return arr

    win = c.WinDLL('kernel32.dll', use_last_error=True)
    reference = win.VerifyVersionInfoW
    reference.restype, reference.argtypes = c.c_int, [P, U, Q]
    actual = c.cast(reference, P).value
    library = string('kernel32')
    name = string(S.API)
    lib = block('NATIVE_LIBRARY', 68, 7)
    fun = block('FUNCTION', 44, 4)
    put(lib, 'LIBNAME', library)
    put(lib, 'HANDLE', win._handle)
    put(fun, 'LIBRARY', lib)
    put(fun, 'NAME', name)
    put(fun, 'PEER', actual)
    flags = U.from_address(fun + offsets['FLAGS'])
    flags.value = 63
    owner = (Q * 16).in_dll(dll, F.M.OWNER)
    init = proc('boom_native_memory_init', U, P, U, U, Q)
    memory = proc('boom_native_memory_service', U, P)
    close = proc('boom_native_memory_close', U, P)

    def job(op, peer=0, size=0):
        data = (Q * 16)(c.addressof(owner), peer, size)
        data[9] = op
        return data

    def allocate(size):
        request = job(0, size=size)
        assert not memory(request) and request[5]
        return request[5]

    # Eight simultaneous queries need sixteen independent allocations
    # in addition to the version and single-thread reference buffers.
    assert not init(owner, 128, 32 if processor else 16, 1 << 20)
    peer = allocate(284)
    c.memset(peer, 0, 284)
    U.from_address(peer).value = 284
    version = block('STRUCTURE', 24, 1)
    put(version, 'ADDRESS', peer)
    put(version, 'BYTES', 284)
    condition = win.VerSetConditionMask
    condition.restype, condition.argtypes = Q, [Q, U, c.c_uint8]
    mask = condition(condition(condition(0, 2, 3), 1, 3), 32, 3)
    integer = box('INTEGER', 35, U)
    wide = box('LONG', mask, Q)
    array = args(version, integer, wide)

    def invoke(argv=array, target=actual, mode=63, **options):
        return call('invokeInt', fun, target, mode, argv, **options)

    check('unregistered library', not invoke(expected=20))
    module[0], module[1], module[2] = 2, 0x10004, 1
    check('missing initIDs', not invoke(expected=20))
    module[11] = 1
    check('unowned module', not invoke(expected=7))
    handle = call('open', library, -1)
    check('open and find symbol', handle == win._handle and call('findSymbol', handle, name) == actual)
    check('pending context', not invoke(pending=6) and not invoke(throwable=1))
    context = (Q * 4)()
    check('wrong operation', not service(context, (Q * 4)(fun, actual, 63, array), module, 8) and context[0] == 7)
    check('null function', not call('invokeInt', 0, actual, 63, array, expected=7))
    check('wrong function type', not call('invokeInt', lib, actual, 63, array, expected=7))
    check('different flags', not invoke(mode=0, expected=7))
    flags.value = 0
    check('unsupported convention', not invoke(mode=0, expected=20))
    flags.value = 63
    check('different peer', not invoke(target=actual + 1, expected=7))
    put(fun, 'PEER', actual + 1)
    check('mismatched export', not invoke(target=actual + 1, expected=7))
    put(fun, 'PEER', actual)
    put(lib, 'LIBNAME', string('user32'))
    check('wrong library name', not invoke(expected=20))
    put(lib, 'LIBNAME', library)
    put(lib, 'HANDLE', 0)
    check('closed handle', not invoke(expected=7))
    put(lib, 'HANDLE', handle)
    for wrong in (S.API.lower(), S.API + 'W', S.API + '\x00', 'Ｖ' + S.API[1:]):
        put(fun, 'NAME', string(wrong))
        check('wrong export ' + repr(wrong), not invoke(expected=20))
    put(fun, 'NAME', name)
    check('wrong array type', not invoke(args(version, integer, wide, tag=layout), expected=20))
    check('wrong length', not invoke(args(version, integer), expected=20))
    for i, bad in enumerate((0, args(0, integer, wide), args(integer, integer, wide),
                             args(version, wide, wide), args(version, integer, integer))):
        check('wrong boxed argument ' + str(i), not invoke(bad, expected=7))
    for size in (0, 283, 285, 2**32 + 284):
        put(version, 'BYTES', size)
        check('bad declared size ' + str(size), not invoke(expected=20))
    put(version, 'BYTES', 284)
    for pointer, reason in ((0, 7), (peer + 1, 7), (peer + 4, 20), (version, 20)):
        put(version, 'ADDRESS', pointer)
        check('unavailable span', not invoke(expected=reason) and not owner[5])
    put(version, 'ADDRESS', peer)
    U.from_address(peer).value = 156
    check('incorrect internal dwOSVersionInfoSize', not invoke(expected=7) and not owner[5])
    U.from_address(peer).value = 284
    lease = job(8, peer, 284)
    lease[8] = 2 << 32
    assert not memory(lease) and lease[6]
    check('writer excludes version check', not invoke(expected=20) and owner[5] == 1)
    lease[8], lease[9] = 0, 9
    assert not memory(lease) and not owner[5]
    check('no invalid call reached Windows', not counters[5] and not counters[8] and not counters[21])
    for major, match in ((1000, False), (5, True)):
        U.from_address(peer+4).value = major
        expected = reference(peer, 35, mask)
        error = c.get_last_error() if not expected else 0
        check('host version comparison', bool(expected) == match and error == (0 if match else 1150))
        check('matches Windows BOOL', invoke() == expected and not owner[5])
        stats = S.decode(bytes(counters))
        check('result and error', stats['result'] == expected and stats['error'] == error
              and stats['major'] == major and stats['condition_mask'] == mask and stats['type_mask'] == 35)
    barrier = threading.Barrier(8)

    def worker(_):
        barrier.wait(timeout=15)
        return all(invoke() == expected for _ in range(32))

    with ThreadPoolExecutor(max_workers=8) as pool:
        check('concurrent readers', all(pool.map(worker, range(8))))
    if processor:
        report = (U * 24).in_dll(dll, E.K.REPORT)
        entry, = last_error['entries']
        native['getLastError'] = proc(f"boom_m{entry['method']}_native", Q, P, P)
        direct = proc(E.SERVICE, Q, P, P, P, U)
        context = (Q * 4)()
        check('wrong last error operation', not direct(context, None, module, 10) and context[0] == 7)
        check('no saved error', not call('getLastError', expected=20))
        check('throwable bypasses getter', not call('getLastError', throwable=1))
        api = win.GetLogicalProcessorInformationEx
        api.restype, api.argtypes = c.c_int, [U, P, P]
        query_peer = c.cast(api, P).value
        error_peer = c.cast(win.GetLastError, P).value
        query_name = string(E.K.Q.API)
        error_name = string('GetLastError')
        put(fun, 'NAME', query_name)
        put(fun, 'PEER', query_peer)
        relation = box('INTEGER', E.K.Q.RELATION_ALL, U)
        memory_layout = address('boom_layout' + str(processor['memory']['class_id']))

        def span(pointer, length):
            obj = alloc(heap, 24, 1, memory_layout)
            assert obj
            put(obj, 'ADDRESS', pointer)
            put(obj, 'BYTES', length)
            return obj

        small, cell = allocate(1), allocate(4)
        size = U.from_address(cell)
        size.value = 1
        tiny, length = span(small, 1), span(cell, 4)
        arguments = args(relation, tiny, length)

        def query(argv=arguments, **options):
            return invoke(argv, target=query_peer, **options)

        check('reject null arguments', not query(0, expected=7))
        check('reject missing length', not query(args(relation, tiny), expected=7))
        check('reject non-Memory', not query(args(relation, version, length), expected=7))
        check('reject another relation', not query(args(integer, tiny, length), expected=20))
        check('reject alias', not query(args(relation, length, length), expected=7))
        check('reject overlapping ranges', not query(args(relation, span(peer, 8), span(peer+4, 4)), expected=7))
        check('reject misaligned cell', not query(args(relation, tiny, span(peer+1, 4)), expected=7))
        check('reject unowned buffer', not query(args(relation, span(version, 1), length), expected=20) and not owner[5])
        check('reject overlarge span', not query(args(relation, span(small, 2**32), length), expected=7))
        check('reject short cell', not query(args(relation, tiny, span(cell, 3)), expected=7))
        size.value = 2
        check('reject oversized input', not query(expected=7) and not owner[5])
        size.value = 1
        put(fun, 'PEER', error_peer)
        check('query peer must resolve to the named export', not invoke(arguments, error_peer, expected=7))
        put(fun, 'PEER', query_peer)
        for ptr, count in ((small, 1), (cell, 4)):
            lease = job(8, ptr, count)
            lease[8] = 1 << 32
            assert not memory(lease) and lease[6]
            check('reader blocks writer and unwinds partial lease', not query(expected=20) and owner[5] == 1)
            lease[8], lease[9] = 0, 9
            assert not memory(lease) and not owner[5]
        check('malformed requests never reached Windows', size.value == 1 and not E.decode(bytes(report))['completed'])

        required, dummy = U(1), U()
        assert not api(65535, c.byref(dummy), c.byref(required)) and c.get_last_error() == 122 and required.value > 1
        check('dynamic size matches Windows', not query() and size.value == required.value and not owner[5])
        with ThreadPoolExecutor(max_workers=1) as pool:
            check('new thread has no error', pool.submit(call, 'getLastError', expected=20).result() == 0)
        check('repeated same-thread reads', call('getLastError') == call('getLastError') == 122)
        large = allocate(required.value)
        ready = args(relation, span(large, required.value), length)
        check('retry writes actual data', query(ready) and not owner[5])
        check('successful call clears prior failure', not call('getLastError', expected=20))
        reference_buffer = c.create_string_buffer(required.value)
        assert api(65535, reference_buffer, c.byref(required)) and required.value == size.value

        def records(ptr, total):
            offset = 0
            result = []
            while offset < total:
                assert total - offset >= 8
                kind, count = (U * 2).from_address(ptr + offset)
                assert 8 <= count <= total - offset
                result.append((kind, count))
                offset += count
            return result

        check('Windows topology headers', records(large, size.value) == records(c.addressof(reference_buffer), required.value))
        # All threads reach the read after a mix of successful and failed
        # calls. A process-global last error cannot satisfy both cohorts.
        parallel = []
        for i in range(8):
            count = 1 if i % 2 else required.value
            buffer, word = allocate(count), allocate(4)
            U.from_address(word).value = count
            parallel.append((buffer, word, args(relation, span(buffer, count), span(word, 4)), count == 1))
        sync = threading.Barrier(len(parallel))

        def threaded_query(item):
            _, word, argv, too_small = item
            sync.wait(timeout=15)
            result = query(argv)
            sync.wait(timeout=15)
            error = call('getLastError', expected=0 if too_small else 20)
            return (bool(result) != too_small and U.from_address(word).value == required.value
                    and error == (122 if too_small else 0))

        with ThreadPoolExecutor(max_workers=len(parallel)) as pool:
            check('simultaneous per-thread results', all(pool.map(threaded_query, parallel)))
        check('worker leases released', not owner[5])
        for buffer, word, _, _ in parallel:
            assert not memory(job(2, buffer)) and not memory(job(2, word))
        check('workers did not set main thread error', not call('getLastError', expected=20))
        size.value = 1
        check('second insufficient buffer', not query() and size.value == required.value)
        put(fun, 'NAME', error_name)
        put(fun, 'PEER', error_peer)
        check('error export rejects arguments', not invoke(arguments, error_peer, expected=7))
        check('error export reads saved status', invoke(0, error_peer) == 122)
        check('error export cannot replay stale status', not invoke(0, error_peer, expected=20))
        put(fun, 'NAME', query_name)
        put(fun, 'PEER', query_peer)
        check('release processor buffer', not memory(job(2, large)))
        check('freed span rejects retry', not query(ready, expected=20) and not owner[5])
        check('release processor allocations', not memory(job(2, small)) and not memory(job(2, cell)))
        put(fun, 'NAME', name)
        put(fun, 'PEER', actual)
    check('unpin before free', not owner[5] and not memory(job(2, peer)))
    check('freed memory', not invoke(expected=20) and not owner[5])
    check('release', not call('close', handle))
    check('released reference', not invoke(expected=7))
    check('drain', drain() == 0 and not invoke(expected=20))
    stats = S.decode(bytes(counters))
    check('complete report', stats['completed'] == 258 and stats['matches'] == 257
          and stats['mismatches'] == 1 and not stats['failures'] and not stats['active'])
    check('memory owner closed', not close(owner) and not owner[4] and owner[12] == owner[13])
    if processor:
        pq = E.decode(bytes(report))
        check('query and TLS lifetime', pq['insufficient'] == 6 and pq['success'] == 5 and not pq['other_errors']
              and pq['direct_reads'] == 6 and pq['error_reads'] == 7 and pq['returned_error'] == 122
              and pq['tls_created'] == pq['tls_freed'] == 1 and not pq['active'])
        stats['processor_query'] = pq
    destroy(heap)
    return results, stats


def run(machine, output):
    out = output.resolve()
    assert __debug__ and out.is_relative_to(ROOT / '.boom') and not out.exists()
    read = lambda r: json.loads(A.checked(r).read_bytes())
    ref = A.artifact(machine)
    info = read(ref)
    source, binding = read(info['selection_source']), read(info['native_Source'])
    symbols = read(binding['prior'])
    libraries = read(symbols['prior'])
    ids = read(binding['ids'])
    native = read(ids['prior'])
    unit, = [r for r in info['units'] if r['role'] == 'JNA-Context32-shared-library']
    assert info['verified'] and unit['complete_COFF_equal'] and source['native_Source'] == info['native_Source']
    previous = A.checked(unit['original_assembly']).read_text('utf8')
    processor = last_error = None
    if 'processor_source' in info:
        processor, last_error = read(info['processor_source']), read(info['last_error_source'])
        assert processor['prior'] == info['native_Source'] and last_error['processor_source'] == info['processor_source']
        expected = E.project(E.K.project(previous, processor, binding), last_error)
    else:
        expected = S.project(previous, binding)
    assert A.checked(unit['assembly']).read_text('utf8') == expected
    core = info['native_memory_object']
    assert core == source['native_memory_object'] and core in read(info['link_plan'])['objects']
    # ML64 includes the output filename in .debug$S. Compare all nondebug sections,
    # symbols, unwind tables and relocation targets from both assemblies.
    actual = COFF.normalized_coff(A.checked(unit['object']))
    assert actual == COFF.normalized_coff(A.checked(unit['canonical_object']))
    out.mkdir(parents=True)
    libs = [M.SDK, *(M.SDK.with_name(s+'.lib') for s in ('synchronization', 'ws2_32', 'bcrypt'))]
    pins = [ref, core, info['selection_source'], info['native_Source'], info['link_plan'], binding['prior'], symbols['prior'], binding['ids'], ids['prior'],
            *[unit[key] for key in ('object', 'canonical_object', 'assembly', 'original_assembly')],
            *[A.artifact(p) for p in (__file__, COFF.__file__, S.__file__, S.KERNEL, S.L.__file__, S.L.KERNEL, F.__file__, F.KERNEL, D.__file__, M.__file__,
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
    # Java peers supply the exact release layouts and a tag lookup for this isolated heap.
    # The original server exercises the production runtime type map independently.
    layouts = binding['layout']['classes']
    if processor:
        pins.extend([info['processor_source'], info['last_error_source'], *[A.artifact(p) for p in
                     (E.__file__, E.KERNEL, E.K.__file__, E.K.KERNEL, E.K.Q.__file__)]])
        label = 'boom_layout' + str(processor['memory']['class_id'])
        text = text.replace('.data\n', f'.data\nALIGN 8\nPUBLIC {label}\n{label} DWORD 04F424A43h,2\n'
                            ' QWORD 24\n DWORD 1,3\n')
    for alias, size, refs, count in (('FUNCTION', 44, 4, 6), ('NATIVE_LIBRARY', 68, 7, 9), ('STRUCTURE', 24, 1, 3)):
        label = 'boom_layout' + str(layouts[alias])
        text = text.replace('.data\n', f'.data\nALIGN 8\nPUBLIC {label}\n{label} DWORD 04F424A43h,2\n'
                            f' QWORD {size}\n DWORD {refs},{count}\n')
    peer = 'boom_runtime_type PROC\n mov rax,rcx\n'
    assert text.count(peer) == 1
    text = text.replace(peer, 'boom_runtime_type PROC\n mov rax,[rcx-8]\n')
    fixture.write_text(text, encoding='utf8', newline='\n')
    objects = [A.checked(unit['object']), A.checked(core)]
    for path in [fixture, *(ROOT/'native/runtime'/(s+'.asm') for s in ('heap', 'objects', 'exceptions'))]:
        obj = out/(path.stem+'.obj')
        invoke(path.stem, [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(obj), path])
        objects.append(obj)
        pins.extend((A.artifact(path), A.artifact(obj)))
    dll = out/'invoke-int-test.dll'
    exports = [S.SERVICE, S.REPORT+',DATA', F.SERVICE, F.J.MODULE+',DATA', F.DRAIN, F.REPORT+',DATA', 'boom_heap_create', 'boom_heap_alloc',
               'boom_heap_destroy', 'boom_heap_ptr,DATA', 'boom_layout4680,DATA', 'boom_layout4744,DATA',
               'boom_native_memory_init', 'boom_native_memory_close', F.M.OWNER+',DATA', 'boom_native_memory_service',
               *(f"boom_layout{v},DATA" for v in layouts.values()), f"boom_t{binding['layout']['args']},DATA",
               *(f"boom_m{r['method']}_native" for r in libraries['entries'] + symbols['entries'] + binding['entries'])]
    if processor:
        exports.extend([E.SERVICE, E.K.REPORT+',DATA', f"boom_layout{processor['memory']['class_id']},DATA",
                        f"boom_m{last_error['entries'][0]['method']}_native"])
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/NOEXP', '/NOIMPLIB', '/machine:x64', '/nodefaultlib',
                    '/out:'+str(dll), *objects, *libs, *['/export:'+n for n in exports]])
    pins.append(A.artifact(dll))
    results, stats = exercise(dll, binding, libraries, symbols, processor, last_error)
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, invoke_int=stats, machine=ref, original_COFF=True,
            original_memory_core=True, fixture_Java_callbacks=True, fixture_module_state=True, fixture_array_tag_lookup=True, real_windows_modules=True,
            external_JNA_DLL_invoked=False, inputs=pins, full_game_ready=False))
    print('Native cases', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
