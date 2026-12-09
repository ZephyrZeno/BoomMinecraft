"""Run actual ASM hostname/heap/libnet code with explicit controlled Java peers.

The peers acknowledge callback arguments, not charset semantics. Their use is
recorded separately from original Code source binding and real-entry results.
"""
from pathlib import Path
import argparse
import concurrent.futures
import ctypes as C
import importlib.util
import json
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('hostname_native_API', ROOT / 'scripts/inet-local-hostname-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
Q = C.c_uint64


class Context(C.Structure):
    _fields_ = [('kind', C.c_uint32), ('pc', C.c_uint32), ('uid', C.c_uint32),
                ('depth', C.c_uint32), ('pending', Q), ('opaque', Q)]


def run(args):
    A = F.A
    machine_ref = A.artifact(args.machine)
    machine = json.loads(A.checked(machine_ref).read_bytes())
    source = json.loads(A.checked(machine['source']).read_bytes())
    proof = json.loads(A.checked(source['definition']).read_bytes())
    unit, = [unit for unit in machine['units'] if unit['role'] == 'inet-local-hostname-native']
    assert unit['complete_COFF_equal'] and A.checked(unit['assembly']).read_text('utf8') == F.assembly(proof)
    for ref in source['inputs']:
        A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    runtime = A.artifact(args.runtime)
    implib = A.artifact(args.runtime.with_suffix('.lib'))
    (out / 'boom-runtime.dll').hardlink_to(A.checked(runtime))
    shape = proof['string_shape']
    cid = shape['class_id']
    data = ('option casemap:none\n.data\nALIGN 8\nPUBLIC boom_heap_ptr\nboom_heap_ptr QWORD 0\n'
        'PUBLIC boom_builtin_net_pool\nboom_builtin_net_pool DWORD 04D54454Eh,2\n QWORD 0\n'
        ' DWORD 0,0,0,0\n DWORD 0,0,0,0\n QWORD 0,0,0\n DWORD 0,0\n'
        f'PUBLIC boom_layout{cid}\nboom_layout{cid} DWORD 04F424A43h,2\n QWORD {shape["payload_bytes"]}\n DWORD 1,4\n'
        f'PUBLIC boom_class{cid}\nboom_class{cid} DWORD 0434C4153h,2,0,0\n QWORD 0\n DWORD {cid},0\n QWORD 0,0,0,0\n'
        'PUBLIC boom_trace_pool\nboom_trace_pool BYTE 48 DUP(0)\n')
    for row in proof['methods']:
        uid, host = row['method'], row['class_id']
        data += (f'PUBLIC boom_class{host}\nboom_class{host} BYTE 64 DUP(0)\n'
                 f'PUBLIC boom_trace_method{uid}\nboom_trace_method{uid} DWORD {uid},32\n QWORD 0\n DWORD 0,{host}\n QWORD 0\n')
    fixture = ROOT / 'tests/fixtures/inet_local_hostname_peers.asm'
    peers = fixture.read_text('utf8')
    for token, name in [('TEST_ENCODING_CALLBACK', 'encoding'), ('TEST_CHARSET_CALLBACK', 'charset'),
                        ('TEST_CONSTRUCTOR_CALLBACK', 'constructor')]:
        peers = peers.replace(token, proof['callbacks'][name]['symbol'])
    peers = peers.replace('TEST_VALUE_OFFSET', str(shape['value_offset'])).replace('TEST_CODER_OFFSET', str(shape['coder_offset']))
    net_kernel = ROOT / 'native/providers/builtin_net_platform.asm.inc'
    assembly = out / 'peers.asm'
    assembly.write_text(data + net_kernel.read_text('utf8') + '\n' + peers + '\nEND\n', encoding='utf8', newline='\n')
    variables = ['get_calls', 'get_status', 'name_length', 'terminate', 'jnu_calls', 'jnu_oop', 'jnu_kind',
        'jnu_pending', 'jnu_opaque', 'charset_calls', 'charset_fail', 'charset_kind', 'charset_marker',
        'ctor_calls', 'ctor_kind', 'ctor_pending', 'ctor_array', 'ctor_charset', 'fallback_valid',
        'ensure_kind', 'enter_kind', 'leave_kind', 'enters', 'leaves', 'trace_bad', 'callback_depth']
    names = ['boom_heap_ptr', 'boom_builtin_net_pool', 'boom_layout' + str(cid), 'boom_class' + str(cid),
             'boom_builtin_net_platform_start', 'boom_builtin_net_platform_close', 'test_name'] + ['test_' + name for name in variables]
    exports = sorted(set(unit['exports'] + names))
    tool = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
    commands = []
    for label, argv in [
        ('assemble', [str(tool/'ml64.exe'), '/nologo', '/c', '/Fo' + str(out/'peers.obj'), str(assembly)]),
        ('link', [str(tool/'link.exe'), '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                  '/OUT:' + str(out/'hostname.dll'), str(out/'peers.obj'), str(A.checked(unit['object'])),
                  str(A.checked(implib)), *[str(A.checked(ref)) for ref in source['libraries']]] + ['/EXPORT:' + name for name in exports])]:
        with (out/(label + '.log')).open('xb') as log:
            process = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert process.returncode == 0, label
        commands.append(dict(argv=argv, exit_code=0, CreateNoWindow=True))
    runtime_dll = C.WinDLL(str(out/'boom-runtime.dll'))
    for name, types, result in [('boom_heap_create', [Q], C.c_void_p), ('boom_heap_destroy', [C.c_void_p], C.c_uint32),
        ('boom_heap_alloc', [C.c_void_p,Q,C.c_uint32,Q], C.c_void_p),
        ('boom_object_new', [C.c_void_p,C.c_void_p,C.c_void_p], C.c_void_p),
        ('boom_heap_contains', [C.c_void_p,C.c_void_p], C.c_uint32)]:
        fn = getattr(runtime_dll, name)
        fn.argtypes, fn.restype = types, result
    dll = C.WinDLL(str(out/'hostname.dll'))
    globals_ = {name: Q.in_dll(dll, 'test_' + name) for name in variables}
    heap_cell = Q.in_dll(dll, 'boom_heap_ptr')
    net = (C.c_ubyte * 80).in_dll(dll, 'boom_builtin_net_pool')
    layout = (C.c_ubyte * 24).in_dll(dll, 'boom_layout' + str(cid))
    clazz = (C.c_ubyte * 64).in_dll(dll, 'boom_class' + str(cid))
    pool = (C.c_ubyte * 128).in_dll(dll, F.POOL)
    source_pool = bytes(pool)
    host_bytes = (C.c_ubyte * 256).in_dll(dll, 'test_name')
    service = getattr(dll, F.SERVICE)
    service.argtypes, service.restype = [C.c_void_p,C.c_void_p,C.c_void_p,C.c_uint32], C.c_void_p
    wrappers = []
    for row in proof['methods']:
        fn = getattr(dll, 'boom_m' + str(row['method']))
        fn.argtypes, fn.restype = [C.c_void_p,C.c_void_p], C.c_void_p
        wrappers.append(fn)
    start, close = dll.boom_builtin_net_platform_start, dll.boom_builtin_net_platform_close
    start.argtypes, start.restype = [C.c_void_p,C.c_uint32], C.c_uint32
    close.argtypes, close.restype = [C.c_void_p], C.c_uint32
    cases = []

    def check(name, condition):
        assert condition, name
        cases.append(name)

    def ctx():
        return Context(0,7001,7002,3,0,0x123456789)

    def new_string(text, wide=False):
        context = ctx()
        oop = runtime_dll.boom_object_new(heap_cell.value, C.addressof(layout), C.byref(context))
        raw = text.encode('utf-16le') if wide else text.encode('latin1')
        value = runtime_dll.boom_heap_alloc(heap_cell.value, len(raw), 0, 264)
        assert oop and value and context.kind == 0
        C.memmove(value, raw, len(raw))
        Q.from_address(oop + shape['value_offset']).value = value
        C.c_uint8.from_address(oop + shape['coder_offset']).value = int(wide)
        return oop

    def reset(name=b'node-01', encoding='UTF-8', wide=False):
        for value in globals_.values():
            value.value = 0
        globals_['terminate'].value = 1
        globals_['charset_marker'].value = 0x12345678ABCDEF
        C.memset(C.addressof(host_bytes), 0, 256)
        C.memmove(C.addressof(host_bytes), name, min(len(name), 256))
        globals_['name_length'].value = len(name)
        globals_['jnu_oop'].value = new_string(encoding, wide)

    def invoke(context=None, wrapped=None, binding=None, op=0, null_context=False):
        context = context or ctx()
        argv = (Q * 1)(0)
        pointer = None if null_context else C.byref(context)
        result = wrappers[wrapped](pointer, argv) if wrapped is not None else service(pointer, argv, binding or C.addressof(pool), op)
        return result, context

    def decoded(oop):
        assert runtime_dll.boom_heap_contains(heap_cell.value, oop) == 1
        value = Q.from_address(oop + shape['value_offset']).value
        coder = C.c_uint8.from_address(oop + shape['coder_offset']).value
        assert runtime_dll.boom_heap_contains(heap_cell.value, value) == 1 and Q.from_address(value-8).value == 264
        length = Q.from_address(value-16).value
        data = C.string_at(value, length)
        return data.decode('latin1') if coder == 0 else data.decode('utf-16le', errors='surrogatepass')

    heap_cell.value = runtime_dll.boom_heap_create(64 * 1024 * 1024)
    assert heap_cell.value and start(C.byref(net), 0) == 0
    try:
        for family in (0, 1):
            reset()
            context = ctx()
            before = bytes(context)
            result, context = invoke(context, wrapped=family)
            check('original family wrapper ' + str(family), result and decoded(result) == 'node-01'
                  and bytes(context) == before and globals_['enters'].value == globals_['leaves'].value == 1
                  and globals_['trace_bad'].value == 0 and struct.unpack_from('<I', net, 20)[0] == 0)
        expected_1252 = ''.join(bytes([byte]).decode('cp1252', errors='replace') for byte in range(128, 160))
        for name, encoding, expected in [
            (b'', 'UTF-8', ''), (b'a'*255, 'UTF-8', 'a'*255),
            (bytes([0xE9]), '8859_1', 'é'), (bytes([0xE9]), 'ISO8859-1', 'é'),
            (bytes([0xE9]), 'ISO8859_1', 'é'), (b'A\x80\xff', 'ISO646-US', 'A��'),
            (bytes(range(128, 160)), 'Cp1252', expected_1252),
            (bytes(range(128, 160)), 'utf-16le', expected_1252)]:
            reset(name, encoding)
            result, context = invoke()
            check('JNU fast mode ' + encoding + ' length ' + str(len(name)), result and context.kind == 0
                  and decoded(result) == expected and globals_['charset_calls'].value == globals_['ctor_calls'].value == 0)
        reset(b'wide-encoding', 'UTF-8', wide=True)
        result, context = invoke()
        check('UTF16-encoded encoding-name String', result and decoded(result) == 'wide-encoding' and context.kind == 0)
        reset(b'ignored')
        globals_['get_status'].value = 0xffffffffffffffff
        result, context = invoke()
        check('SOCKET_ERROR original localhost fallback', result and decoded(result) == 'localhost' and context.kind == 0)
        reset(b'x'*256)
        globals_['terminate'].value = 0
        result, context = invoke()
        check('unterminated successful provider is invalid', not result and context.kind == 7
              and globals_['jnu_calls'].value == 0 and struct.unpack_from('<I', net, 20)[0] == 0)
        reset()
        globals_['get_status'].value = 1
        result, context = invoke()
        check('invalid provider status is not localhost success', not result and context.kind == 7)
        for encoding, raw in [('UTF-8', b'\xc3\xa9'), ('GBK', b'\xc4\xe3\xba\xc3'), ('windows-1252', b'\x80')]:
            reset(raw, encoding)
            before = ctx()
            snapshot = bytes(before)
            result, context = invoke(before)
            array = globals_['ctor_array'].value
            check('original decoder callback ABI ' + encoding, result and array and C.string_at(array, len(raw)) == raw
                  and globals_['ctor_calls'].value == globals_['charset_calls'].value == 1
                  and globals_['ctor_charset'].value == globals_['charset_marker'].value
                  and bytes(context) == snapshot)
        reset(b'\xc3\xa9', 'unknown-charset')
        globals_['charset_fail'].value = 1
        result, context = invoke()
        check('Java charset failure permits exact UTF8 fallback', result and context.kind == context.pending == 0
              and globals_['charset_calls'].value == 2 and globals_['fallback_valid'].value == 1)
        reset(b'\xc3\xa9', 'unknown-charset')
        globals_['charset_kind'].value = 45057
        result, context = invoke()
        check('backend diagnostic is never cleared as charset failure', not result and context.kind == 45057
              and globals_['charset_calls'].value == 1 and globals_['ctor_calls'].value == 0)
        for key, value, kind, pending in [('jnu_kind', 33, 33, 0), ('jnu_pending', 0x999, 0, 0x999),
                                         ('jnu_opaque', 0xAA, 7, 0), ('callback_depth', 1, 7, 0)]:
            reset()
            globals_[key].value = value
            result, context = invoke()
            check('callback fault ' + key, not result and context.kind == kind and context.pending == pending)
        for key, value, kind, pending in [('ctor_kind', 34, 34, 0), ('ctor_pending', 0x998, 0, 0x998)]:
            reset(b'\xc3\xa9')
            globals_[key].value = value
            result, context = invoke()
            check('constructor fault ' + key, not result and context.kind == kind and context.pending == pending)
        for kind, pending in [(35,0), (0,0x997), (36,0x996)]:
            reset()
            context = ctx()
            context.kind, context.pending = kind, pending
            before = bytes(context)
            result, context = invoke(context, wrapped=0)
            check('earlier complete Context ' + str((kind,pending)), not result and bytes(context) == before
                  and globals_['get_calls'].value == globals_['enters'].value == 0)
        reset()
        result, _ = invoke(null_context=True)
        check('null Context', not result and globals_['get_calls'].value == 0)
        reset()
        result, context = invoke(op=2)
        check('invalid family operation', not result and context.kind == 7)
        reset()
        original_net = bytes(net)
        C.c_uint32.from_address(C.addressof(net)+16).value = 0
        result, context = invoke()
        check('unavailable libnet is not a host fallback', not result and context.kind == 20 and globals_['get_calls'].value == 0)
        C.memmove(C.addressof(net), original_net, 80)
        mutations = [(0,4,0),(4,4,2),(8,4,120),(12,4,255),(16,8,0),(24,8,0),(32,8,0),
            (40,8,0),(48,8,0),(56,8,0),(64,8,0),(72,8,0),(80,4,6),(84,4,1),
            (88,4,0),(92,4,1),(96,4,2),(100,4,265),(104,8,0),(112,4,4),(116,4,1),(120,8,1)]
        for offset, width, value in mutations:
            reset()
            binding = (C.c_ubyte * 128).from_buffer_copy(source_pool)
            C.memmove(C.addressof(binding)+offset, value.to_bytes(width,'little'), width)
            result, context = invoke(binding=C.addressof(binding))
            check('pool field corruption ' + str(offset), not result and context.kind == 7 and globals_['get_calls'].value == 0)
        reset()
        globals_['enter_kind'].value = 37
        globals_['leave_kind'].value = 38
        result, context = invoke(wrapped=0)
        check('first trace error survives cleanup', not result and context.kind == 37 and context.depth == 3
              and globals_['enters'].value == globals_['leaves'].value == 1 and globals_['get_calls'].value == 0)
        reset()
        globals_['leave_kind'].value = 38
        result, context = invoke(wrapped=1)
        check('trace leave error suppresses result', not result and context.kind == 38 and context.depth == 3)
        reset()
        context = ctx()
        context.depth = 128
        result, context = invoke(context, wrapped=0)
        check('native depth limit', not result and context.kind == 10 and context.depth == 128 and globals_['enters'].value == 0)
        reset(b'parallel-host')
        def query(index):
            context = ctx()
            before = bytes(context)
            result, context = invoke(context, wrapped=index & 1)
            return result, bytes(context) == before
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            answers = list(executor.map(query, range(8192)))
        check('8192 concurrent queries return unique managed Strings', all(oop and unchanged for oop, unchanged in answers)
              and len({oop for oop,_ in answers}) == 8192 and all(decoded(oop) == 'parallel-host' for oop,_ in answers)
              and struct.unpack_from('<I', net, 20)[0] == 0 and globals_['trace_bad'].value == 0
              and globals_['enters'].value == globals_['leaves'].value == 8192)
        # Exhaust a separate real arena, keeping the encoding String valid.
        original_heap = heap_cell.value
        heap_cell.value = runtime_dll.boom_heap_create(65536)
        assert heap_cell.value
        try:
            reset()
            while runtime_dll.boom_heap_alloc(heap_cell.value, 16, 0, 264):
                pass
            result, context = invoke()
            check('managed allocation failure stays explicit', not result and context.kind == 3
                  and struct.unpack_from('<I', net, 20)[0] == 0)
        finally:
            assert runtime_dll.boom_heap_destroy(heap_cell.value) == 1
            heap_cell.value = original_heap
    finally:
        assert close(C.byref(net)) == 0
        assert runtime_dll.boom_heap_destroy(heap_cell.value) == 1
        heap_cell.value = 0
    assert struct.unpack_from('<II', net, 16) == (0,0)
    assert struct.unpack_from('<QQ', net, 48) == (1,1)
    inputs = [machine_ref, machine['source'], source['definition'], unit['assembly'], unit['object'], runtime,
              implib, A.artifact(__file__), A.artifact(F.__file__), A.artifact(F.KERNEL), A.artifact(fixture),
              A.artifact(net_kernel), *source['libraries']]
    for ref in inputs:
        A.checked(ref)
    result = dict(verified=True, cases=len(cases), case_names=cases, workers=8, concurrent_queries=8192,
        actual_ASM_heap_and_libnet_owner=True, Java_callbacks_are_controlled_peers=True,
        general_charset_decoder_semantics_proven_by_this_test=False, native_library=A.artifact(out/'hostname.dll'),
        commands=commands, source=machine['source'], inputs=inputs, all_helpers_CreateNoWindow=True,
        startup_count=1, cleanup_count=1, full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,proof=A.artifact(out/'verification.json'),cases=len(cases),concurrent_queries=8192)),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('machine','runtime','output'):
        parser.add_argument('--'+key,type=Path,required=True)
    run(parser.parse_args())
