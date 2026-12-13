"""Exercise the linked File.list0 object with real Win32 searches and the assembly heap."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('file_list_source', 'scripts/windows-file-list-source.py')
M = load('file_list_tools', 'tests/native_memory_owner.py')
A = F.A


def peers(proof):
    """Only the Java callbacks, source layouts, field map and already initialized pool are fixtures."""
    a = proof['aliases']
    uid = proof['native']['method']
    field = 'boom_field_map' + str(proof['path_field'])
    array = 'boom_t' + str(proof['array']['id'])
    fs, file, string = (a[k] for k in ('WFQ_FS_LAYOUT', 'WFQ_FILE_LAYOUT', 'WFQ_STRING_LAYOUT'))
    length, chars = a['WFQ_LENGTH'], a['WFQ_CHARS']
    return f"""option casemap:none
EXTERN boom_heap_alloc:PROC
.data
ALIGN 8
PUBLIC boom_heap_ptr, boom_trace_pool, boom_trace_method{uid}, boom_class{proof['native']['class_id']}
boom_heap_ptr QWORD 0
boom_trace_pool QWORD 0
boom_trace_method{uid} QWORD 0
boom_class{proof['native']['class_id']} QWORD 0
PUBLIC {fs}, {file}, {string}, {array}
{fs} DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
{file} DWORD 04F424A43h,2
 QWORD 8
 DWORD 1,1
{string} DWORD 04F424A43h,2
 QWORD 16
 DWORD 1,2
{array} DWORD 054595045h,1,3,0
 QWORD 0
fieldInfo QWORD OFFSET {file}
 DWORD {a['WFQ_PATH_OFFSET']},{a['WFQ_PATH_INDEX']},{a['WFQ_FILE_CLASS']},8
winnt DWORD 053464E57h,1,2,0
 QWORD 0,OFFSET fieldInfo,OFFSET fieldInfo
factory QWORD 0
PUBLIC {F.W.POOL}
{F.W.POOL} DWORD 059514657h,1
 QWORD OFFSET boom_heap_ptr,OFFSET winnt,OFFSET {field},OFFSET factory
PUBLIC fail_string
fail_string DWORD 0
.code
PUBLIC boom_class_ensure32,boom_trace_enter,boom_trace_leave
boom_class_ensure32 PROC
 ud2
boom_class_ensure32 ENDP
boom_trace_enter PROC
 ud2
boom_trace_enter ENDP
boom_trace_leave PROC
 ud2
boom_trace_leave ENDP
PUBLIC {field}, {length}, {chars}
{field} PROC
 mov rax,rcx
 ret
{field} ENDP
{length} PROC
 mov rax,[rdx]
 mov eax,[rax+8]
 ret
{length} ENDP
{chars} PROC
 mov rax,[rdx]
 mov rax,[rax]
 ret
{chars} ENDP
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
END
"""


def exercise(dll, proof, root):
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

    create = proc('boom_heap_create', ptr, qword)
    alloc = proc('boom_heap_alloc', ptr, ptr, qword, dword, ptr)
    destroy = proc('boom_heap_destroy', None, ptr)
    call = proc('boom_m' + str(proof['native']['method']) + '_native', ptr, ptr, ptr)
    heap = create(16 << 20)
    assert heap
    qword.in_dll(lib, 'boom_heap_ptr').value = heap
    results = []
    try:
        fs = alloc(heap, 8, 0, addr(proof['aliases']['WFQ_FS_LAYOUT']))
        array_type = addr('boom_t' + str(proof['array']['id']))
        assert fs

        def run(label, path, expected, *, error=0, pending=0):
            ctx = (qword * 4)(pending, 0, 0, 71)
            file = 0
            if path is not None:
                encoded = str(path).encode('utf-16le')
                buf = alloc(heap, len(encoded), 0, 261)
                text = alloc(heap, 16, 1, addr(proof['aliases']['WFQ_STRING_LAYOUT']))
                file = alloc(heap, 8, 1, addr(proof['aliases']['WFQ_FILE_LAYOUT']))
                assert buf and text and file
                c.memmove(buf, encoded, len(encoded))
                qword.from_address(text).value = buf
                qword.from_address(text + 8).value = len(encoded) // 2
                qword.from_address(file).value = text
            argv = (qword * 2)(fs, file)
            result = call(ctx, argv)
            assert list(ctx) == [error, 0, 0, 71], (label, list(ctx))
            if expected is None:
                assert result is None, label
            else:
                assert result and read(result - 8) == array_type, label
                assert read(result - 16) == 8 * len(expected)
                assert dword.from_address(result - 20).value == len(expected)
                names = []
                for i in range(len(expected)):
                    name = read(result + 8 * i)
                    assert name and read(name - 8) == 261
                    names.append(c.string_at(name, read(name - 16)).decode('utf-16le'))
                assert sorted(names) == sorted(expected), (label, names)
            return label

        results.append(run('null', None, None, error=4))
        results.append(run('pending', root, None, error=17, pending=17))
        results.append(run('empty', root, []))
        results.append(run('missing', root/'missing', None))
        (root/'single').touch()
        results.append(run('file', root/'single', None))
        names = ['single', '.dotfile', '..prefix', '文件-\U0001f600', 'two words', 'subdir']
        (root/'subdir').mkdir()
        for name in names[1:-1]:
            (root/name).touch()
        results.append(run('unicode', root, names))
        results.append(run('trailing-space', str(root) + ' ', names))
        results.append(run('embedded-zero', str(root) + '\0ignored', names))
        for n in (16, 17, 32, 65):
            while len(names) < n:
                names.append('item' + str(len(names)))
                (root/names[-1]).touch()
            results.append(run('length-' + str(n), root, names))
        long = root / 'subdir' / ('a' * 120) / ('b' * 120)
        extended = Path('\\\\?\\' + str(long))
        extended.mkdir(parents=True)
        try:
            (extended/'long.txt').touch()
            results.append(run('extended', long, ['long.txt']))
        finally:
            # The ordinary temporary directory walker can skip paths beyond MAX_PATH.
            (extended/'long.txt').unlink(missing_ok=True)
            extended.rmdir()
            extended.parent.rmdir()
        fail = dword.in_dll(lib, 'fail_string')
        fail.value = 1
        results.append(run('string-allocation-failure', root, None, error=3))
        fail.value = 0
        with ThreadPoolExecutor(max_workers=4) as pool:
            results.extend(pool.map(lambda i: run('parallel-' + str(i), root, names), range(24)))
    finally:
        destroy(heap)
    return results


def run(machine, output):
    assert __debug__
    out = output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    ref = A.artifact(machine)
    data = json.loads(A.checked(ref).read_bytes())
    proof = json.loads(A.checked(data['native_Source']).read_bytes())
    unit, = [r for r in data['units'] if r['role'] == 'WinNTFileSystem-list-native']
    assert data['verified'] and unit['complete_COFF_equal'] and proof['path_field'] >= 0
    assert proof['aliases']['WFQ_PATH_OFFSET'] == 0
    out.mkdir(parents=True)
    pins = [ref, data['native_Source'], unit['object'], unit['assembly'], unit['canonical_object']]
    pins.extend(A.artifact(p) for p in (__file__, M.__file__, F.__file__, F.KERNEL,
                                        M.TOOLS/'ml64.exe', M.TOOLS/'link.exe', M.SDK))

    def invoke(name, args):
        log = out/(name + '.log')
        with log.open('xb') as stream:
            result = subprocess.run([str(v) for v in args], cwd=out, stdout=stream, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert not result.returncode, log
        pins.append(A.artifact(log))

    fixture = out/'fixture.asm'
    fixture.write_text(peers(proof), encoding='utf8', newline='\n')
    objects = []
    for path in (fixture, ROOT/'native/runtime/heap.asm', ROOT/'native/runtime/objects.asm'):
        obj = out/(path.stem + '.obj')
        invoke(path.stem, [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), path])
        objects.append(obj)
        pins.extend((A.artifact(path), A.artifact(obj)))
    dll = out/'list-test.dll'
    exports = ['boom_heap_create', 'boom_heap_alloc', 'boom_heap_destroy',
               'boom_m' + str(proof['native']['method']) + '_native']
    exports.extend(n + ',DATA' for n in ['boom_heap_ptr', 'fail_string', 'boom_t' + str(proof['array']['id']),
                   *[proof['aliases'][k] for k in ('WFQ_FS_LAYOUT', 'WFQ_STRING_LAYOUT', 'WFQ_FILE_LAYOUT')]])
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:' + str(dll), A.checked(unit['object']), *objects, M.SDK, *['/export:' + n for n in exports]])
    pins.append(A.artifact(dll))
    with tempfile.TemporaryDirectory(dir=out) as directory:
        results = exercise(dll, proof, Path(directory))
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, machine=ref,
            real_assembly_heap=True, real_Win32_enumeration=True, fixture_Java_callbacks=True,
            inputs=pins, full_game_ready=False))
    print('Native cases', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
