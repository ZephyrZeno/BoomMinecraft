"""Exercise the linked Windows file operations with real files and the assembly heap."""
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


def exception_peers(aliases):
    """A one-row type map for the real exception, type lookup and assignability routines."""
    layout, cls, ctor, throwable = (aliases['WFQ_' + name] for name in (
        'ERROR_LAYOUT', 'ERROR_CLASS', 'ERROR_CTOR', 'THROWABLE_TYPE'))
    return f"""
.data
ALIGN 8
PUBLIC {layout},{cls},{throwable},boom_runtime_type_map
{cls} QWORD 0
{layout} DWORD 04F424A43h,2
 QWORD 8
 DWORD 1,1
{throwable} DWORD 054595045h,1,1,0
 QWORD 0,0,0
ioParents QWORD OFFSET {throwable}
ioType DWORD 054595045h,1,1,0
 QWORD OFFSET {throwable},OFFSET ioParents
 DWORD 1,0
ioRow QWORD OFFSET {layout},OFFSET ioType
 DWORD 0,0
 QWORD 8
 DWORD 1,0
boom_runtime_type_map DWORD 052545950h,1,1,1
 QWORD OFFSET ioRow,0
.code
PUBLIC {ctor},boom_mirror_load,boom_mirror_typeid,boom_runtime_lookup_indexed
{ctor} PROC
 mov rax,[rdx]
 mov r8,[rdx+8]
 mov [rax],r8
 ret
{ctor} ENDP
boom_mirror_load PROC
 ud2
boom_mirror_load ENDP
boom_mirror_typeid PROC
 ud2
boom_mirror_typeid ENDP
boom_runtime_lookup_indexed PROC
 ud2
boom_runtime_lookup_indexed ENDP
"""


def peers(proof, create=None, exclusive=None, delete=None):
    """Only the Java callbacks, source layouts, field map and already initialized pool are fixtures."""
    a = proof['aliases']
    uid = proof['native']['method']
    extra_trace = ''
    for binding in (create, exclusive, delete):
        if binding is not None:
            trace = 'boom_trace_method' + str(binding['native']['method'])
            extra_trace += f'PUBLIC {trace}\n{trace} QWORD 0\n'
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
{extra_trace}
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
 {'ret' if exclusive else 'ud2'}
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
{exception_peers(a) if exclusive else ''}
END
"""


def exercise(dll, proof, root, create=None, exclusive=None, delete=None):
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
    call = proc('boom_m' + str(proof['native']['method']) + '_native', ptr, ptr, ptr)
    mkdir = None if create is None else proc('boom_m' + str(create['native']['method']) + '_native', qword, ptr, ptr)
    create_file = None if not exclusive else proc('boom_m' + str(exclusive['native']['method']) + '_native', qword, ptr, ptr)
    remove = None if not delete else proc('boom_m' + str(delete['native']['method']) + '_native', qword, ptr, ptr)
    heap = create_heap(16 << 20)
    assert heap
    qword.in_dll(lib, 'boom_heap_ptr').value = heap
    results = []
    try:
        fs = alloc(heap, 8, 0, addr(proof['aliases']['WFQ_FS_LAYOUT']))
        array_type = addr('boom_t' + str(proof['array']['id']))
        assert fs

        def run(label, path, expected, *, error=0, pending=0, create_dir=False, create_new=False, deleting=False):
            ctx = (qword * 4)(pending, 0, 0, 71)
            file = text = 0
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
            argv = (qword * 2)(fs, text if create_new else file)
            target = remove if deleting else create_file if create_new else mkdir if create_dir else call
            result = target(ctx, argv)
            if error == 16:
                assert list(ctx) == [16, 0, ctx[2], 71] and ctx[2], (label, list(ctx))
                assert read(ctx[2] - 8) == addr(proof['aliases']['WFQ_ERROR_LAYOUT'])
                message = read(ctx[2])
                assert message and read(message - 8) == 261
                value = c.string_at(message, read(message - 16)).decode('utf-16le')
                assert value == c.FormatError(3).rstrip('\r\n.'), (label, value)
            else:
                assert list(ctx) == [error, 0, 0, 71], (label, list(ctx))
            if create_dir or create_new or deleting:
                assert result in (0, 1) and (expected is None or result == expected), (label, result)
                return result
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
        if mkdir is not None:
            def check(label, path, expected, **kwargs):
                run(label, path, expected, create_dir=True, **kwargs)
                results.append(label)

            check('mkdir-null', None, False, error=4)
            check('mkdir-pending', root/'pending', False, pending=17, error=17)
            check('mkdir-empty', '', False)
            check('mkdir-file', root/'single', False)
            check('mkdir-existing', root/'subdir', False)
            check('mkdir-missing-parent', root/'absent'/'child', False)
            check('mkdir-invalid', str(root/'truncated') + '\0ignored', False)
            assert all(not (root/n).exists() for n in ('pending', 'absent', 'truncated'))
            assert (root/'single').is_file()
            new = root/'测试目录-\U0001f600'
            check('mkdir-unicode', new, True)
            assert new.is_dir()
            check('mkdir-repeat', new, False)
            results.append(run('mkdir-list', new, []))
            long_parent = new/('x' * 120)
            wide = Path('\\\\?\\' + str(long_parent))
            wide.mkdir()
            leaf = 'y' * 120
            try:
                check('mkdir-extended', long_parent/leaf, True)
                assert (wide/leaf).is_dir()
                check('mkdir-extended-existing', long_parent/leaf, False)
            finally:
                if (wide/leaf).is_dir():
                    (wide/leaf).rmdir()
                wide.rmdir()
            # All workers call the actual assembly service with independent contexts.
            from threading import Barrier
            start = Barrier(4, timeout=10)

            def compete(i):
                start.wait()
                return run('mkdir-concurrent-' + str(i), new/'shared', None, create_dir=True)

            with ThreadPoolExecutor(max_workers=4) as pool:
                winners = list(pool.map(compete, range(4)))
            assert sum(winners) == 1 and (new/'shared').is_dir()
            results.append('mkdir-one-winner')
            results.append(run('mkdir-list-after-race', new, ['shared']))
        if exclusive:
            def check_file(label, path, expected, **kwargs):
                run(label, path, expected, create_new=True, **kwargs)
                results.append(label)

            check_file('file-null', None, False, error=4)
            check_file('file-pending', root/'pending', False, pending=17, error=17)
            check_file('file-invalid', str(root/'truncated') + '\0extra', False)
            assert not (root/'truncated').exists() and not (root/'pending').exists()
            check_file('file-directory', root/'subdir', False)
            check_file('file-no-parent', root/'absent'/'leaf', False, error=16)
            fail.value = 1
            check_file('file-message-oom', root/'absent'/'leaf', False, error=3)
            fail.value = 0
            assert not (root/'absent').exists()
            leaf = root/'文件-\U0001f680.tmp'
            check_file('file-unicode', leaf, True)
            assert leaf.is_file() and leaf.stat().st_size == 0
            leaf.write_bytes(b'unchanged')
            check_file('file-no-replace', leaf, False)
            assert leaf.read_bytes() == b'unchanged'
            parent = root/('x' * 110)
            wide = Path('\\\\?\\' + str(parent))
            wide.mkdir()
            name = 'z' * 120
            try:
                check_file('file-long', parent/name, True)
                check_file('file-long-existing', parent/name, False)
                assert (wide/name).is_file()
            finally:
                (wide/name).unlink(missing_ok=True)
                wide.rmdir()
            from threading import Barrier
            barrier = Barrier(4, timeout=10)

            def create_once(i):
                barrier.wait()
                return run('create-once-' + str(i), root/'single-winner', None, create_new=True)

            with ThreadPoolExecutor(max_workers=4) as pool:
                winners = list(pool.map(create_once, range(4)))
            assert sum(winners) == 1 and (root/'single-winner').is_file()
            results.append('file-one-winner')
        if delete:
            from threading import Barrier

            def check_delete(label, path, expected, **kwargs):
                run(label, path, expected, deleting=True, **kwargs)
                results.append(label)

            folder = root/'删除-\U0001f680'
            folder.mkdir()
            leaf = folder/'测试.tmp'
            leaf.write_bytes(b'untouched')
            sibling = root/'keep.tmp'
            sibling.write_bytes(b'keep')
            check_delete('delete-null', None, False, error=4)
            check_delete('delete-empty', '', False)
            check_delete('delete-pending', leaf, False, pending=17, error=17)
            check_delete('delete-invalid', str(leaf) + '\0tail', False)
            check_delete('delete-missing', folder/'missing', False)
            check_delete('delete-nonempty', folder, False)
            assert leaf.read_bytes() == b'untouched'
            # Match the JNA module's read handle with FILE_SHARE_READ only.
            win = c.WinDLL('kernel32', use_last_error=True)
            pin = win.CreateFileW
            pin.restype, pin.argtypes = ptr, [c.c_wchar_p, dword, dword, ptr, dword, dword, ptr]
            close = win.CloseHandle
            close.restype, close.argtypes = c.c_int, [ptr]
            handle = pin(str(leaf), 0x80000000, 1, None, 3, 0x00200080, None)
            assert handle not in (None, ptr(-1).value), c.get_last_error()
            try:
                check_delete('delete-pinned', leaf, False)
                assert leaf.is_file()
            finally:
                assert close(handle)
            assert leaf.read_bytes() == b'untouched'
            check_delete('delete-released', leaf, True)
            assert not leaf.exists()
            check_delete('delete-repeated', leaf, False)
            check_delete('delete-directory', folder, True)
            assert not folder.exists()
            readonly = root/'readonly.tmp'
            readonly.touch()
            readonly.chmod(0o444)
            try:
                assert readonly.stat().st_file_attributes & 1
                check_delete('delete-readonly', readonly, True)
                assert not readonly.exists()
            finally:
                if readonly.exists():
                    readonly.chmod(0o666)
            parent = root/('d' * 110)
            wide = Path('\\\\?\\' + str(parent))
            wide.mkdir()
            name = 'u' * 120
            try:
                (wide/name).touch()
                check_delete('delete-long-file', parent/name, True)
                assert not (wide/name).exists()
                (wide/name).mkdir()
                check_delete('delete-long-directory', parent/name, True)
                assert not (wide/name).exists()
            finally:
                if (wide/name).is_file():
                    (wide/name).unlink()
                if (wide/name).is_dir():
                    (wide/name).rmdir()
                wide.rmdir()
            race = root/'delete-once'
            ready = Barrier(4, timeout=10)

            def delete_once(i):
                ready.wait()
                return run('delete-concurrent-' + str(i), race, None, deleting=True)

            with ThreadPoolExecutor(max_workers=4) as pool:
                # Repeat with the same name to catch overlapping successful
                # deletions and a lock left held on a losing caller's path.
                for attempt in range(16):
                    race.touch(exist_ok=False)
                    winners = list(pool.map(delete_once, range(4)))
                    assert sum(winners) == 1, (attempt, winners)
                    assert not race.exists() and sibling.read_bytes() == b'keep'
            results.append('delete-one-winner')
    finally:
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
    delete = native if native['native']['operation'] == 10 else None
    exclusive = native if native['native']['operation'] == 9 else None
    if delete:
        exclusive = json.loads(A.checked(selection['previous_exclusive_binding']).read_bytes())
    create = native if native['native']['operation'] == 8 else None
    if exclusive:
        create = json.loads(A.checked(selection['previous_mkdir_binding']).read_bytes())
    list_ref = selection.get('previous_list_binding', data['native_Source'])
    proof = json.loads(A.checked(list_ref).read_bytes())
    unit, = [r for r in data['units'] if r['role'] == 'WinNTFileSystem-list-native']
    assert data['verified'] and unit['complete_COFF_equal'] and proof['path_field'] >= 0
    assert proof['aliases']['WFQ_PATH_OFFSET'] == 0
    assert A.checked(unit['assembly']).read_text('utf8') == F.project(
        proof, create=create, exclusive=exclusive, delete=delete)
    out.mkdir(parents=True)
    pins = [ref, data['native_Source'], data['selection_source'], list_ref, unit['object'], unit['assembly'], unit['canonical_object']]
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
    fixture.write_text(peers(proof, create, exclusive, delete), encoding='utf8', newline='\n')
    objects = []
    modules = ['heap', 'objects']
    if exclusive:
        pins.extend([A.artifact(F.EXCLUSIVE), selection['previous_mkdir_binding']])
        modules.extend(['exceptions', 'runtime_types', 'types'])
    for path in [fixture, *(ROOT/'native/runtime'/(m + '.asm') for m in modules)]:
        obj = out/(path.stem + '.obj')
        invoke(path.stem, [M.TOOLS/'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), path])
        objects.append(obj)
        pins.extend((A.artifact(path), A.artifact(obj)))
    dll = out/'list-test.dll'
    exports = ['boom_heap_create', 'boom_heap_alloc', 'boom_heap_destroy',
               'boom_m' + str(proof['native']['method']) + '_native']
    if create:
        exports.append('boom_m' + str(create['native']['method']) + '_native')
    if delete:
        exports.append('boom_m' + str(delete['native']['method']) + '_native')
        pins.append(selection['previous_exclusive_binding'])
    if exclusive:
        exports.append('boom_m' + str(exclusive['native']['method']) + '_native')
        exports.append(proof['aliases']['WFQ_ERROR_LAYOUT'] + ',DATA')
    exports.extend(n + ',DATA' for n in ['boom_heap_ptr', 'fail_string', 'boom_t' + str(proof['array']['id']),
                   *[proof['aliases'][k] for k in ('WFQ_FS_LAYOUT', 'WFQ_STRING_LAYOUT', 'WFQ_FILE_LAYOUT')]])
    invoke('link', [M.TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:' + str(dll), A.checked(unit['object']), *objects, M.SDK, *['/export:' + n for n in exports]])
    pins.append(A.artifact(dll))
    with tempfile.TemporaryDirectory(dir=out) as directory:
        results = exercise(dll, proof, Path(directory), create, exclusive, delete)
    for item in pins:
        A.checked(item)
    M.write(out/'verification.json', dict(verified=True, native_results=results, machine=ref,
            real_assembly_heap=True, real_Win32_enumeration=True, real_Win32_mkdir=create is not None,
            real_Win32_exclusive=exclusive is not None, assembly_exception_propagation=exclusive is not None,
            real_Win32_delete=delete is not None, fixture_Java_callbacks=True,
            inputs=pins, full_game_ready=False))
    print('Native cases', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
