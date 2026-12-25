"""Run a generated IntFunction, translated array factory and the MASM heap together.

Use a test DLL with isolated trace, initialization, constructor and exception
peers. The runtime object allocator, type-tagged array allocator and heap are
production ASM. No host code implements the callback or allocates its arrays.
"""
import ctypes as C
import hashlib
from pathlib import Path
import subprocess
import tempfile

import normal_lambda_initializer_native as peers
from normal_lambda_integer_constructor_native import Context, Q


def _fixture(record, code, target, normal, guarded):
    contract = record['contract']
    assert contract['sam_descriptor'] == '(I)Ljava/lang/Object;' and not contract['captures']
    assert contract['interface']['name'] == 'java/util/function/IntFunction'
    assert contract['implementation_member']['method'] == target['UID']
    descriptor = contract['implementation_result']
    assert descriptor.startswith('[L') and descriptor.endswith(';')
    ids = normal['per_record'][str(record['type_id'])]['type_ids']
    array, = (v for v in normal['original_array_types'] if v['name'] == descriptor)
    assert array['id'] == ids[descriptor] and array['kind'] == 3
    assert array['parent_component'] == ids[descriptor[1:]]
    assert any(v['type_id'] == array['parent_component'] and v['name'] == descriptor[2:-1]
               for v in normal['original_classes'])
    tag = 'boom_t' + str(array['id'])
    real = {'boom_m' + str(target['UID']), tag, 'boom_heap_contains', 'boom_object_new',
            'boom_object_check', 'boom_typed_multi_new', 'boom_exception_materialize'}
    imports = set(code['imports']) | set(target['imports'])
    if guarded:
        assert all('boom_java_check_deep_stack' in u['imports'] for u in (code, target))
        real.add('boom_java_check_deep_stack')
    assert real <= imports
    source = peers.fixture(sorted(imports - real), [record])
    assert source.endswith('END\n')
    # Supply the two descriptor headers used by typed_arrays.asm. The unused
    # runtime lookup is linked for arraylength only and must never be called.
    return tag, source[:-4] + f'''.const
ALIGN 8
test_component DWORD 054595045h,1,1,0
 QWORD 0,0
 DWORD 0,0
PUBLIC {tag}
{tag} DWORD 054595045h,1,3,0
 QWORD OFFSET test_component,0
 DWORD 0,0
.data
PUBLIC test_unexpected_lookup
test_unexpected_lookup QWORD 0
PUBLIC test_exception
test_exception DWORD 3 DUP(0)
.code
PUBLIC boom_runtime_type
boom_runtime_type PROC
 inc QWORD PTR [test_unexpected_lookup]
 xor eax,eax
 ret
boom_runtime_type ENDP
PUBLIC boom_exception_materialize
boom_exception_materialize PROC
 mov rax,QWORD PTR [rcx]
 mov QWORD PTR [test_exception],rax
 mov eax,DWORD PTR [rcx+8]
 mov DWORD PTR [test_exception+8],eax
 xor eax,eax
 ret
boom_exception_materialize ENDP
END
'''


def _exercise(dll, record, uid, tag, guarded):
    def function(name, *types):
        fn = getattr(dll, name)
        fn.argtypes = types
        fn.restype = Q
        return fn

    create = function('boom_heap_create', Q)
    destroy = function('boom_heap_destroy', Q)
    live = function('boom_heap_contains', Q, Q)
    heap = Q.in_dll(dll, 'boom_heap_ptr')
    array_type = C.addressof(Q.in_dll(dll, tag))
    exception = (C.c_uint32 * 3).in_dll(dll, 'test_exception')
    factory = record['contract']['binding_label']
    apply = 'boom_m' + str(record['methods'][2]['id'])
    count = Q.in_dll(dll, 'test_count')
    events = (Q * 256).in_dll(dll, 'test_events')

    def invoke(name, *args, depth=3):
        count.value = 0
        exception[:] = [0, 0, 0]
        fn = function(name, C.POINTER(Context), C.POINTER(Q))
        ctx = Context(depth=depth)
        result = fn(C.byref(ctx), (Q * max(1, len(args)))(*args))
        assert ctx.depth == depth and not ctx.pending and count.value < 64
        entries = [events[i + 1] for i in range(0, count.value * 4, 4)
                   if events[i] == peers.HELPERS['trace_enter']]
        if depth == 256:
            assert not entries and ctx.method == record['methods'][2]['id'] and not ctx.pc
        else:
            assert entries.count(uid) == int(name == apply)
        return result, ctx.kind

    heap.value = create(65536)
    assert heap.value
    try:
        receiver, kind = invoke(factory)
        assert not kind and live(heap.value, receiver)
        seen = {receiver}
        for value in (0, 1, 6, 0xDEADBEEF00000006, 32):
            ptr, kind = invoke(apply, receiver, value)
            length = value & 0xffffffff
            assert not kind and live(heap.value, ptr) and ptr not in seen
            assert Q.from_address(ptr - 8).value == array_type
            assert Q.from_address(ptr - 16).value == 8 * length
            assert C.c_uint32.from_address(ptr - 20).value == length
            assert C.string_at(ptr, length * 8) == bytes(length * 8)
            assert not any(exception)
            seen.add(ptr)
        for value, expected in ((0xffffffff, 2), (0x80000000, 2), (0x7fffffff, 3)):
            assert invoke(apply, receiver, value) == (0, expected)
            assert list(exception) == [expected, 1, uid]
        if guarded:
            assert invoke(apply, receiver, 2, depth=256) == (0, 10)
        ptr, kind = invoke(apply, receiver, 2)
        assert not kind and live(heap.value, ptr) and ptr not in seen
        assert Q.from_address(ptr - 16).value == 16 and not any(exception)
        assert Q.from_address(ptr - 8).value == array_type and C.string_at(ptr, 16) == bytes(16)
        seen.add(ptr)
        assert not Q.in_dll(dll, 'test_unexpected_lookup').value
        return dict(generated_code_executed=True, original_array_method_executed=True,
                    runtime_heap_executed=True, arrays=len(seen) - 1, negative_lengths=2, exhausted_heap=1,
                    stack_limit_checked=guarded,
                    isolated_DLL=True, full_game_ready=False)
    finally:
        assert destroy(heap.value)
        heap.value = 0


def run(record, code, bank, target, normal, directory, tools, kernel32, stack_helper=None):
    """Link all three verified COFF inputs intact, exclusively in a scratch directory."""
    if not __debug__:
        raise RuntimeError('Native ABI tests require assertions')
    from _ctypes import FreeLibrary
    assert Path(directory).resolve().is_relative_to(peers.ROOT / '.boom')
    for unit in (code, bank, target):
        assert unit['complete_COFF_equal']
        for key in ('object', 'canonical_object', 'assembly'):
            ref = unit[key]
            actual = peers.artifact(ref['path'])
            if 'sha1' in ref['digest']:
                with Path(ref['path']).open('rb') as stream:
                    actual['digest']['sha1'] = hashlib.file_digest(stream, 'sha1').hexdigest()
            assert actual == ref
    helpers = []
    if stack_helper is not None:
        assert peers.artifact(stack_helper['path']) == stack_helper
        helpers.append(stack_helper['path'])
    tag, source = _fixture(record, code, target, normal, bool(helpers))
    names = [tag, 'boom_heap_create', 'boom_heap_destroy', 'boom_heap_contains', 'boom_heap_ptr',
             'test_count', 'test_events', 'test_exception', 'test_unexpected_lookup',
             record['contract']['binding_label'], 'boom_m' + str(record['methods'][2]['id'])]
    with tempfile.TemporaryDirectory(dir=directory, prefix='array-abi-') as tmp:
        path = Path(tmp)
        (path / 'peers.asm').write_text(source, encoding='ascii')

        def execute(*command):
            subprocess.run(command, cwd=path, stdin=subprocess.DEVNULL, check=True, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW)

        runtime = peers.ROOT / 'native/runtime'
        sources = [runtime / (name + '.asm') for name in ('heap', 'objects', 'typed_arrays')]
        for asm in [*sources, path / 'peers.asm']:
            execute(tools / 'ml64.exe', '/nologo', '/c', '/Fo' + asm.stem + '.obj', asm)
        execute(tools / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/machine:x64',
                '/out:bridge.dll', 'peers.obj', *(asm.stem + '.obj' for asm in sources), kernel32,
                *(unit['object']['path'] for unit in (code, bank, target)), *helpers,
                *('/export:' + name for name in names))
        dll = C.WinDLL(str(path / 'bridge.dll'))
        try:
            return _exercise(dll, record, target['UID'], tag, bool(helpers))
        finally:
            FreeLibrary(dll._handle)
