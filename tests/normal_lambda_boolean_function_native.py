"""Run a generated boolean-capturing Function against controlled Windows x64 test peers."""
import ctypes as C
from pathlib import Path
import subprocess
import tempfile

import normal_lambda_initializer_native as peers
from normal_lambda_integer_constructor_native import Context, Q


def _peers(imports, record):
    # The test callee records both arguments and returns the reference unchanged.
    # The field-address export is present for reflection and should stay unused.
    uid = record['contract']['implementation_member']['method']
    target = f'boom_m{uid}'
    assert {target, 'boom_field_address'} <= set(imports)
    source = peers.fixture([n for n in imports if n not in (target, 'boom_field_address')], [record])
    assert source.endswith('END\n')
    return source[:-4] + f'''PUBLIC {target}
{target} PROC
 mov r10,rcx
 mov r8,QWORD PTR [rdx]
 mov r9,QWORD PTR [rdx+8]
 mov rax,r9
 mov r11d,{uid}
 jmp test_record_return
{target} ENDP
PUBLIC boom_field_address
boom_field_address PROC
 xor r10d,r10d
 xor eax,eax
 mov r11d,0FFFFFFFFh
 jmp test_record_return
boom_field_address ENDP
END
'''


def _exercise(dll, record):
    fields = {name: Q.in_dll(dll, 'test_' + name)
              for name in ('count', 'fail_event', 'fail_kind', 'fail_pending', 'alloc_index')}
    events = (Q * 256).in_dll(dll, 'test_events')
    allocation = (Q * 512).in_dll(dll, 'test_allocations')
    C.memset(C.addressof(allocation), 0xa5, C.sizeof(allocation))
    uid = record['contract']['implementation_member']['method']
    cast = peers.HELPERS['runtime_cast']

    def invoke(index, *cells, fault=0, kind=0, pending=0):
        for key, value in [('count', 0), ('fail_event', fault), ('fail_kind', kind), ('fail_pending', pending)]:
            fields[key].value = value
        fn = getattr(dll, 'boom_m' + str(record['methods'][index]['id']))
        fn.argtypes = (C.POINTER(Context), C.POINTER(Q))
        fn.restype = Q
        ctx = Context(depth=3)
        result = fn(C.byref(ctx), (Q * len(cells))(*cells))
        assert ctx.depth == 3 and fields['count'].value < 64
        rows = [tuple(events[i * 4:i * 4 + 4]) for i in range(fields['count'].value)]
        assert all(row[0] != 0xffffffff for row in rows)
        return result, ctx, rows

    handles = []
    for value in (0, 1, 0xfffffffffffffffe, 0xffffffffffffffff):
        ptr, ctx, rows = invoke(1, value)
        assert ptr == C.addressof(allocation) + 16 * len(handles)
        assert not ctx.kind and not ctx.pending and all(row[0] != uid for row in rows)
        assert C.string_at(ptr, 8) == bytes([value & 1]) + b'\xa5' * 7
        handles.append(ptr)
    reference = C.addressof(allocation) + 256
    for i, ptr in enumerate(reversed(handles)):
        for arg in (0, reference):
            result, ctx, rows = invoke(2, ptr, arg)
            assert result == arg and not ctx.kind and not ctx.pending
            assert [row[1:] for row in rows if row[0] == uid] == [((i + 1) & 1, arg, arg)]
            calls = [row[0] for row in rows]
            assert calls.count(cast) == 1 and calls.index(cast) < calls.index(uid)
    for stage in (cast, uid):
        for kind, pending in ((7, 0), (0, 0x100000009)):
            result, ctx, failed = invoke(2, handles[1], reference, fault=calls.index(stage) + 1,
                                         kind=kind, pending=pending)
            assert result == 0 and (ctx.kind, ctx.pending) == (kind, pending)
            assert sum(row[0] == uid for row in failed) == int(stage == uid)
    return dict(generated_code_executed=True, original_callees_executed=False, full_game_ready=False,
                captures=len(handles), calls=8, injected_failures=4)


def run(record, code, bank, directory, tools):
    """Link the two checked objects intact. Only the test DLL gets mock imports."""
    if not __debug__:
        raise RuntimeError('Native ABI tests require assertions')
    from _ctypes import FreeLibrary
    assert Path(directory).resolve().is_relative_to(peers.ROOT / '.boom')
    assert record['contract']['captures'] == ['Z'] and record['contract']['sam_name'] == 'apply'
    assert record['layout']['reference_prefix'] == 0 and record['layout']['payload_bytes'] == 1
    for unit in (code, bank):
        assert unit['complete_COFF_equal']
        for key in ('object', 'canonical_object', 'assembly'):
            assert peers.artifact(unit[key]['path']) == unit[key]
    with tempfile.TemporaryDirectory(dir=directory, prefix='boolean-abi-') as tmp:
        path = Path(tmp)
        (path / 'peers.asm').write_text(_peers(code['imports'], record), encoding='ascii')
        names = ['test_' + key for key in ('count', 'fail_event', 'fail_kind', 'fail_pending',
                                           'alloc_index', 'allocations', 'events')]
        names.extend('boom_m' + str(m['id']) for m in record['methods'])
        for command in ([tools / 'ml64.exe', '/nologo', '/c', '/Fopeers.obj', 'peers.asm'],
                        [tools / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/machine:x64',
                         '/out:bridge.dll', 'peers.obj', code['object']['path'], bank['object']['path'],
                         *('/export:' + name for name in names)]):
            subprocess.run(command, cwd=path, stdin=subprocess.DEVNULL, check=True, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        dll = C.WinDLL(str(path / 'bridge.dll'))
        try:
            return _exercise(dll, record)
        finally:
            FreeLibrary(dll._handle)
