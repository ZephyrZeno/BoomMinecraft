"""Run both generated Function objects through the translated registry caller.

The caller, identity function, generated methods and stack check are production
objects. The codec consumer, other Java callees, heap, cast and trace services
are test peers. No registry initialization or game launch is inferred.
"""
import ctypes as C
from pathlib import Path
import subprocess
import tempfile

import normal_lambda_initializer_native as peers
from normal_lambda_integer_constructor_native import Context, Q


COMPOSE = 0x20000001
MATERIALIZE = 0x20000002


def _peers(imports, records, lookup, compose, bound):
    hooks = {lookup, compose, bound, 'boom_exception_materialize', 'boom_field_address'}
    assert hooks <= imports and len(hooks) == 5
    text = peers.fixture(sorted(imports - hooks), records)
    assert text.endswith('END\n')
    # Distinct references expose swapped arguments even when the caller and
    # the codec each reuse one object across several calls.
    return text[:-4] + f'''.data
ALIGN 16
PUBLIC test_values
test_values QWORD 8 DUP(0)
PUBLIC test_arguments
test_arguments QWORD 3 DUP(0)
.code
PUBLIC {lookup}
{lookup} PROC
 mov r10,rcx
 mov r8,QWORD PTR [rdx]
 xor r9d,r9d
 lea rax,test_values
 mov r11d,{int(lookup[6:])}
 jmp test_record_return
{lookup} ENDP
PUBLIC {compose}
{compose} PROC
 mov r10,rcx
 mov r8,QWORD PTR [rdx]
 mov r9,QWORD PTR [rdx+8]
 mov QWORD PTR [test_arguments],r8
 mov QWORD PTR [test_arguments+8],r9
 mov rax,QWORD PTR [rdx+16]
 mov QWORD PTR [test_arguments+16],rax
 lea rax,test_values+8
 mov r11d,{COMPOSE}
 jmp test_record_return
{compose} ENDP
PUBLIC {bound}
{bound} PROC
 mov r10,rcx
 mov r8,QWORD PTR [rdx]
 mov r9,QWORD PTR [rdx+8]
 lea rax,test_values+16
 mov r11d,{int(bound[6:])}
 jmp test_record_return
{bound} ENDP
PUBLIC boom_exception_materialize
boom_exception_materialize PROC
 mov r10,rcx
 xor eax,eax
 mov r11d,{MATERIALIZE}
 jmp test_record_return
boom_exception_materialize ENDP
PUBLIC boom_field_address
boom_field_address PROC
 xor r10d,r10d
 xor eax,eax
 mov r11d,0FFFFFFFFh
 jmp test_record_return
boom_field_address ENDP
END
'''


def _exercise(dll, records, caller, lookup, identity, bound):
    fields = {name: Q.in_dll(dll, 'test_' + name)
              for name in ('count', 'fail_event', 'fail_kind', 'fail_pending', 'alloc_index')}
    events = (Q * 256).in_dll(dll, 'test_events')
    cells = (Q * 3).in_dll(dll, 'test_arguments')
    values = C.addressof((Q * 8).in_dll(dll, 'test_values'))
    heap = C.addressof((Q * 512).in_dll(dll, 'test_allocations'))
    first, second = (r['methods'][2]['id'] for r in records)

    def invoke(uid, *args, depth=3, fault=0, kind=0, pending=0):
        assert fields['alloc_index'].value < 250
        for key, value in [('count', 0), ('fail_event', fault), ('fail_kind', kind), ('fail_pending', pending)]:
            fields[key].value = value
        fn = getattr(dll, f'boom_m{uid}')
        fn.argtypes = (C.POINTER(Context), C.POINTER(Q))
        fn.restype = Q
        ctx = Context(depth=depth)
        result = fn(C.byref(ctx), (Q * len(args))(*args))
        assert ctx.depth == depth and fields['count'].value < 64
        rows = [tuple(events[i * 4:i * 4 + 4]) for i in range(fields['count'].value)]
        assert all(row[0] != 0xffffffff for row in rows)
        return result, ctx, rows

    handles = []
    for index, depth in enumerate((3, 128)):
        registry = values + 24 + index * 8
        result, ctx, rows = invoke(caller, registry, depth=depth)
        assert result == values + 8 and not ctx.kind and not ctx.pending
        assert [r[1] for r in rows if r[0] == lookup] == [registry]
        assert [r[0] for r in rows if r[0] in (lookup, COMPOSE, bound)] == [lookup, COMPOSE]
        codec, plain, captured = cells
        assert codec == values and plain == heap + index * 32 and captured == plain + 16
        assert Q.from_address(captured).value == registry
        handles.append((registry, plain, captured))
    assert fields['alloc_index'].value == 4
    cast = peers.HELPERS['runtime_cast']
    enter = peers.HELPERS['trace_enter']
    for registry, plain, captured in reversed(handles):
        for argument in (0, values + 48):
            result, ctx, rows = invoke(first, plain, argument)
            assert result == argument and not ctx.kind and not ctx.pending
            assert [r[1] for r in rows if r[0] == enter] == [first, identity]
            assert not any(r[0] == bound for r in rows)
            result, ctx, rows = invoke(second, captured, argument)
            assert result == values + 16 and not ctx.kind and not ctx.pending
            assert [r[1:3] for r in rows if r[0] == bound] == [(registry, argument)]
            assert [r[1] for r in rows if r[0] == enter] == [second]

    # Fail each call independently, including both allocations. The test
    # peer still returns a valid pointer alongside either exception form.
    allocate = peers.HELPERS['object_new']
    cases = [(caller, (registry,), [lookup, allocate, allocate, COMPOSE]),
             (second, (captured, values + 48), [cast, bound])]
    injected = 0
    for uid, args, stages in cases:
        _, _, normal = invoke(uid, *args)
        events_to_fail = [(i, r[0]) for i, r in enumerate(normal, 1) if r[0] in stages]
        assert [stage for _, stage in events_to_fail] == stages
        for index, (event, stage) in enumerate(events_to_fail):
            for kind, pending in ((7, 0), (0, 0x100000009)):
                result, ctx, failed = invoke(uid, *args, fault=event, kind=kind, pending=pending)
                assert not result and (ctx.kind, ctx.pending) == (kind, pending), (
                    uid, stage, kind, pending, bool(result), ctx.kind, ctx.pending, [r[0] for r in failed])
                assert failed[event - 1][0] == stage
                assert [r[0] for r in failed if r[0] in stages] == stages[:index + 1]
                injected += 1
    result, ctx, rows = invoke(caller, 0)
    assert not result and (ctx.kind, ctx.pc, ctx.method) == (4, 1, caller)
    assert not any(r[0] in (lookup, COMPOSE) for r in rows)
    result, ctx, rows = invoke(caller, registry, depth=256)
    assert not result and ctx.kind == 10 and ctx.method == caller and not rows
    return dict(original_methods=[caller, identity], generated_methods=[m['id'] for g in records for m in g['methods']],
                registries=len(handles), callback_calls=8, injected_failures=injected,
                null_receiver_checked=True, stack_limit_checked=True, original_codec_executed=False,
                runtime_services_replaced=True, server_executed=False, full_game_ready=False)


def run(records, calls, units, stack_helper, imports, directory, tools, kernel32):
    """Link the actual stack-guarded COFF objects with controlled external calls."""
    if not __debug__:
        raise RuntimeError('Native ABI tests require assertions')
    from _ctypes import FreeLibrary
    assert Path(directory).resolve().is_relative_to(peers.ROOT / '.boom')
    static, captured = (r['contract'] for r in records)
    assert not static['captures'] and captured['captures'] == ['L' + captured['host']['name'] + ';']
    assert [c['implementation']['reference_kind'] for c in (static, captured)] == [6, 9]
    assert all(c['sam_name'] == 'apply' and c['interface']['name'] == 'java/util/function/Function'
               for c in (static, captured))
    lookup, plain, bound_site, compose = calls
    caller = lookup['caller']
    assert all(r['caller'] == caller for r in calls) and [r['PC'] for r in calls] == [1, 6, 12, 17]
    assert [plain['label'], bound_site['label']] == [static['binding_label'], captured['binding_label']]
    lookup_id = int(lookup['label'][6:])
    identity, bound = (r['implementation_member']['method'] for r in (static, captured))
    assert 'boom_m' + str(identity) not in imports and 'boom_java_check_deep_stack' not in imports
    objects = [u['object'] for u in units] + [stack_helper]
    assert all(u['complete_COFF_equal'] for u in units)
    assert all(peers.artifact(o['path']) == o for o in objects)
    windows = {'GetCurrentThreadStackLimits', 'GetLastError', 'SetLastError'}
    assert windows <= imports and kernel32.name.lower() == 'kernel32.lib'
    with tempfile.TemporaryDirectory(dir=directory, prefix='registry-abi-') as tmp:
        path = Path(tmp)
        source = _peers(imports - windows, records, lookup['label'], compose['label'], 'boom_m' + str(bound))
        (path / 'peers.asm').write_text(source, encoding='ascii')
        names = ['test_' + k for k in ('count', 'fail_event', 'fail_kind', 'fail_pending', 'alloc_index',
                                       'allocations', 'events', 'values', 'arguments')]
        names.append(f'boom_m{caller}')
        names.extend('boom_m' + str(r['methods'][2]['id']) for r in records)
        for command in ([tools / 'ml64.exe', '/nologo', '/c', '/Fopeers.obj', 'peers.asm'],
                        [tools / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/machine:x64',
                         '/out:bridge.dll', 'peers.obj', kernel32, *(o['path'] for o in objects),
                         *('/export:' + name for name in names)]):
            subprocess.run(command, cwd=path, stdin=subprocess.DEVNULL, check=True, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        dll = C.WinDLL(str(path / 'bridge.dll'))
        try:
            return _exercise(dll, records, caller, lookup_id, identity, bound)
        finally:
            FreeLibrary(dll._handle)
