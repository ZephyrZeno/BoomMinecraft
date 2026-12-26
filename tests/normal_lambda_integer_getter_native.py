"""Run a translated final int getter and its boxed Function on Windows x64.

The getter and lambda methods are real compiler output. The field lookup,
Integer.valueOf, heap, cast, class initialization and trace helpers are test
peers. This deliberately tests the ABI in isolation, outside the game.
"""
import ctypes as C
from pathlib import Path
import re
import subprocess
import tempfile

import normal_lambda_initializer_native as peers
from normal_lambda_integer_constructor_native import Context, Q


FIELD = 0x20000001
MATERIALIZE = 0x20000002


def _peers(record, imports, field, box):
    hooks = {field, box, 'boom_exception_materialize'}
    assert hooks <= imports and re.fullmatch(r'boom_field_map[0-9]+', field)
    source = peers.fixture(sorted(imports - hooks), [record])
    assert source.endswith('END\n')
    # The synthetic receiver stores a poisoned high word next to its int.
    # The boxing peer records the entire argument and returns a distinct reference.
    return source[:-4] + f'''PUBLIC {field}
{field} PROC
 mov r10,rdx
 mov r8,rcx
 xor r9d,r9d
 lea rax,[rcx+8]
 mov r11d,{FIELD}
 jmp test_record_return
{field} ENDP
PUBLIC {box}
{box} PROC
 mov r10,rcx
 mov r8,QWORD PTR [rdx]
 xor r9d,r9d
 mov QWORD PTR [test_box],r8
 lea rax,test_box
 mov r11d,{int(box[6:])}
 jmp test_record_return
{box} ENDP
PUBLIC boom_exception_materialize
boom_exception_materialize PROC
 mov r10,rcx
 xor r8d,r8d
 xor r9d,r9d
 xor eax,eax
 mov r11d,{MATERIALIZE}
 jmp test_record_return
boom_exception_materialize ENDP
END
'''


def _exercise(dll, record, policy=None):
    plan = record['contract']
    getter = plan['implementation_member']['method']
    wrapper = plan['integer_adapter']['member']['method']
    bridge = record['methods'][2]['id']
    helpers = peers.HELPERS
    fields = {n: Q.in_dll(dll, 'test_' + n) for n in
              ('count', 'fail_event', 'fail_kind', 'fail_pending', 'box')}
    events = (Q * 256).in_dll(dll, 'test_events')

    def invoke(label, ctx, argv):
        fn = getattr(dll, label)
        fn.argtypes = (C.POINTER(Context), C.POINTER(Q))
        fn.restype = Q
        return fn(C.byref(ctx), argv)

    ctx = Context(depth=3)
    closure = invoke(plan['binding_label'], ctx, None)
    assert closure and ctx.depth == 3 and ctx.kind == ctx.pending == 0
    assert not any(events[i * 4] in (FIELD, wrapper) for i in range(fields['count'].value))

    def call(n, *, fault=0, kind=0, pending=0, depth=3):
        receiver = (Q * 2)(0x12345678, 0x5a5a5a5a00000000 | ((n or 0) & 0xffffffff))
        ptr = C.addressof(receiver) if n is not None else 0
        ctx = Context(depth=depth)
        for key, value in [('count', 0), ('fail_event', fault), ('fail_kind', kind), ('fail_pending', pending)]:
            fields[key].value = value
        result = invoke('boom_m' + str(bridge), ctx, (Q * 2)(closure, ptr))
        assert ctx.depth == depth and fields['count'].value < 64
        rows = [tuple(events[i * 4:i * 4 + 4]) for i in range(fields['count'].value)]
        return result, ctx, rows, ptr

    values = [-2147483648, -129, -128, -1, 0, 1, 127, 128, 2147483647]
    order = [helpers['runtime_cast'], FIELD, helpers['class_ensure32'], wrapper]
    for n in values:
        result, ctx, rows, ptr = call(n)
        assert result == C.addressof(fields['box']) != ptr and not (ctx.kind or ctx.pending)
        assert [r[0] for r in rows if r[0] in order] == order
        assert [r[1] for r in rows if r[0] == helpers['trace_enter']] == [bridge, getter]
        assert [r[1] for r in rows if r[0] in order[:2]] == [ptr, ptr]
        assert [r[1] for r in rows if r[0] == wrapper] == [Q(n).value] == [fields['box'].value]
    reference = rows
    result, ctx, rows, _ = call(None)
    assert not result and (ctx.kind, ctx.pending, ctx.pc, ctx.method) == (4, 0, 5, bridge)
    assert [r[0] for r in rows if r[0] in order] == order[:1]
    if policy is not None:
        # The guarded objects switch to the Windows stack check at fast_depth.
        # Exercise it in both methods before testing the hard Java limit.
        for depth in (policy['fast_depth'] - 1, policy['max_depth'] - 2):
            result, ctx, rows, _ = call(-9, depth=depth)
            assert result == C.addressof(fields['box']) and fields['box'].value == Q(-9).value
            assert not (ctx.kind or ctx.pending) and [r[0] for r in rows if r[0] in order] == order
    limit = policy['max_depth'] if policy else 128
    result, ctx, rows, _ = call(5, depth=limit - 1)
    assert not result and (ctx.kind, ctx.pending, ctx.pc, ctx.method) == (10, 0, 0, getter)
    assert [r[0] for r in rows if r[0] in order] == order[:1]
    faults = 0
    for step, row in enumerate(reference, 1):
        if row[0] not in order:
            continue
        for kind, pending in [(13, 0), (0, 0xabcdef)]:
            result, ctx, rows, _ = call(-1, fault=step, kind=kind, pending=pending)
            assert not result and (ctx.kind, ctx.pending) == (kind, pending)
            assert [r[0] for r in rows[:step]] == [r[0] for r in reference[:step]]
            assert all(r[0] in (helpers['trace_leave'], MATERIALIZE) for r in rows[step:])
            faults += 1
    assert faults == 8
    return dict(original_getter=getter, generated_bridge=bridge, signed_ints=len(values),
                null_receiver_rejected=True, depth_limit_checked=True, exceptional_exits=faults,
                original_boxing_executed=False, full_game_ready=False)


def run(record, units, directory, tools, *, stack=None):
    """Link actual factory, failure bank and field getter against controlled ABI peers."""
    from _ctypes import FreeLibrary
    plan = record['contract']
    getter = plan['implementation_member']
    box = 'boom_m' + str(plan['integer_adapter']['member']['method'])
    assert getter['descriptor'] == '()I' and plan['implementation']['reference_kind'] == 5
    assert not plan['captures'] and len(units) == 3
    exports = {s for u in units for s in u['exports']}
    imports = {s for u in units for s in u['imports']} - exports
    assert 'boom_m' + str(getter['method']) in exports and plan['binding_label'] in exports
    field, = [s for s in imports if s.startswith('boom_field_map')]
    objects = [u['object'] for u in units]
    assert all(u['complete_COFF_equal'] for u in units)
    libraries = []
    if stack is not None:
        helper, kernel32 = stack
        policy, other = [u['policy'] for u in units if u.get('policy')]
        assert all(policy[k] == other[k] for k in ('fast_depth', 'max_depth', 'min_remaining', 'helper_sha256'))
        assert 'boom_java_check_deep_stack' in imports and kernel32.name.lower() == 'kernel32.lib'
        imports.remove('boom_java_check_deep_stack')
        objects.append(helper)
        libraries.append(kernel32)
    assert all(peers.artifact(o['path']) == o for o in objects)
    with tempfile.TemporaryDirectory(dir=directory, prefix='getter-abi-') as tmp:
        path = Path(tmp)
        (path / 'peers.asm').write_text(_peers(record, imports, field, box), encoding='ascii')
        names = ['test_' + k for k in ('count', 'fail_event', 'fail_kind', 'fail_pending', 'box', 'events')]
        names.extend([plan['binding_label'], 'boom_m' + str(record['methods'][2]['id'])])
        for command in ([tools / 'ml64.exe', '/nologo', '/c', '/Fopeers.obj', 'peers.asm'],
                        [tools / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/machine:x64',
                         '/out:bridge.dll', 'peers.obj', *libraries, *(o['path'] for o in objects),
                         *('/export:' + name for name in names)]):
            subprocess.run(command, cwd=path, stdin=subprocess.DEVNULL, check=True, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        dll = C.WinDLL(str(path / 'bridge.dll'))
        try:
            if stack is None:
                return _exercise(dll, record)
            return _exercise(dll, record, policy)
        finally:
            FreeLibrary(dll._handle)
