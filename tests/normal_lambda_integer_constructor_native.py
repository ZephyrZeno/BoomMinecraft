"""Run emitted unboxing constructor callbacks with controlled x64 ABI peers.

The two production objects are linked intact. The heap, tracing, type checks,
the wrapper method and the original constructor are test doubles. This checks argument
flow, result ownership and exception exits, without claiming a game launch.
"""
import ctypes as C
from pathlib import Path
import subprocess
import tempfile

import normal_lambda_initializer_native as peers


Q = C.c_uint64
D = C.c_uint32


class Context(C.Structure):
    _fields_ = [('kind', D), ('pc', D), ('method', D), ('depth', D), ('pending', Q), ('aux', Q)]


def _exercise(dll, record):
    contract = record['contract']
    boolean = contract['implementation_arguments'][0] == 'Z'
    floating = contract['implementation_arguments'][:2] == ['F', 'F']
    constructor = contract['implementation_member']['method']
    unbox = contract['constructor_unbox']['member']['method']
    fields = {n: Q.in_dll(dll, 'test_' + n) for n in
              ('count', 'fail_event', 'fail_kind', 'fail_pending', 'alloc_index', 'ctor_rax')}
    events = (Q * 256).in_dll(dll, 'test_events')
    observed = (Q * 16).in_dll(dll, 'test_integer_args')

    def invoke(which, ctx, argv):
        fn = getattr(dll, 'boom_m' + str(record['methods'][which]['id']))
        fn.argtypes = (C.POINTER(Context), C.POINTER(Q))
        fn.restype = Q
        return fn(C.byref(ctx), argv)

    ctx = Context(depth=3)
    closure = invoke(1, ctx, None)
    assert closure and ctx.depth == 3 and ctx.kind == ctx.pending == 0
    assert not any(events[i * 4] in (constructor, unbox) for i in range(fields['count'].value))

    def call(values, *, null=None, fault=0, kind=0, pending=0):
        # Poison the unused high half of each mock wrapper result.
        slots = [Q((0x5a5a5a5a << 32) | (n & 0xffffffff)) for n in values]
        cells = [0 if i == null else C.addressof(slot) for i, slot in enumerate(slots)]
        ctx = Context(depth=3)
        for key, value in [('count', 0), ('fail_event', fault), ('fail_kind', kind),
                           ('fail_pending', pending), ('alloc_index', 8)]:
            fields[key].value = value
        result = invoke(2, ctx, (Q * (1 + len(cells)))(closure, *cells))
        assert ctx.depth == 3 and fields['count'].value < 64
        rows = [tuple(events[i * 4:i * 4 + 4]) for i in range(fields['count'].value)]
        return result, ctx, rows, cells

    vectors = [(-2147483648, 2147483647), (2147483647, -2147483648), (-1, 0), (0, -1), (73, 73)]
    if boolean:
        vectors = [(0, 17), (1, 17), (0xfffffffe, 19), (0xffffffff, 19)]
    elif floating:
        # Compare bit patterns directly, including signed zero, subnormals and NaN payloads.
        vectors = [(0x00000000, 0x80000000, 1), (0xbf800000, 0x3fc00000, 2),
                   (0x00000001, 0x807fffff, 3), (0x7f800000, 0xff800000, 4),
                   (0x7fc12345, 0xffa00007, 5)]
    for values in vectors:
        result, ctx, rows, cells = call(values)
        assert ctx.kind == ctx.pending == 0
        receivers = cells[:1] if boolean else cells[:2]
        assert [r[0] for r in rows if r[0] in (unbox, constructor)] == [unbox] * len(receivers) + [constructor]
        assert [r[1] for r in rows if r[0] == unbox] == receivers
        allocation, = [r[3] for r in rows if r[0] == peers.HELPERS['object_new']]
        assert result == allocation == observed[0] and result != fields['ctor_rax'].value
        expected = [values[0] & 1, cells[1]] if boolean else [Q(n).value for n in values]
        if floating:
            expected = [values[0], values[1], cells[2]]
        assert observed[1:1 + len(expected)] == expected
    reference = rows
    for index in range(len(vectors[0])):
        result, ctx, rows, _ = call((1, 2, 3) if floating else (1, 2), null=index)
        if (boolean and index == 1) or (floating and index == 2):
            assert result == observed[0] != 0 and ctx.kind == ctx.pending == 0
            assert observed[1:index + 2] == ([1, 2, 0] if floating else [1, 0])
            assert [r[0] for r in rows if r[0] in (unbox, constructor)] == [unbox] * index + [constructor]
            continue
        assert result == 0 and ctx.kind == 4 and ctx.pending == 0
        assert [r[0] for r in rows if r[0] in (unbox, constructor)] == [unbox] * index
        assert ctx.pc == (9, 17)[index] and ctx.method == record['methods'][2]['id']

    faults = 0
    for step, row in enumerate(reference, 1):
        if row[0] in (peers.HELPERS['heap_contains'], peers.HELPERS['trace_leave']):
            continue
        for kind, pending in [(13, 0), (0, 0xabcdef)]:
            result, ctx, rows, _ = call(vectors[-1], fault=step, kind=kind, pending=pending)
            assert result == 0 and (ctx.kind, ctx.pending) == (kind, pending)
            assert (ctx.pc, ctx.method) == (0xabcdef, 0x12345678)
            assert [r[0] for r in rows[:step]] == [r[0] for r in reference[:step]]
            assert all(r[0] == peers.HELPERS['trace_leave'] for r in rows[step:])
            faults += 1
    assert faults >= 10
    if floating:
        return dict(float_bit_pairs=len(vectors), null_wrappers_rejected=2, null_reference_forwarded=True,
                    exceptional_exits=faults, generated_code_executed=True,
                    original_callees_executed=False, full_game_ready=False)
    if boolean:
        return dict(boolean_reference_pairs=len(vectors), null_wrapper_rejected=True, null_reference_forwarded=True,
                    exceptional_exits=faults, generated_code_executed=True,
                    original_callees_executed=False, full_game_ready=False)
    return dict(signed_pairs=len(vectors), null_arguments=2, exceptional_exits=faults,
                generated_code_executed=True, original_callees_executed=False, full_game_ready=False)


def run(record, code, bank, directory, tools):
    """Run against one previously checked compiler pair under the ignored test directory."""
    if not __debug__:
        raise RuntimeError('Native ABI tests require assertions')
    from _ctypes import FreeLibrary
    assert Path(directory).resolve().is_relative_to(peers.ROOT / '.boom')
    args = record['contract']['implementation_arguments']
    assert (args == ['I', 'I'] or (args[:-1] in (['Z'], ['F', 'F']) and args[-1].startswith(('L', '['))))
    assert record['contract']['sam_name'] == 'apply' and not record['contract']['captures']
    for unit in (code, bank):
        assert unit['complete_COFF_equal']
        for key in ('object', 'canonical_object', 'assembly', 'canonical_assembly'):
            assert peers.artifact(unit[key]['path']) == unit[key]
    with tempfile.TemporaryDirectory(dir=directory, prefix='integer-abi-') as tmp:
        path = Path(tmp)
        source = path / 'peers.asm'
        source.write_text(peers.fixture(code['imports'], [record]), encoding='ascii')
        names = ['test_' + name for name in ('count', 'fail_event', 'fail_kind', 'fail_pending',
                                              'alloc_index', 'ctor_rax', 'events', 'integer_args')]
        names.extend('boom_m' + str(m['id']) for m in record['methods'])
        commands = [
            [tools / 'ml64.exe', '/nologo', '/c', '/Fopeers.obj', 'peers.asm'],
            [tools / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/machine:x64',
             '/out:bridge.dll', 'peers.obj', code['object']['path'], bank['object']['path'],
             *('/export:' + name for name in names)],
        ]
        for command in commands:
            subprocess.run(command, cwd=path, stdin=subprocess.DEVNULL, check=True, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        dll = C.WinDLL(str(path / 'bridge.dll'))
        try:
            return _exercise(dll, record)
        finally:
            FreeLibrary(dll._handle)
