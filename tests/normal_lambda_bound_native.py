"""Exercise actual generated Win64 closures against the assembly runtime.

Only the original Java callees are replaced with test observers. The generated
factory, constructor, SAM, failure cells and their machine code are unmodified.
This does not provide evidence of an invocation by a running game.
"""
import ctypes as C
import re
import unittest


P, U, Q = C.c_void_p, C.c_uint32, C.c_uint64


class Context(C.Structure):
    _fields_ = [('kind', U), ('pc', U), ('method', U), ('depth', U), ('pending', Q), ('plan', Q)]


def _ids(symbols, prefix):
    return sorted(int(m[1]) for name in symbols if (m := re.fullmatch(prefix + r'(\d+)', name)))


def fixture(records, imports):
    """Build a minimal type map, ready original classes and a real TLS frame pool."""
    types = _ids(imports, 'boom_t')
    owners = _ids(imports, 'boom_class')
    rows = [m for r in records for m in r['methods']]
    assert [m['id'] for m in rows] == _ids(imports, 'boom_trace_method')
    assert len(types) < 16384
    # Use dense local ordinals in the fixture runtime map. The loaded Class
    # and method symbols match the proposed generated objects without rebasing.
    tags = {cid: 0x150000 + i for i, cid in enumerate(types)}
    data = ['option casemap:none', '.data', 'ALIGN 8', 'PUBLIC boom_heap_ptr', 'boom_heap_ptr QWORD 0',
            'PUBLIC test_call', 'test_call QWORD 0', 'PUBLIC test_mode', 'test_mode DWORD 0', 'ALIGN 8',
            'PUBLIC test_argv', 'test_argv QWORD 16 DUP(0)', 'PUBLIC boom_trace_pool',
            'boom_trace_pool DWORD 05452504Ch,3,0,0,' + str(len(rows)) + ',0',
            ' QWORD OFFSET test_frames,0,0', 'test_frames LABEL BYTE']
    for m in rows:
        data.extend([f'EXTERN boom_t{m["class_id"]}:BYTE'] if m['name'] == '<init>' else [])
        data.extend([f'PUBLIC boom_trace_method{m["id"]}',
                     f'boom_trace_method{m["id"]} DWORD {m["id"]},{m["frame_flags"]}',
                     f' QWORD OFFSET boom_t{m["class_id"]}', f' DWORD {m["code_length"]},{m["class_id"]}', ' QWORD 0'])
    for cid in owners:
        data.extend([f'PUBLIC boom_class{cid}', f'boom_class{cid} DWORD 0434C4153h,2,2,0', ' QWORD 6 DUP(0)'])
    for cid in types:
        data.extend([f'PUBLIC boom_t{cid}', f'boom_t{cid} DWORD 054595045h,1,1,0', ' QWORD 0,0,0'])
    data.extend(['PUBLIC boom_runtime_type_map', f'boom_runtime_type_map DWORD 052545950h,1,{len(types)},{len(types)}',
                 ' QWORD OFFSET test_types,0', 'test_types LABEL BYTE'])
    for i, cid in enumerate(types):
        data.extend([f' QWORD {tags[cid]},OFFSET boom_t{cid}', f' DWORD {i},0', ' QWORD 8', ' DWORD 0,0'])
    obj, = {g['object_constructor']['method'] for g in records}
    data.extend(['.code', f'PUBLIC boom_m{obj}', f'boom_m{obj} PROC', ' xor eax,eax', ' ret', f'boom_m{obj} ENDP'])
    targets = {}
    for g in records:
        plan = g['contract']
        uid = plan['implementation_member']['method']
        argc = len(plan['implementation_arguments'])
        assert 0 <= argc <= 16 and targets.setdefault(uid, argc) == argc
    assert sorted([obj, *targets]) == _ids(imports, 'boom_m')
    for uid, arity in targets.items():
        data.extend([f'PUBLIC boom_m{uid}', f'boom_m{uid} PROC', f' mov QWORD PTR [test_call],{uid}'])
        for index in range(arity):
            data.extend([f' mov rax,QWORD PTR [rdx+{8*index}]', f' mov QWORD PTR [test_argv+{8*index}],rax'])
        data.extend([' cmp DWORD PTR [test_mode],0', f' je test_ok_{uid}', ' mov DWORD PTR [rcx],37',
                     ' mov QWORD PTR [rcx+16],12345', f'test_ok_{uid}:', ' mov rax,QWORD PTR [test_argv]', ' ret',
                     f'boom_m{uid} ENDP'])
    return '\n'.join([*data, 'END', '']), tags


def _proc(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = args, result
    return fn


def verify(runtime, module, records, tags):
    """Drive all bound methods, including interleaved int and reference captures."""
    checks = unittest.TestCase()
    eq = checks.assertEqual
    create = _proc(runtime, 'boom_heap_create', P, Q)
    destroy = _proc(runtime, 'boom_heap_destroy', U, P)
    alloc = _proc(runtime, 'boom_heap_alloc', P, P, Q, U, Q)
    release = _proc(runtime, 'boom_trace_release', U, P)
    pool = (Q * 6).in_dll(module, 'boom_trace_pool')
    cell = P.in_dll(module, 'boom_heap_ptr')
    call = Q.in_dll(module, 'test_call')
    mode = U.in_dll(module, 'test_mode')
    argv = (Q * 16).in_dll(module, 'test_argv')
    cases = []
    heap = create(1 << 20)
    checks.assertTrue(heap)
    cell.value = heap

    def invoke(name, values, ctx):
        fn = _proc(module, name, Q, P, P)
        result = fn(C.byref(ctx), (Q * len(values))(*values))
        eq(ctx.depth, 0)
        eq(pool[4], 0)
        return result

    try:
        for g in records:
            plan = g['contract']
            if plan['implementation']['reference_kind'] != 7:
                continue
            uid = plan['implementation_member']['method']
            types = {row['descriptor']: row['host_type_id'] for row in plan['reference_loader_constraints']}

            def reference(desc):
                value = alloc(heap, 8, 0, tags[types[desc]])
                checks.assertTrue(value)
                return value

            fields = g['layout']['fields']
            sam = 'boom_m' + str(g['methods'][2]['id'])
            factory = plan['binding_label']
            args = [reference(t) for t in plan['instantiated_arguments']]
            ints = [0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x81234567] if 'I' in plan['captures'] else [None]
            for number in ints:
                values = [(0xabcdef01 << 32) | number if t == 'I' else reference(t) for t in plan['captures']]
                expected = [v if f['reference'] else v & 0xffffffff for f, v in zip(fields, values, strict=True)]
                ctx = Context()
                call.value = 0
                closure = invoke(factory, values, ctx)
                eq((ctx.kind, ctx.pending, call.value), (0, 0, 0))
                checks.assertTrue(closure)
                eq(U.from_address(closure - 20).value, g['layout']['reference_prefix'])
                eq(Q.from_address(closure - 16).value, g['layout']['payload_bytes'])
                for f, x in zip(fields, expected, strict=True):
                    eq((Q if f['reference'] else U).from_address(closure + f['offset']).value, x)
                result = invoke(sam, [closure, *args], ctx)
                eq((ctx.kind, ctx.pending, call.value), (0, 0, uid))
                eq(argv[:len(expected)+len(args)], expected + args)
                eq(result, 0 if plan['sam_result'] == 'V' else values[0])
                cases.append((uid, 'roundtrip', number))
            call.value = 0
            ctx = Context()
            eq(invoke(sam, [0, *args], ctx), 0)
            eq((ctx.kind, call.value), (4, 0))
            cases.append((uid, 'null_closure'))
            ctx = Context()
            empty = invoke(factory, [0, *values[1:]], ctx)
            checks.assertTrue(empty)
            eq(invoke(sam, [empty, *args], ctx), 0)
            eq((ctx.kind, call.value), (4, 0))
            cases.append((uid, 'null_bound_receiver'))
            ctx = Context(pending=99)
            eq(invoke(sam, [closure, *args], ctx), 0)
            eq((ctx.kind, ctx.pending, call.value), (0, 99, 0))
            cases.append((uid, 'incoming_pending'))
            ctx = Context()
            mode.value = 1
            eq(invoke(sam, [closure, *args], ctx), 0)
            eq((ctx.kind, ctx.pending, call.value), (37, 12345, uid))
            mode.value = 0
            cases.append((uid, 'callee_failure'))
    finally:
        cell.value = None
        eq(release(C.byref(pool)), 0)
        eq(destroy(heap), 1)
    checks.assertTrue(cases)
    return cases
