"""Win64 execution checks for exact predicates and erased final references.

Reuse the managed heap, type map and call observers from the bound fixture.
Only test observers supply the Java bodies. All generated ASM is used verbatim.
"""
import ctypes as C
import unittest

from normal_lambda_bound_native import Context, P, Q, U, _proc, fixture as bound_fixture


def tested(plan):
    return plan['implementation']['reference_kind'] == 5 or plan['sam_result'] == 'Z'


def fixture(records, imports):
    # Some reference types only appear in exact capture slots, with no cast
    # that would import their type symbols. Allocate real objects for them too.
    types = set(imports)
    for g in records:
        if tested(g['contract']):
            types.update('boom_t' + str(t['host_type_id']) for t in g['contract']['reference_loader_constraints'])
    text, tags = bound_fixture(records, types)
    for g in records:
        plan = g['contract']
        if plan['sam_result'] != 'Z':
            continue
        uid = plan['implementation_member']['method']
        # Return the final int, including its non-boolean bits, from the
        # observer. The SAM alone must normalize the returned boolean.
        old = f'test_ok_{uid}:\n mov rax,QWORD PTR [test_argv]\n'
        offset = 8 * (len(plan['implementation_arguments']) - 1)
        if text.count(old) != 1:
            raise ValueError('Unique predicate observer required')
        text = text.replace(old, f'test_ok_{uid}:\n mov rax,QWORD PTR [test_argv+{offset}]\n')
    return text, tags


def verify(runtime, module, records, tags):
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
    heap = create(1 << 20)
    checks.assertTrue(heap)
    cell.value = heap
    cases = []

    def invoke(name, values, ctx):
        fn = _proc(module, name, Q, P, P)
        result = fn(C.byref(ctx), (Q * len(values))(*values) if values else None)
        eq(pool[4], 0)
        eq(ctx.depth, 0)
        return result

    def obj(cid):
        ref = alloc(heap, 8, 0, tags[cid])
        checks.assertTrue(ref)
        return ref

    try:
        for record in records:
            p = record['contract']
            if not tested(p):
                continue
            uid = p['implementation_member']['method']
            types = {row['descriptor']: row['host_type_id'] for row in p['reference_loader_constraints']}
            captures = p['captures']
            sam = 'boom_m' + str(record['methods'][2]['id'])
            predicate = p['sam_result'] == 'Z'
            inputs = [0, 1, 0x80000000, 0x7fffffff, 0xffffffff, 0xfffffffe] if predicate else [0]
            for x in inputs:
                ctx = Context()
                call.value = 0
                values = [(0xabcdef01 << 32) | ((x + i) & 0xffffffff) if t == 'I' else obj(types[t])
                          for i, t in enumerate(captures)]
                closure = invoke(p['binding_label'], values, ctx)
                eq((ctx.kind, ctx.pending, call.value), (0, 0, 0))
                checks.assertTrue(closure)
                layout = record['layout']
                eq(U.from_address(closure - 20).value, layout['reference_prefix'])
                eq(Q.from_address(closure - 16).value, layout['payload_bytes'])
                expected = []
                for field, value in zip(layout['fields'], values, strict=True):
                    expected.append(value if field['reference'] else value & 0xffffffff)
                    cell_type = Q if field['reference'] else U
                    eq(cell_type.from_address(closure + field['offset']).value, expected[-1])
                if predicate:
                    args = [0x8989898980000001 + i for i in range(len(p['sam_arguments']))]
                    args[-1] = (0xdeadbeef << 32) | x
                    expected += [value & 0xffffffff for value in args]
                else:
                    args = [obj(types[t]) for t in p['instantiated_arguments']]
                    expected += args
                result = invoke(sam, [closure, *args], ctx)
                eq((ctx.kind, ctx.pending, call.value), (0, 0, uid))
                eq(argv[:len(expected)], expected)
                eq(result, (x & 1) if predicate else (0 if p['sam_result'] == 'V' else expected[0]))
                cases.append((uid, 'roundtrip', x))
            call.value = 0
            ctx = Context()
            eq(invoke(sam, [0, *args], ctx), 0)
            eq((ctx.kind, call.value), (4, 0))
            cases.append((uid, 'null_closure'))
            if not predicate and not captures:
                ctx = Context()
                eq(invoke(sam, [closure, 0], ctx), 0)
                eq((ctx.kind, call.value), (4, 0))
                cases.append((uid, 'null_receiver'))
                other = next(cid for cid in tags if cid != p['implementation_member']['class_id'])
                ctx = Context()
                eq(invoke(sam, [closure, obj(other)], ctx), 0)
                checks.assertNotEqual(ctx.kind, 0)
                eq(call.value, 0)
                cases.append((uid, 'failed_cast'))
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
