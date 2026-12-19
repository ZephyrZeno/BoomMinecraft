"""Run the emitted holdsLock adapter against the real Win64 heap and monitors."""
import ctypes as C
import threading
import time
import unittest


P, U, Q = C.c_void_p, C.c_uint32, C.c_uint64


class Context(C.Structure):
    _fields_ = [('kind', U), ('pc', U), ('method', U), ('depth', U), ('pending', Q), ('reserved', Q)]


def _proc(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.argtypes, fn.restype = args, result
    return fn


def verify(runtime, module, uid):
    """The fixture DLL exports the exact native tail, service and writable heap cell."""
    checks = unittest.TestCase()
    equal = checks.assertEqual
    cell = P.in_dll(module, 'boom_heap_ptr')
    query = _proc(module, f'boom_m{uid}_native', Q, P, P)
    service = _proc(module, 'boom_thread_holds_lock', Q, P, P, P, U)
    enter = _proc(runtime, 'boom_monitor_enter', U, P, P, P)
    leave = _proc(runtime, 'boom_monitor_exit', U, P, P, P)
    destroy = _proc(runtime, 'boom_heap_destroy', U, P)
    alloc = _proc(runtime, 'boom_heap_alloc', P, P, Q, U, Q)
    create = _proc(runtime, 'boom_heap_create', P, Q)
    heap = create(1 << 20)
    checks.assertTrue(heap)
    checks.assertIsNone(cell.value)
    cell.value = heap
    object_tag = Q(1)
    obj, other = [alloc(heap, 8, 0, C.addressof(object_tag)) for _ in range(2)]
    checks.assertTrue(obj and other and obj != other)
    cases = []

    def state():
        # While ownership is stable a query must not change any node, waiter
        # count, active acquisition, free list or registry lock word.
        head = Q.from_address(heap + 96).value
        nodes = []
        while head:
            checks.assertLess(len(nodes), 3)
            nodes.append(C.string_at(head, 32))
            head = Q.from_address(head + 8).value
        return C.string_at(heap + 96, 32), nodes

    def ask(name, value, expected, kind=0, pending=0):
        slot = Q(value)
        ctx = Context(pending, 17, 73, 2, 0, 0)
        before = state()
        equal(query(C.byref(ctx), C.byref(slot)), expected, name)
        equal(bytes(ctx), bytes(Context(kind, 17, 73, 2, 0, 0)), name)
        equal(slot.value, value)
        equal(state(), before, name)
        cases.append(name)

    def monitor(action, value):
        ctx = Context()
        equal(action(heap, value, C.byref(ctx)), 0)
        equal(ctx.kind, 0)

    def worker(fn):
        errors = []

        def run():
            try:
                fn()
            except BaseException as error:
                errors.append(error)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()

        def join():
            thread.join(10)
            checks.assertFalse(thread.is_alive(), 'Monitor query or release did not return')
            if errors:
                raise errors[0]

        return join

    ask('unlocked', obj, 0)
    ask('null_reference', 0, 0, kind=4)
    ask('pending_exception', 0, 0, kind=20, pending=20)
    ask('unaligned_reference', obj + 1, 0, kind=7)
    ctx, slot = Context(), Q(obj)
    equal(query(None, C.byref(slot)), 0)
    equal(query(C.byref(ctx), None), 0)
    equal(ctx.kind, 7)
    cases.append('missing_arguments')
    ctx = Context()
    equal(service(C.byref(ctx), C.byref(slot), C.byref(cell), 1), 0)
    equal(ctx.kind, 7)
    cases.append('unknown_operation')

    monitor(enter, obj)
    ask('owner', obj, 1)
    ask('different_object', other, 0)
    monitor(enter, obj)
    monitor(enter, other)
    ask('recursive_below_list_head', obj, 1)
    ask('second_lock', other, 1)
    worker(lambda: ask('other_thread', obj, 0))()
    monitor(leave, other)
    monitor(leave, obj)
    ask('still_held_after_one_exit', obj, 1)

    def transfer():
        monitor(enter, obj)
        try:
            ask('new_owner', obj, 1)
            acquired.set()
            checks.assertTrue(release.wait(10))
        finally:
            monitor(leave, obj)

    acquired, release = threading.Event(), threading.Event()
    join = worker(transfer)
    try:
        deadline = time.monotonic() + 10
        while Q.from_address(heap + 112).value != 2 and time.monotonic() < deadline:
            time.sleep(0.001)
        equal(Q.from_address(heap + 112).value, 2)
        ask('owner_with_waiter', obj, 1)
        monitor(leave, obj)
        checks.assertTrue(acquired.wait(10))
        ask('former_owner', obj, 0)
    finally:
        release.set()
        join()
    ask('released', obj, 0)
    monitor(enter, other)
    ask('reused_node_old_object', obj, 0)
    ask('reused_node_new_object', other, 1)
    monitor(leave, other)
    equal(Q.from_address(heap + 112).value, 0)
    equal(Q.from_address(heap + 96).value, 0)
    cell.value = None
    ask('missing_heap', obj, 0, kind=7)
    equal(destroy(heap), 1)
    return cases
