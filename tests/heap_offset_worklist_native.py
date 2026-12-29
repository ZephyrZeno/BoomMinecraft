"""Exercise the actual x64 mark queue. Pass a freshly built boom-runtime.dll."""
import ctypes as C
from pathlib import Path
import sys


def verify(path):
    dll = C.WinDLL(str(Path(path).resolve(strict=True)))
    word, ptr = C.c_uint64, C.c_void_p

    def bind(name, result, *args):
        function = getattr(dll, 'boom_heap_' + name)
        function.argtypes, function.restype = args, result
        return function

    create = bind('create', ptr, word)
    allocate = bind('alloc', ptr, ptr, word, C.c_uint32, word)
    collect = bind('collect', C.c_int64, ptr, C.POINTER(ptr), word)
    contains = bind('contains', C.c_int, ptr, ptr)
    destroy = bind('destroy', C.c_int, ptr)
    if not __debug__ or C.sizeof(ptr) != 8:
        raise RuntimeError('Run with assertions enabled on Windows x64')
    # Include one-page heaps and multiple capacity boundaries.
    for pages in range(1, 19):
        budget = 4096 * pages
        heap = create(budget)
        assert heap
        try:
            capacity = budget - 128
            count = capacity // 32
            queue = word.from_address(heap + 32).value
            slots = word.from_address(heap + 40).value * 2
            assert word.from_address(heap + 16).value == capacity
            assert queue == heap + 128 + capacity and queue + slots * 4 == heap + budget
            assert slots == 0
            roots = (ptr * count)(*(allocate(heap, 0, 0, 1) for _ in range(count)))
            assert all(roots) and not allocate(heap, 0, 0, 1)
            assert collect(heap, roots, count) == 0
            assert all(word.from_address(root - 16).value == 0 for root in roots)
            assert all(contains(heap, root) for root in roots)
            assert collect(heap, None, 0) == count
            assert word.from_address(heap + 48).value == 0

            # A cycle, shared child, duplicate root and unreachable leaf.
            a, b, child, dead = (allocate(heap, 16, 2, 2) for _ in range(4))
            assert a and b and child and dead
            (ptr * 2).from_address(a)[:] = [b, child]
            (ptr * 2).from_address(b)[:] = [a, child]
            root = (ptr * 2)(a, a)
            assert collect(heap, root, 2) == 1
            assert all(contains(heap, item) for item in (a, b, child))
            assert not contains(heap, dead)
            assert collect(heap, root, 2) == 0
            # Two pending roots and a broken child must roll back all mark links.
            pending = (ptr * 3)(b, child, a)
            (ptr * 2).from_address(a)[0] = a + 1
            assert collect(heap, pending, 3) == -1
            for item in (a, b, child):
                assert word.from_address(item - 16).value == 16
                assert C.c_uint32.from_address(item - 24).value == 0xb00b0001
                assert contains(heap, item)
            (ptr * 2).from_address(a)[0] = b
            assert collect(heap, root, 2) == 0
            bad = (ptr * 3)(a, b, a + 1)
            assert collect(heap, bad, 3) == -1
            assert all(word.from_address(item - 16).value == 16 for item in (a, b, child))
            assert collect(heap, None, 0) == 3
            # A high fan-out root exercises links created while walking the graph.
            children = [allocate(heap, 1, 0, 3) for _ in range(40)]
            parent = allocate(heap, 320, 40, 4)
            assert parent and all(children)
            (ptr * 40).from_address(parent)[:] = children
            assert collect(heap, (ptr * 1)(parent), 1) == 0
            assert all(contains(heap, item) and word.from_address(item - 16).value == 1 for item in children)
            assert collect(heap, None, 0) == 41
        finally:
            assert destroy(heap) == 1
    return pages


if __name__ == '__main__':
    print('Verified heap layouts', verify(sys.argv[1]))
