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
    # Cover every rounding residue of the 8/9 arena split.
    for pages in range(1, 19):
        budget = 4096 * pages
        heap = create(budget)
        assert heap
        try:
            capacity = ((budget - 128) // 9 * 8) & ~15
            count = capacity // 32
            queue = word.from_address(heap + 32).value
            slots = word.from_address(heap + 40).value * 2
            assert word.from_address(heap + 16).value == capacity
            assert queue == heap + 128 + capacity and queue + slots * 4 == heap + budget
            assert slots >= count
            roots = (ptr * count)(*(allocate(heap, 0, 0, 1) for _ in range(count)))
            assert all(roots) and not allocate(heap, 0, 0, 1)
            assert collect(heap, roots, count) == 0
            offsets = (C.c_uint32 * count).from_address(queue)
            assert list(offsets) == [root - 32 - heap for root in roots]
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
            assert collect(heap, None, 0) == 3
        finally:
            assert destroy(heap) == 1
    return pages


if __name__ == '__main__':
    print('Verified heap layouts', verify(sys.argv[1]))
