"""Run the exact JNA transfer COFF with the assembly heap, arrays and native owner."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import importlib.util
from pathlib import Path
import threading

spec = importlib.util.spec_from_file_location('store_fixture', Path(__file__).with_name('jna_scalar_store_native.py'))
scalar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scalar)


F = scalar.D.load('test_transfer', 'scripts/jna-array-transfer.py')
Q, U, P = scalar.Q, scalar.U, scalar.P


def exercise(path, binding):
    dll = c.WinDLL(str(path))

    def proc(name, result, *args):
        function = getattr(dll, name)
        function.restype, function.argtypes = result, args
        return function

    owner = (Q * 16).in_dll(dll, F.M.OWNER)
    module = (U * 12).in_dll(dll, F.J.MODULE)
    cell = Q.in_dll(dll, 'boom_heap_ptr')
    report = (U * 24).in_dll(dll, F.REPORT)
    init = proc('boom_native_memory_init', U, P, U, U, Q)
    service = proc(F.M.MEMORY, U, P)
    close = proc('boom_native_memory_close', U, P)
    route = proc(F.SERVICE, Q, P, P, P, U)
    make = proc('boom_array_new', P, P, U, U, P)
    destroy = proc('boom_heap_destroy', U, P)
    methods = {(r['name'], r['descriptor'].split('[')[1][0]): proc(f"boom_m{r['method']}_native", Q, P, P)
               for r in binding['entries']}
    results, expected = [], F.empty_report()

    def check(label, ok):
        assert ok, label
        results.append(label)

    def call(name, letter, peer, offset, array, index, length, kind=0, pending=0, throwable=0):
        ctx = (Q * 4)(pending, 0, throwable, 0)
        slots = (Q * 6)(0, peer, offset, array or 0, index, length)
        assert not methods[name, letter](ctx, slots)
        assert list(ctx) == [kind or pending, 0, throwable, 0], (name, letter, kind, list(ctx))

    def job(op, peer=0, length=0):
        data = (Q * 16)(c.addressof(owner), peer, length)
        data[9] = op
        return data

    def array(tag, length):
        ctx = (Q * 4)()
        obj = make(cell.value, length, tag, ctx)
        assert obj and not any(ctx)
        return obj

    def allocate(size):
        request = job(0, length=size)
        assert not service(request) and request[5]
        return request[5]

    def rejected(name, letter, peer, offset, obj, index, length, kind):
        call(name, letter, peer, offset, obj, index, length, kind)
        expected['rejected'] += 1
        assert not owner[5]

    check('zero report', F.decode(bytes(report)) == expected)
    cell.value = proc('boom_heap_create', P, Q)(1 << 20)
    assert cell.value and not init(owner, 128, 16, 1 << 20)
    p = allocate(256)
    chars = array(5, 8)
    rejected('write', 'C', p, 0, chars, 0, 1, 20)
    module[0], module[1], module[2] = 2, 0x10004, 1
    rejected('read', 'C', p, 0, chars, 0, 1, 20)
    module[11] = 1
    for op, args, target in [(0, owner, module), (15, owner, module), (3, None, module), (3, owner, owner)]:
        ctx = (Q * 4)()
        assert not route(ctx, args, target, op)
        check(f'invalid ABI {len(results)}', list(ctx) == [7, 0, 0, 0])
        expected['rejected'] += 1
    call('write', 'C', p, 1, chars, 0, 2, pending=12)
    call('read', 'C', p, 1, chars, 0, 2, throwable=33)
    check('pending context preserved', F.decode(bytes(report)) == expected)
    for letter, tag, width in F.TYPES:
        src, dst = array(tag, 13), array(tag, 13)
        size = 13 * width
        pattern = bytes((i * 73 + tag) & 255 for i in range(size))
        if letter == 'C':
            pattern = 'X\x00中文𝄞\ud800Zabcde'.encode('utf-16-le', errors='surrogatepass')
            assert len(pattern) == size
        c.memmove(src, pattern, size)
        c.memset(dst, 0xdb, size)
        c.memset(p, 0xc3, 256)
        n = 9 * width
        call('write', letter, p + 10, -7, src, 1, 9)
        expected['write'][letter] += 1
        expected['write_bytes'] += n
        block = b'\xc3' * 3 + pattern[width:width+n] + b'\xc3' * (253 - n)
        check(letter + ' unaligned subrange', c.string_at(p, 256) == block and not owner[5])
        call('read', letter, p, 3, dst, 4, 9)
        expected['read'][letter] += 1
        expected['read_bytes'] += n
        copy = b'\xdb' * (4 * width) + pattern[width:width+n]
        check(letter + ' bitwise round trip', c.string_at(dst, size) == copy and not owner[5])
        for name in ('read', 'write'):
            call(name, letter, p, 256, dst, 13, 0)
            expected[name][letter] += 1
            rejected(name, letter, p, 257 - width, dst, 0, 1, 20)
            for start, length in [(-1, 1), (0, -1), (13, 1), (12, 2), (14, 0), (0x7fffffff, 0x7fffffff)]:
                rejected(name, letter, p, 3, dst, start, length, 5)
            check(letter + ' invalid ' + name, c.string_at(p, 256) == block and c.string_at(dst, size) == copy)
    for obj, kind in [(None, 4), (array(9, 8), 7), (array(12, 8), 7), (chars + 1, 7), (p, 7)]:
        rejected('write', 'C', p, 0, obj, 0, 1, kind)
    check('reject unrelated objects and same-width short[]', c.string_at(p, 256) == block)
    for address, offset in [(-1, p + 1), (1, -2), (1, -(1 << 63))]:
        rejected('read', 'C', address, offset, chars, 0, 1, 7)
    for access in (1, 2):
        lease = job(8, p, 256)
        lease[8] = access << 32
        assert not service(lease) and lease[6]
        call('write', 'C', p, 0, chars, 0, 2, kind=20)
        expected['rejected'] += 1
        if access == 1:
            call('read', 'C', p, 0, chars, 0, 2)
            expected['read']['C'] += 1
            expected['read_bytes'] += 4
        else:
            call('read', 'C', p, 0, chars, 0, 2, kind=20)
            expected['rejected'] += 1
        check('conflicting lease ' + str(access), owner[5] == 1 and c.string_at(p, 256) == block)
        lease[8], lease[9] = 0, 9
        assert not service(lease) and not owner[5]
    assert not service(job(2, p))
    rejected('read', 'C', p, 0, chars, 0, 1, 20)
    size, rounds = 8192, 64
    workers = [(allocate(size), array(5, size//2), array(5, size//2)) for _ in range(4)]
    barrier = threading.Barrier(len(workers))

    def worker(i):
        buf, src, dst = workers[i]
        barrier.wait(timeout=15)
        for j in range(rounds):
            c.memset(src, 1 + i * rounds + j, size)
            call('write', 'C', buf, 0, src, 0, size//2)
            call('read', 'C', buf, 0, dst, 0, size//2)
            assert c.string_at(src, size) == c.string_at(dst, size)

    with ThreadPoolExecutor(max_workers=len(workers)) as pool:
        list(pool.map(worker, range(len(workers))))
    for name in ('read', 'write'):
        expected[name]['C'] += len(workers) * rounds
        expected[name + '_bytes'] += size * len(workers) * rounds
    check('concurrent independent arrays', not owner[5] and owner[4] == len(workers))
    assert not close(owner)
    rejected('write', 'C', workers[0][0], 0, chars, 0, 1, 20)
    check('closed owner', not owner[4] and not owner[6] and owner[12] == owner[13])
    assert destroy(cell.value)
    cell.value = 0
    totals = F.decode(bytes(report))
    check('counts and byte totals', totals == expected)
    return results, totals


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    scalar.run_fixture(args.machine, args.output, F, exercise, __file__, heap=True)
