"""Run the JNA scalar getter objects and memory owner together on Windows x64."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import importlib.util
from pathlib import Path
import threading


spec = importlib.util.spec_from_file_location('load_tests', Path(__file__).with_name('jna_scalar_store_native.py'))
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
F = T.D.load('load_binding', 'scripts/jna-scalar-load.py')
Q, U, P = T.Q, T.U, T.P


def exercise(path, binding):
    dll = c.WinDLL(str(path))

    def proc(name, result, *args):
        f = getattr(dll, name)
        f.restype, f.argtypes = result, args
        return f

    module = (U * 12).in_dll(dll, F.J.MODULE)
    owner = (Q * 16).in_dll(dll, F.M.OWNER)
    report = (U * 16).in_dll(dll, F.REPORT)
    init = proc('boom_native_memory_init', U, P, U, U, Q)
    close = proc('boom_native_memory_close', U, P)
    service = proc(F.M.MEMORY, U, P)
    route = proc(F.SERVICE, Q, P, P, P, U)
    methods = {r['name']: proc(f"boom_m{r['method']}_native", Q, P, P) for r in binding['entries']}
    results = []
    counts = F.empty_report()

    def check(label, ok):
        assert ok, label
        results.append(label)

    def call(name, peer, offset, expected, *, error=0, pending=0, throwable=0):
        ctx = (Q * 4)(pending, 0, throwable, 0)
        result = methods[name](ctx, (Q * 3)(0, peer, offset))
        assert result == expected and list(ctx) == [error or pending, 0, throwable, 0], (name, result, list(ctx))

    def job(op, peer=0, size=0):
        data = (Q * 16)(c.addressof(owner), peer, size)
        data[9] = op
        return data

    call('getInt', 0, 0, 0, error=20)
    module[0], module[1], module[2] = 2, 0x10004, 1
    call('getInt', 0, 0, 0, error=20)
    module[11] = 1
    call('getInt', 0, 0, 0, error=20)
    check('inactive module, IDs and owner', report[11] == 3)
    assert not init(owner, 128, 16, 4096)
    block = job(0, size=128)
    assert not service(block)
    p = block[5]
    check('owned block', p and owner[4] == 1 and owner[6] == 128)
    for op, args, target in [(0, block, module), (8, block, module), (1, None, module), (1, block, owner)]:
        ctx = (Q * 4)()
        assert not route(ctx, args, target, op)
        check(f'invalid ABI {len(results)}', list(ctx) == [7, 0, 0, 0])
    assert not route(None, block, module, 1)
    call('getInt', p, 0, 0, pending=9)
    call('getInt', p, 0, 0, throwable=13)
    counts['rejected'] = 7
    check('pending exceptions preserved', F.decode(bytes(report)) == counts)
    vectors = [('getByte', 1, 0x81, 0xffffff81), ('getShort', 2, 0x8001, 0xffff8001),
               ('getChar', 2, 0xff80, 0xff80), ('getInt', 4, 0x80000001, 0x80000001),
               ('getLong', 8, 0xfedcba9876543210, 0xfedcba9876543210),
               ('getFloat', 4, 0x7fc0abcd, 0x7fc0abcd),
               ('getDouble', 8, 0xfff80000baadc0de, 0xfff80000baadc0de)]
    for name, size, pattern, result in vectors:
        negative = 1 << (8 * size - 1)
        for offset, bits, want in [(1, pattern, result), (128 - size, negative, {
                'getByte': 0xffffff80, 'getShort': 0xffff8000}.get(name, negative)), (5, 1, 1)]:
            payload = bits.to_bytes(size, 'little')
            c.memmove(p + offset, payload, size)
            before = c.string_at(p, 128)
            call(name, p + 33, offset - 33, want)
            counts['completed'][name] += 1
            check(f'{name} raw bits at {offset}', c.string_at(p, 128) == before)
        call(name, p, 129 - size, 0, error=20)
        counts['rejected'] += 1
        check(name + ' cannot straddle end', F.decode(bytes(report)) == counts)
    for peer, offset, kind in [(p, -1, 20), (0, 0, 20), (-1, p + 1, 7), (1, -2, 7), (1, -(1 << 63), 7)]:
        call('getInt', peer, offset, 0, error=kind)
        counts['rejected'] += 1
        check(f'address check {offset}', F.decode(bytes(report)) == counts)
    payload = bytes(range(128))
    c.memmove(p, payload, len(payload))
    expected = int.from_bytes(payload[1:9], 'little')
    for mode in (1, 2, 3):
        lease = job(8, p, 128)
        lease[8] = mode << 32
        assert not service(lease) and lease[6]
        if mode == 1:
            call('getLong', p, 1, expected)
            counts['completed']['getLong'] += 1
        else:
            call('getLong', p, 1, 0, error=20)
            counts['rejected'] += 1
        check(f'lease mode {mode}', owner[5] == 1 and F.decode(bytes(report)) == counts)
        lease[8], lease[9] = 0, 9
        assert not service(lease) and not owner[5]
    barrier = threading.Barrier(4)

    def worker(i):
        barrier.wait(timeout=15)
        for k in range(256):
            offset = (i + k) % 121
            call('getLong', p, offset, int.from_bytes(payload[offset:offset+8], 'little'))

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(worker, range(4)))
    counts['completed']['getLong'] += 1024
    check('concurrent readers', F.decode(bytes(report)) == counts and c.string_at(p, 128) == payload)
    assert not service(job(2, p))
    call('getInt', p, 0, 0, error=20)
    counts['rejected'] += 1
    check('freed block rejected', not owner[4] and not owner[6] and F.decode(bytes(report)) == counts)
    assert not close(owner)
    call('getInt', p, 0, 0, error=20)
    counts['rejected'] += 1
    check('closed owner rejected', F.decode(bytes(report)) == counts)
    return results, counts


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    T.run_fixture(args.machine, args.output, F, exercise, __file__)
