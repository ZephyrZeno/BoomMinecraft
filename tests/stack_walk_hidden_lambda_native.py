"""Run the class-only StackWalker against a verified production object pair.

The v2 fixture supplies a controlled callback, real Trace TLS and a small JCLS
bank. Extend only the metadata ranges needed for the real sparse Lambda rows.
"""
import ctypes as C
import os
from pathlib import Path
import struct

import stack_walk_class_only_v2_native as V


def extend(f, ordinal, frames):
    uids = [row[0] for row in frames]
    V.check(uids and uids == sorted(set(uids)), 'Expected increasing Lambda method identifiers')
    count = ordinal + uids[-1] - uids[0] + 2
    ntypes = max(row[1] for row in frames) + 1
    V.check(10 < ordinal < count < 2**21 and 16 < ntypes < 2**20, 'Fixture ranges')
    rows = C.create_string_buffer(count * 32)
    C.memmove(rows, f.trace_rows, C.sizeof(f.trace_rows))
    f.trace_rows = rows
    f.u(f.trace, 16, count)
    f.q(f.trace, 24, C.addressof(rows))
    records = C.create_string_buffer(ntypes * 48)
    C.memmove(records, f.records, C.sizeof(f.records))
    f.records = records
    f.u(f.jcls, 12, ntypes)
    f.q(f.jcls, 24, C.addressof(records))
    roots = (V.Q * ntypes)()
    C.memmove(roots, f.roots, C.sizeof(f.roots))
    f.roots = roots
    f.q(f.jcls, 16, C.addressof(roots))
    # JCLS requires at least two reverse-map slots per type. Rehash the
    # original mirrors using the same pointer hash as java_classes.asm.
    slots = 1 << (2 * ntypes - 1).bit_length()
    reverse = (V.Q * (2 * slots))()
    for i in range(0, len(f.reverse), 2):
        key = f.reverse[i]
        if key:
            bucket = ((key >> 4) ^ (key >> 23)) & (slots - 1)
            while reverse[2 * bucket]:
                bucket = (bucket + 1) & (slots - 1)
            reverse[2 * bucket] = key
            reverse[2 * bucket + 1] = f.reverse[i + 1]
    f.reverse = reverse
    f.q(f.jcls, 72, C.addressof(reverse))
    f.u(f.jcls, 80, slots - 1)
    types = {}
    for uid, cid, length, flags in frames:
        offset = uid - uids[0]
        if cid not in types:
            types[cid] = C.addressof(f.buffer(bytes(f.types[10])))
            f.q(records, cid * 48, types[cid])
        struct.pack_into('<IIQIIQ', rows, (ordinal + offset) * 32,
                         uid, flags, types[cid], length, cid, 0)


def cases(fixture, code, ordinal, frames, *, observed_uid=None):
    """Check both endpoints, multiple hidden frames, and post-enter corruption."""
    V.check(os.name == 'nt' and len(frames) >= 3, 'Windows fixture and Lambda batch required')
    pair = V.fixture(Path(fixture), code)
    rt = C.WinDLL(str(V.checked(pair['runtime_dll'])))
    dll = C.WinDLL(str(V.checked(pair['actual']['image'])))
    f = V.Fixture(rt, dll)
    results = []
    try:
        extend(f, ordinal, frames)
        positions = {row[0]: ordinal + row[0] - frames[0][0] for row in frames}
        end = positions[frames[-1][0]]
        if observed_uid is None:
            observed_uid = 533167 if 533167 in positions else frames[2][0]
        hit = positions[observed_uid]
        start = C.addressof(f.trace_rows)

        def walk(name, indices, expected=0, change=None):
            before = f.state_q(40)
            f.ctx = V.Context(0, 37, 91, 4, 0, 0x123456789ABCDEF0)
            saved = bytes(f.ctx)
            f.frames = f.new_buffer()
            f.q(f.state, 24, f.frames)
            with f.trace_chain(indices=(6, *indices, 5, 4, 3, 2)):
                restore = change() if change else None
                try:
                    result = f.first(count=2)
                    V.check(f.ctx.kind == expected and not f.ctx.pending,
                            f'{name}: unexpected Context {f.ctx.kind}')
                    if expected:
                        V.check(result == 0 and f.state_q(40) == before, name + ': callback reached')
                    else:
                        V.check(result == f.result and bytes(f.ctx) == saved
                                and f.state_q(40) == before + 1, name + ': callback result')
                        V.check([V.Q.from_address(f.frames + i * 8).value for i in (2, 3)]
                                == [f.mirrors[10], f.mirrors[11]], name + ': caller order')
                    V.check(not f.active() and not V.Q.from_address(f.frames).value, name + ': live anchor')
                finally:
                    if restore:
                        restore()
            results.append(dict(case=name, kind=expected, callback=not expected))

        walk('constructor', (ordinal,))
        walk('capture', (ordinal + 1,))
        walk('observed-sam', (hit,))
        walk('last-sam', (end,))
        gaps = [(a, b) for a, b in zip(frames, frames[1:]) if a[0] + 1 < b[0]]
        if gaps:
            left, right = gaps[0]
            walk('across-sparse-rows', (positions[left[0]], positions[right[0]]))
            # Even a well-formed hidden frame with the correct UID for a hole
            # cannot borrow an adjacent Lambda's approval.
            slot = positions[left[0]] + 1
            C.memmove(start + slot * 32, start + hit * 32, 32)
            struct.pack_into('<I', f.trace_rows, slot * 32, left[0] + 1)
            walk('unregistered-row', (slot,), 7)
        walk('consecutive-hidden', (end, 8, hit, ordinal + 1, ordinal))
        for label, index in (('below-table', ordinal - 1), ('above-table', end + 1)):
            C.memmove(start + index * 32, start + hit * 32, 32)
            walk(label, (index,), 20)

        def patch(address, width, value):
            def apply():
                slot = width.from_address(address)
                previous = slot.value
                slot.value = value
                return lambda: setattr(slot, 'value', previous)
            return apply

        uid, cid, length, flags = next(row for row in frames if row[0] == observed_uid)
        address = start + hit * 32
        for label, offset, width, value, kind in (
                ('wrong-method', 0, V.U, uid + 1, 7),
                ('nonhidden-generated', 4, V.U, 4, 20),
                ('unavailable', 4, V.U, flags | 128, 20),
                ('wrong-method-kind', 4, V.U, flags ^ 1, 20),
                ('bad-flags', 4, V.U, flags | 256, 7),
                ('wrong-type-pointer', 8, V.Q, C.addressof(f.types[11]), 7),
                ('wrong-code-length', 16, V.U, length + 1, 7),
                ('wrong-class', 20, V.U, cid - 1, 7),
                ('reserved-data', 24, V.Q, 1, 7)):
            walk(label, (hit,), kind, patch(address + offset, width, value))

        def corrupt_pc():
            node = V.fn(rt, 'boom_trace_head', V.P, V.P, V.P)(C.addressof(f.trace), C.byref(f.ctx))
            for _ in range(12):
                V.check(node, 'Missing target trace node')
                if V.Q.from_address(node + 16).value == address:
                    return patch(node + 24, V.U, length)()
                node = V.Q.from_address(node + 8).value
            raise ValueError('Missing Lambda frame')

        walk('pc-equals-code-length', (hit,), 7, corrupt_pc)
        V.check(not any(f.roots[16:]), 'Hidden Class mirror materialized')
    finally:
        f.close()
    return results
