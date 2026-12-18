"""Exercise the linked MIDP4 handler with real owners, heap and DSPV.

Each test process loads the same fixture DLL in a fresh address space. The
receivers and Java callback are controlled test data, separate from startup.
"""
import argparse
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('interface_virtual_fixture',
                                             ROOT / 'tests/method_handle_virtual_dispatch_native.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
P, Q, U, fn, check = V.P, V.Q, V.U, V.fn, V.check
address = C.addressof
HANDLER = 'boom_mhn_intrinsic_dispatch_interface'


class Fixture(V.Fixture):
    MIDP_ABI = 4

    def open(self):
        # Install the fourth handler before the real assembly owner opens.
        self.handler = C.cast(fn(self.dll, HANDLER, Q, P, P, P), P).value
        self.put64(self.handler_rows, 3 * 16 + 8, self.handler)
        return super().open()

    def __init__(self, rt, dll):
        super().__init__(rt, dll)
        self.interface = (C.c_ubyte * 64).in_dll(dll, 'boom_mhn_interface_dispatch_directory')
        check(Q.from_address(address(self.midp) + 80).value == address(self.interface)
              and Q.from_address(address(self.midp) + 72).value == address(self.directory),
              'Distinct interface and virtual directories')
        self.thunk = C.cast(fn(dll, 'fixture_interface_thunk', Q, P, P), P).value
        self.rows = self.buffer(b''.join(struct.pack('<IIQ', i, 0, self.thunk)
                                        for i in (192, 201, 253)))
        self.put32(self.interface, 0, 0x4449484d)
        for off, n in ((4, 1), (8, 64), (12, 3), (56, self.cap), (60, 256)):
            self.put32(self.interface, off, n)
        for off, n in ((16, address(self.pool)), (24, address(self.virtual_pool)),
                       (32, address(self.rows)), (40, self.epoch), (48, self.namespace_token)):
            self.put64(self.interface, off, n)

    def prepare(self, ids=(), result=25, *, mods=0x401, signature=None):
        holder, uid, slot = 11, 201, 1
        # Two different concrete types implement the same test interface.
        # One has a normal method and the other an abstract-method error.
        ancestors = self.buffer(struct.pack('<2Q', address(self.type_by_id[holder]),
                                            address(self.type_by_id[2])))
        self.put64(self.type_by_id[3], 24, address(ancestors))
        self.put32(self.type_by_id[3], 32, 2)
        self.constraints[:] = (address(self.type_by_id[holder]),) * 2
        receivers = self.buffer(struct.pack('<IIQIIQ', 3, 0, self.target_pointer, 12, 14, 0))
        self.put32(self.table, 8, 2)
        self.put64(self.table, 16, address(receivers))
        self.method_ranges[2 * holder:2 * holder + 2] = (200, 3)
        for off, n in ((0, 0xffffffff), (4, 0x601), (44, 1)):
            self.put32(self.class_records, holder * 64 + off, n)
        ranges = self.buffer(bytes(self.cap * 16))
        self.put32(ranges, holder * 16 + 4, 1)
        self.put32(ranges, holder * 16 + 8, 1)
        self.put64(self.nmth, 32, address(ranges))
        self.method_row = row = self.buffer(bytes(144))
        params = (U * len(ids))(*ids)
        self.keep.append(params)
        for off, n in ((0, holder), (4, slot), (8, mods), (12, len(ids)), (52, result)):
            self.put32(row, off, n)
        self.put64(row, 16, address(params))
        self.put32(self.nmth, 12, 1)
        self.put64(self.nmth, 40, address(row))
        C.memmove(address(self.virtual_rows) + 32 * uid,
                  struct.pack('<4Iq2I', uid, holder, slot, 0, 0, 0, 0), 32)
        flags = 0x09010000 | mods
        mirror = self.mirror(holder)
        commit = self.buffer(struct.pack('<4I6Q', uid, holder, slot, flags, address(row), 0,
                                         mirror, self.new_rmn(), self.epoch, 0))
        check(self.old_enter() == 0, 'Normal method owner admission')
        try:
            publish = fn(self.dll, 'boom_mhn_virtual_owner_intern', U, P, P, P)
            check(publish(address(self.owner), address(commit), address(self.virtual_pool)) == 0,
                  'Publish a genuine REF9 resolved method')
        finally:
            check(self.old_leave() == 0, 'Normal method owner release')
        member = self.new_member()
        fields = (Q * 3)(mirror, Q.from_address(address(commit) + 56).value, flags)
        fn(self.dll, 'fixture_fill_target_member', None, P, P)(member, fields)
        self.put32(self.typed_state, 8, len(ids) + 1)
        record = self.legacy_publish(4, [2, *ids, 4939], result if signature is None else signature)
        check(Q.from_address(record + 40).value == self.handler
              and U.from_address(record + 48).value == self.provenance[4], 'Bound handler provenance')
        return member, record

    def invoke_interface(self, record, values, ctx=None):
        return fn(self.dll, HANDLER, Q, P, P, P)(C.byref(ctx or self.ctx),
                                                 (Q * len(values))(*values), record)

    def reject(self, record, values, error):
        check(not self.invoke_interface(record, values) and self.ctx.kind == error,
              f'Expected error {error}, got {self.ctx.kind}')
        self.ctx.kind = 0
        check(Q.from_address(address(self.typed_state)).value == 0, 'No callback on rejection')


def exercise(f, case):
    bits = 0xfedcba9876543210
    f.put64(f.typed_state, 16, bits)
    if case == 'virtual':
        member = f.virtual_target(result=25)
        record = f.legacy_publish(1, [2, 4939], 25)
        check(f.call_virtual(record, (f.other, member)) == bits and not f.ctx.kind, 'REF5 remains callable')
        wrong = f.legacy_publish(4, [2, 4939], 25)
        check(not f.invoke_interface(wrong, (f.other, member)) and f.ctx.kind == 20, 'No REF5 as REF9')
        return 2
    if case == 'static':
        member = f.legacy_target()
        record = f.legacy_publish(2, [24, 4939], 24)
        args = (Q * 2)(1, member)
        f.put64(f.typed_state, 16, 313)
        check(fn(f.dll, 'boom_mhn_intrinsic_dispatch_static', Q, P, P, P)(
            C.byref(f.ctx), args, record) == 313 and not f.ctx.kind, 'Static call')
        return 1
    if case == 'special':
        member = f.ordinary_target()
        record = f.publish_special()
        f.put64(f.typed_state, 16, f.other)
        check(f.call_special(record, (f.other, f.object_holder, f.holder, member)) == f.other
              and not f.ctx.kind, 'Special call')
        return 1
    if case == 'mixed':
        member, record = f.prepare((2, 24, 25, 26, 27), mods=1)
        args = (f.other, f.holder, 0x80000001, bits, 0x7fc01234, 0x7ff8000012345678, member)
        check(f.invoke_interface(record, args) == bits and not f.ctx.kind, 'Default method J result')
        check(tuple((Q * 6).from_address(address(f.typed_state) + 64)) == args[:-1],
              'The receiver stays first and the trailing MemberName is removed')
        return 1
    if case == 'gc':
        member, record = f.prepare((2,), 2)
        f.put32(f.typed_state, 12, 2)
        f.put64(f.typed_state, 16, f.other)
        f.put64(f.typed_state, 40, f.other)
        for _ in range(2):
            check(f.invoke_interface(record, (f.other, f.other, member)) == f.other
                  and not f.ctx.kind, 'Reference result survives collection')
        check(U.from_address(address(f.typed_state) + 48).value == 1, 'Live rooted receiver')
        return 2
    member, record = f.prepare(signature=24 if case == 'signature' else 25)
    args = (f.other, member)
    if case == 'key':
        invoke = fn(f.dll, 'boom_mhn_intrinsic_signature_invoke', Q, P, P, P)
        wrong = f.signature(4, [2, 4939], 24)
        valid = f.signature(4, [2, 4939], 25)
        argv = (Q * 2)(*args)
        check(not invoke(C.byref(f.ctx), argv, address(wrong)) and f.ctx.kind == 20,
              'An unpublished key must miss without creating a record')
        check(Q.from_address(address(f.typed_state)).value == 0, 'No target on signature miss')
        f.ctx.kind = 0
        check(invoke(C.byref(f.ctx), argv, address(valid)) == bits and not f.ctx.kind,
              'The signature bridge must find the published interface record')
        return 2
    if case == 'long':
        # The virtual directory must never service interface requests.
        f.put32(f.directory, 0, 0)
        check(f.invoke_interface(record, args) == bits and not f.ctx.kind, 'Full 64-bit return')
        check(record == f.legacy_publish(4, [2, 4939], 25), 'Canonical intrinsic cache hit')
        other = fn(f.rt, 'boom_object_new', P, P, P, P)(f.heap, address(f.ie_layout), C.byref(f.ctx))
        check(other and not f.ctx.kind and not f.invoke_interface(record, (other, member))
              and f.ctx.kind == 14, 'Same record selects second receiver error')
        check(Q.from_address(address(f.typed_state)).value == 1, 'Only the first receiver invoked')
        return 2
    if case == 'receiver':
        f.reject(record, (0, member), 4)
        f.reject(record, (f.object_holder, member), 12)
        f.reject(record, (f.other, 0), 4)
        return 3
    if case == 'directory':
        for buf, offset in [(f.interface, i) for i in (0, 4, 8, 16, 24, 40, 48, 56, 60)] + [(f.rows, 20)]:
            value = U.from_address(address(buf) + offset).value
            f.put32(buf, offset, value ^ 1)
            f.reject(record, args, 7)
            f.put32(buf, offset, value)
        f.put32(f.rows, 16, 202)
        f.reject(record, args, 20)
        return 11
    if case == 'signature':
        f.reject(record, args, 20)
        return 1
    if case == 'source':
        f.put32(f.method_row, 8, 9)
        f.reject(record, args, 20)
        return 1
    if case == 'pending':
        f.ctx.pending = f.other
        before = bytes(f.ctx)
        check(not f.invoke_interface(record, args) and bytes(f.ctx) == before, 'Incoming pending')
        f.ctx.pending = 0
        desired = struct.pack('<4I2Q', 0, 419, 511, 3, f.other, bits)
        C.memmove(address(f.typed_state) + 320, desired, 32)
        f.put32(f.typed_state, 12, 1)
        check(not f.invoke_interface(record, args) and bytes(f.ctx) == desired, 'Pending after callback')
        return 2
    check(case == 'threads', 'Unknown case')
    gate = threading.Barrier(4, timeout=15)
    def worker(_):
        ctx = type(f.ctx)()
        gate.wait()
        for _ in range(32):
            check(f.invoke_interface(record, args, ctx) == bits and not ctx.kind and not ctx.pending,
                  'Private interface source row on each thread')
        return threading.get_native_id()
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as workers:
        check(len(set(workers.map(worker, range(4)))) == 4, 'Four real OS threads')
    return 128


CASES = ('key', 'long', 'mixed', 'receiver', 'signature', 'source', 'directory', 'pending',
         'gc', 'threads', 'virtual', 'static', 'special')


def run(args):
    ref = V.artifact(args.fixture)
    fixture = json.loads(args.fixture.read_bytes())
    check(fixture['verified'] and fixture['complete_COFF_equal'] and fixture['complete_PE_byte_equal']
          and fixture['actual_image']['digest'] == fixture['canonical_image']['digest']
          and HANDLER in fixture['typed_unit']['exports'], 'Paired fixture with actual typed handler required')
    dll, rt = fixture['actual_image'], fixture['runtime']
    check(all(V.artifact(r['path']) == r for r in (dll, rt)), 'DLL identity')
    if args.case:
        with os.add_dll_directory(str(Path(rt['path']).parent)):
            f = Fixture(C.WinDLL(rt['path']), C.WinDLL(dll['path']))
            requests = exercise(f, args.case)
            f.ctx.kind = f.ctx.pending = 0
            f.no_leaks()
            f.close()
            print(json.dumps(dict(case=args.case, verified=True, requests=requests)))
        return
    out = args.output.resolve()
    check(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Use a fresh project test directory')
    out.mkdir()
    inputs = [ref, dll, rt, fixture['canonical_image'], *fixture['inputs'],
              *(V.artifact(p) for p in (__file__, V.__file__, V.S.__file__, V.S.B.__file__,
                                        V.S.B.O.__file__, V.S.B.O.F.__file__))]
    check(all(V.artifact(r['path']) == r for r in inputs), 'Fixture input changed')
    cases = []
    for case in CASES:
        result = subprocess.run([sys.executable, '-B', __file__, '--fixture', ref['path'], '--case', case],
                                cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                                creationflags=subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS)
        (out / (case + '.log')).write_bytes(result.stdout + result.stderr)
        check(result.returncode == 0, f'{case} failed, see {out}')
        row = json.loads(result.stdout)
        check(row['case'] == case and row['verified'], 'Case identity')
        cases.append(row)
    check(all(V.artifact(r['path']) == r for r in inputs), 'Fixture input changed during test')
    proof = dict(verified=True, actual_build=fixture['actual_build'], typed_unit=fixture['typed_unit'],
                 cases=cases, requests=sum(r['requests'] for r in cases), inputs=inputs,
                 controlled_targets=True, full_game_ready=False)
    with (out / 'verification.json').open('x', encoding='utf8') as stream:
        json.dump(proof, stream, indent=2)
    print(len(cases), proof['requests'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--case', choices=CASES)
    run(parser.parse_args())
