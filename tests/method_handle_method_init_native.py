"""Real-heap static reflective Method-init protocol regression tests.

Production code is supplied as an explicit frozen candidate/object. Fixture ASM
creates Method130/ref15 and MemberName objects; Python writes only VM metadata,
root-bank metadata and input Contexts, never managed fields. Local signature
vectors and SALC2 callbacks are controlled fixtures, not original Java execution.
Null-MemberName checks retain exact old-delegate behavior; typed null exception
construction is deliberately outside the tested fixture's admission.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import threading

sys.dont_write_bytecode = True

def installed_root():
    for directory in Path(__file__).resolve().parents:
        if (directory / 'Cargo.toml').is_file() and (directory / 'tests/method_handle_constructor_native.py').is_file():
            return directory
    raise ValueError('Installed compiler and formal Constructor fixture are required')

ROOT = installed_root()
spec = importlib.util.spec_from_file_location('method_init_original_constructor_fixture', ROOT / 'tests/method_handle_constructor_native.py')
F = importlib.util.module_from_spec(spec); spec.loader.exec_module(F)
T, P, Q, U, fn, check = F.T, F.P, F.Q, F.U, F.fn, F.check
FIXTURE_ASSEMBLY_PATH = ROOT / 'tests/fixtures/mhn_method_init.asm'


class Fixture(F.Fixture):
    def __init__(self, rt, dll):
        super().__init__(rt, dll)
        # Extend only this quiescent fixture's VM metadata before the first init.
        # The original heap, Class mirrors, owner, bank and Constructor objects
        # remain those of the formal Constructor fixture.
        oldcap = self.cap
        self.cap, self.method_cap = 5219, 530837
        self.method_layout = (C.c_ubyte * 24).in_dll(dll, 'boom_layout5218')
        for ident in (4944, 5218):
            parent = C.addressof(self.type_by_id[2])
            ancestry = self.buffer(struct.pack('<Q', parent))
            self.type_by_id[ident] = self.buffer(struct.pack('<4I2Q2I', 0x54595045, 1, 1, 0,
                parent, C.addressof(ancestry), 1, 0))
        roots = (Q * self.cap)()
        for index, value in enumerate(self.class_roots):
            roots[index] = value
        self.class_roots = roots
        self.keep.append(roots)
        records = bytearray(C.string_at(C.addressof(self.records), oldcap * 48))
        records.extend(bytes((self.cap - oldcap) * 48))
        for ident in range(oldcap, self.cap):
            struct.pack_into('<Q8IQ', records, ident * 48,
                C.addressof(self.type_by_id[0]), 0xffffffff, 0xffffffff, 0, 0, 1, 1, 65, 0, 0)
        for ident, access in ((4944, 0x420), (5218, 0x11)):
            struct.pack_into('<Q8IQ', records, ident * 48,
                C.addressof(self.type_by_id[ident]), 0xffffffff, 0xffffffff, 0, 0, 1, access, 65, 0, 0)
        self.records = self.buffer(bytes(records))
        self.put32(self.jcls, 12, self.cap)
        self.put64(self.jcls, 16, C.addressof(self.class_roots))
        self.put64(self.jcls, 24, C.addressof(self.records))
        self.put32(self.rmap, 12, self.cap)
        self.put32(self.ctor_pool, 8, self.cap)
        self.put32(self.dummy, 12, self.cap)
        runtime_rows = C.string_at(C.addressof(self.rrows), U.from_address(C.addressof(self.rmap) + 8).value * 40)
        runtime_rows += struct.pack('<QQIIQII', C.addressof(self.method_layout),
            C.addressof(self.type_by_id[5218]), 5218, 0, 130, 15, 0)
        self.rrows = self.buffer(runtime_rows)
        self.put32(self.rmap, 8, len(runtime_rows) // 40)
        self.put64(self.rmap, 16, C.addressof(self.rrows))
        C.memset(C.addressof(self.index_slots), 0, C.sizeof(self.index_slots))
        check(fn(rt, 'boom_runtime_index_prepare', U, P, P)(C.addressof(self.rmap), C.byref(self.ctx)) == 0,
              'extended real RTYP2 index prepare')
        classes = bytearray(C.string_at(C.addressof(self.class_records), oldcap * 64))
        classes.extend(bytes((self.cap - oldcap) * 64))
        for ident, access in ((4944, 0x420), (5218, 0x11)):
            struct.pack_into('<2I', classes, ident * 64, 0xffffffff, access)
            struct.pack_into('<I', classes, ident * 64 + 44, 1)
        self.class_records = self.buffer(bytes(classes))
        ranges = (U * (self.cap * 2))()
        for index, value in enumerate(self.method_ranges):
            ranges[index] = value
        ranges[4944 * 2:4944 * 2 + 2] = (46806, 62)
        ranges[5218 * 2:5218 * 2 + 2] = (50520, 49)
        self.method_ranges = ranges
        self.keep.append(ranges)
        self.method_facts = (C.c_ubyte * self.method_cap)()
        self.keep.append(self.method_facts)
        nmth = (C.c_ubyte * 192).in_dll(dll, 'boom_normal_method_pool')
        C.memmove(C.addressof(nmth), C.addressof(self.nmth), 192)
        self.nmth = nmth
        self.rows = [dict(uid=46816, holder=4944, slot=10, mods=8, name='checkSpreadArgument', argc=2),
                     dict(uid=46819, holder=4944, slot=13, mods=8, name='isCompileConstant', argc=1),
                     dict(uid=50523, holder=5218, slot=3, mods=0, name='copy', argc=0)]
        self.normal_rows = self.buffer(bytes(144 * len(self.rows)))
        for index, row in enumerate(self.rows):
            row['pointer'] = C.addressof(self.normal_rows) + index * 144
            data = bytearray(144)
            struct.pack_into('<4I', data, 0, row['holder'], row['slot'], row['mods'], row['argc'])
            # Type vectors are controlled local metadata; no typed invocation or
            # original target execution is claimed by this metadata-init suite.
            params = self.buffer(struct.pack('<' + 'I' * max(1, row['argc']), *([2] * max(1, row['argc']))))
            struct.pack_into('<Q', data, 16, C.addressof(params))
            name = self.buffer(row['name'].encode('utf-16-le'))
            struct.pack_into('<QII', data, 40, C.addressof(name), len(row['name']), 2)
            C.memmove(row['pointer'], bytes(data), 144)
        self.normal_ranges = self.buffer(bytes(self.cap * 16))
        for holder, first, count in ((4944, 0, 2), (5218, 2, 1)):
            C.memmove(C.addressof(self.normal_ranges) + holder * 16, struct.pack('<4I', first, count, 1, 0), 16)
        for off, value in ((8, self.cap), (12, len(self.rows))):
            self.put32(self.nmth, off, value)
        self.put64(self.nmth, 32, C.addressof(self.normal_ranges))
        self.put64(self.nmth, 40, C.addressof(self.normal_rows))
        self.put64(self.nmth, 48, C.addressof(self.method_layout))
        self.put32(self.opool, 104, self.method_cap)
        self.put32(self.opool, 112, self.cap)
        self.put64(self.opool, 96, C.addressof(self.method_ranges))
        self.put64(self.opool, 120, C.addressof(self.nmth))
        for off, value in ((12, self.cap), (208, self.cap), (212, self.method_cap)):
            self.put32(self.pool, off, value)
        for off, value in ((64, C.addressof(self.nmth)), (72, C.addressof(self.class_records)),
                           (88, C.addressof(self.method_ranges)), (96, C.addressof(self.method_facts))):
            self.put64(self.pool, off, value)
        Q.in_dll(dll, 'boom_heap_ptr').value = self.heap
        self.put64(self.rmn_desc, 16, C.cast(fn(dll, 'fixture619_rmn_initialize', U, P), P).value)
        self.actual_holder = fn(rt, 'boom_java_class_load', P, P, P, U)(C.byref(self.ctx), C.addressof(self.jcls), 4944)
        self.method_mirror = fn(rt, 'boom_java_class_load', P, P, P, U)(C.byref(self.ctx), C.addressof(self.jcls), 5218)
        check(self.actual_holder and self.method_mirror and not self.ctx.kind, 'real canonical target and Method mirrors')
        self.requests = 0
        self.put64(self.nmth, 16, C.addressof(self.jcls))
        self.put64(self.nmth, 24, C.addressof(self.cell))

    def new_method(self, *, holder=None, slot=10, mods=8, root=0):
        argv = (Q * 5)(self.heap, self.actual_holder if holder is None else holder, slot, mods, root)
        result = fn(self.dll, 'fixture619_new_method', P, P, P)(C.byref(self.ctx), argv)
        check(result and not self.ctx.kind, 'ASM normal Method allocation')
        return result

    def method_init(self, member, target, ctx=None):
        self.requests += 1
        argv = (Q * 2)(member, target)
        return fn(self.dll, 'boom_mhn_reflective_init_external', P, P, P)(C.byref(ctx or self.ctx), argv)

    def users(self):
        return U.from_address(C.addressof(self.owner) + 72).value

    def collect(self):
        return fn(self.dll, 'fixture619_collect', Q)()

    def close(self):
        check(self.users() == 0, 'Method init leaked owner admission')
        super().close()


def run_smoke_cases(rt, make_fixture):
    results = []
    for slot, expected_uid in ((10, 46816), (13, 46819), (None, 100)):
        f = make_fixture()
        try:
            name = f.string('Java-owned name')
            member = f.new_member(name, f.other, f.other)
            target = f.new_ctor() if slot is None else f.new_method(slot=slot)
            f.ctx.pc, f.ctx.method, f.ctx.depth, f.ctx.opaque = 53, 117045, 11, 0x123456789abcdef0
            before = bytes(f.ctx)
            f.method_init(member, target)
            values = f.fields(member)
            F.check(f.ctx.kind == 0 and bytes(f.ctx) == before, 'full Context32 preserved ' + str(slot))
            F.check(values['method'] and values['flags'] == (0x07020001 if slot is None else 0x06010008),
                    'canonical normal metadata flags ' + str(slot))
            F.check(values['clazz'] == (f.holder if slot is None else f.actual_holder), 'actual canonical holder')
            F.check((values['name'], values['type'], values['resolution']) == (name, f.other, f.other), 'Java-owned fields preserved')
            record = f.read_record(values['method'])
            F.check(F.U.from_address(record + 16).value == expected_uid, 'actual declaration UID')
            F.check(f.users() == 0, 'finally released owner lease')
            F.check(F.U.in_dll(f.dll, 'fixture_rmn_initializations').value == 1 and
                    F.U.in_dll(f.dll, 'fixture_holder_initializations').value == 0, 'RMN initialize; holder not initialized')
            results.append(dict(case='old_Constructor_route' if slot is None else 'original_static_declaration_' + str(expected_uid),
                passed=True, original_declaration_UID=expected_uid, flags=values['flags'], normal_RMN=True,
                Context32_preserved=True, target_holder_initialized=False, requests=f.requests))
        finally:
            f.close()
    return results


def run_cases(rt, make):
    cases = []
    def case(name, body):
        f = make()
        try:
            extra = body(f) or {}
            check(f.users() == 0, 'finally retained an owner user: ' + name)
            cases.append(dict(case=name, passed=True, requests=f.requests, **extra))
            print(json.dumps(cases[-1]), flush=True)
        finally:
            f.close()
    def new(f):
        return f.new_member(), f.new_method()
    def copies(f):
        first, target = new(f)
        copy = f.new_method(root=target)
        second = f.new_member()
        f.method_init(first, target); f.method_init(second, copy)
        check(not f.ctx.kind and f.fields(first)['method'] == f.fields(second)['method'], 'normal Method copies must share RMN')
        check(U.from_address(C.addressof(f.owner) + 76).value == 1, 'duplicate canonical record')
        return dict(canonical_RMN_count=1, normal_Method_copies=2)
    case('two_normal_Method_copies_share_same_RMN', copies)
    def rejected(f, which):
        member = f.new_member()
        expected = 7
        if which == 'slot': target = f.new_method(slot=62)
        elif which == 'mods': target = f.new_method(mods=9)
        elif which == 'nonstatic': target = f.new_method(holder=f.method_mirror, slot=3, mods=0); expected = 20
        elif which == 'Class':
            fake = fn(rt, 'boom_object_new', P, P, P, P)(f.heap, C.addressof(f.class_layout), C.byref(f.ctx))
            target = f.new_method(holder=fake)
        elif which == 'other_format': target = f.other; expected = 20
        elif which == 'CallerSensitive': target = f.new_method(); f.method_facts[46816] = 2
        before, roots = f.fields(member), bytes(f.owner_roots)
        f.method_init(member, target)
        check(f.ctx.kind == expected and f.fields(member) == before and bytes(f.owner_roots) == roots,
              'bad metadata changed MemberName or root bank: ' + which)
        return dict(Context_kind=f.ctx.kind, MemberName_and_all8192_roots_unchanged=True)
    for which in ('slot', 'mods', 'nonstatic', 'Class', 'other_format', 'CallerSensitive'):
        case('reject_' + which + '_before_publication', lambda f, w=which: rejected(f, w))
    def pending(f, kind):
        member, target = new(f)
        pending = fn(rt, 'boom_object_new', P, P, P, P)(f.heap, C.addressof(f.ie_layout), C.byref(f.ctx))
        check(pending and not f.ctx.kind, 'controlled normal exception fixture')
        f.ctx.kind, f.ctx.pc, f.ctx.method, f.ctx.depth = kind, 77, 88, 3
        f.ctx.pending, f.ctx.opaque = pending, 0xdeadbeef11223344
        before, fields, roots = bytes(f.ctx), f.fields(member), bytes(f.owner_roots)
        f.method_init(member, target)
        check(bytes(f.ctx) == before and f.fields(member) == fields and bytes(f.owner_roots) == roots,
              'incoming Context32 or pending was changed')
        return dict(all32_Context_bytes_preserved=True)
    case('incoming_kind16_pending_and_opaque', lambda f: pending(f, 16))
    case('incoming_kind0_with_pending_and_opaque', lambda f: pending(f, 0))
    def null_member(f):
        target = f.new_method()
        f.ctx.pc, f.ctx.method, f.ctx.depth, f.ctx.opaque = 5, 117045, 3, 0xaabbccdd11223344
        incoming = bytes(f.ctx)
        argv = (Q * 2)(0, target)
        f.requests += 1
        old_result = fn(f.dll, 'boom_mhn_constructor_init_external', P, P, P)(C.byref(f.ctx), argv)
        old_context = bytes(f.ctx)
        check(f.ctx.kind == 7 and not f.ctx.pending,
              'controlled fixture old-delegate boundary changed; inspect instead of assuming exception fidelity')
        C.memmove(C.byref(f.ctx), incoming, len(incoming))
        result = f.method_init(0, target)
        check(result == old_result and bytes(f.ctx) == old_context and not any(f.owner_roots),
              'null MemberName changed the original delegate return/Context/root behavior')
        return dict(unchanged_Constructor_delegate_exact_Context32_and_return=True,
                    old_delegate_fixture_Context_kind=7,
                    typed_null_exception_construction_verified=False)
    case('null_MemberName_exact_existing_delegate_equivalence', null_member)
    def watch(f, member, target):
        Q.in_dll(f.dll, 'fixture619_watch_member').value = member
        Q.in_dll(f.dll, 'fixture619_watch_method').value = target
        U.in_dll(f.dll, 'fixture619_gc_enabled').value = 1
    def rooted(f, fail=False):
        member, target = new(f); fields = f.fields(member)
        watch(f, member, target)
        if fail: U.in_dll(f.dll, 'fixture_callback_failure').value = 20
        f.method_init(member, target)
        check(U.in_dll(f.dll, 'fixture619_gc_calls').value == 1 and
              U.in_dll(f.dll, 'fixture619_gc_alive').value == 3 and
              U.in_dll(f.dll, 'fixture619_gc_root_cells').value == 2,
              'initializer GC did not retain MN+Method in actual Scratch roots')
        if fail:
            check(f.ctx.kind == 20 and f.fields(member) == fields and not any(f.owner_roots),
                  'failed initializer published RMN or leaked Scratch roots')
            return dict(real_initializer_GC=True, both_input_oops_survived=True,
                        controlled_initializer_failure=20, no_publication=True)
        check(not f.ctx.kind and f.fields(member)['method'], 'successful rooted init')
        rmn = f.fields(member)['method']
        f.collect()
        check(U.in_dll(f.dll, 'fixture619_gc_alive').value == 0 and
              fn(rt, 'boom_heap_contains', U, P, P)(f.heap, rmn) == 1,
              'temporary inputs retained or canonical RMN lost after Scratch release')
        check(fn(f.dll, 'boom_mhn_method_owner_close', U, P)(C.addressof(f.owner)) == 0,
              'quiescent canonical owner close')
        f.collect()
        check(fn(rt, 'boom_heap_contains', U, P, P)(f.heap, rmn) == 0, 'withdrawn RMN root still retained')
        return dict(real_initializer_GC=True, both_input_oops_survived=True,
                    input_oops_reclaimed_after_return=True, canonical_RMN_survived_then_reclaimed_after_close=True,
                    collector_uses_only_registered_owner_and_JCLS_banks=True)
    case('GC_during_RMN_init_real_Scratch_and_root_withdrawal', rooted)
    case('GC_then_initializer_failure_finally_releases_both_tokens', lambda f: rooted(f, True))
    def parallel(f):
        targets = [f.new_method() for _ in range(16)]
        members = [f.new_member() for _ in range(16)]
        barrier, errors, tids = threading.Barrier(4), [], []
        def work(index):
            try:
                ctx = F.T.B.Context(); ctx.pc, ctx.method, ctx.depth, ctx.opaque = 11, 22, 3, index + 1
                before = bytes(ctx); tids.append(threading.get_native_id()); barrier.wait()
                for offset in range(index * 4, index * 4 + 4):
                    f.method_init(members[offset], targets[offset], ctx)
                    check(bytes(ctx) == before, 'parallel full Context32')
            except BaseException as error: errors.append(repr(error))
        threads = [threading.Thread(target=work, args=(index,)) for index in range(4)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(5)
        check(not errors and all(not t.is_alive() for t in threads) and len(set(tids)) == 4, 'four OS workers ' + repr(errors))
        rmns = {f.fields(member)['method'] for member in members}
        check(len(rmns) == 1 and 0 not in rmns and U.from_address(C.addressof(f.owner) + 76).value == 1,
              'racing Method initialization duplicated canonical RMN')
        return dict(OS_threads=4, OS_thread_ids=tids, requests_on_threads=16, canonical_RMN_count=1)
    case('four_OS_threads_reuse_single_canonical_RMN', parallel)
    def oom(f):
        member, target = new(f); fields = f.fields(member)
        large = f.buffer(struct.pack('<IIQII', 0x4f424a43, 2, 4096, 0, 0))
        new_object = fn(rt, 'boom_object_new', P, P, P, P)
        allocations = 0
        while new_object(f.heap, C.addressof(large), C.byref(f.ctx)):
            allocations += 1; check(allocations < 2000, 'bounded large exhaustion')
        C.memset(C.byref(f.ctx), 0, C.sizeof(f.ctx))
        while new_object(f.heap, C.addressof(f.rmn_layout), C.byref(f.ctx)):
            allocations += 1; check(allocations < 100000, 'bounded minimum exhaustion')
        check(f.ctx.kind == 3, 'real heap OOM')
        C.memset(C.byref(f.ctx), 0, C.sizeof(f.ctx))
        f.method_init(member, target)
        check(f.ctx.kind == 3 and f.fields(member) == fields and not any(f.owner_roots), 'allocation failure published or leaked temporary roots')
        return dict(real_heap_allocations_to_OOM=allocations, Context_kind=3)
    case('real_heap_OOM_preserves_MemberName_and_finally', oom)
    def closed(f):
        member, target = new(f); fields = f.fields(member)
        check(fn(f.dll, 'boom_mhn_method_owner_close', U, P)(C.addressof(f.owner)) == 0, 'close owner')
        f.method_init(member, target)
        check(f.ctx.kind == 20 and f.fields(member) == fields and not any(f.owner_roots), 'closed owner admitted Method init')
    case('closed_owner_no_partial_MemberName_publication', closed)
    def domain(f, which):
        member, target = new(f); fields = f.fields(member); roots = bytes(f.owner_roots)
        saved = []
        def replace(obj, offset, value):
            saved.append((obj, offset, Q.from_address(C.addressof(obj) + offset).value))
            f.put64(obj, offset, value)
        try:
            if which == 'heapcell':
                cell = f.buffer(struct.pack('<Q', f.heap))
                replace(f.pool, 16, C.addressof(cell)); replace(f.jcls, 48, C.addressof(cell)); replace(f.nmth, 24, C.addressof(cell))
            else:
                metadata, offset = {'JCLS': (f.jcls, 80), 'RTYP': (f.rmap, 88),
                                    'NMTH': (f.nmth, 120), 'RMN_descriptor': (f.rmn_desc, 64),
                                    'RMN_layout': (f.rmn_layout, 72)}[which]
                copy = f.buffer(C.string_at(C.addressof(metadata), C.sizeof(metadata)))
                replace(f.opool, offset, C.addressof(copy))
            f.method_init(member, target)
            check(f.ctx.kind == 20 and f.fields(member) == fields and bytes(f.owner_roots) == roots and
                  U.in_dll(f.dll, 'fixture_rmn_initializations').value == 0,
                  'mixed owner/MHRM domain admitted or rooted foreign inputs: ' + which)
        finally:
            for obj, offset, value in reversed(saved): f.put64(obj, offset, value)
        return dict(rejected_before_RMN_initializer=True, root_bank_unchanged=True)
    for which in ('heapcell', 'JCLS', 'RTYP', 'NMTH', 'RMN_descriptor', 'RMN_layout'):
        case('exact_owner_MHRM_domain_join_' + which, lambda f, w=which: domain(f, w))
    return cases

def _artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def _read_reference(ref):
    check(_artifact(ref['path']) == ref, 'Changed direct input: ' + ref['path'])
    return json.loads(Path(ref['path']).read_text(encoding='utf8'))


def validate_inputs(args):
    """Validate consumed objects/images and immutable receipts, not old source trees."""
    candidate_ref = _artifact(args.production_candidate)
    verification_ref = _artifact(args.production_verification)
    candidate = json.loads(args.production_candidate.read_text(encoding='utf8'))
    verified = json.loads(args.production_verification.read_text(encoding='utf8'))
    check(verified['verified'] and verified['candidate'] == candidate_ref, 'Production candidate/proof binding differs')
    check(len(candidate['units']) == 1, 'One Method-init production unit required')
    unit = candidate['units'][0]
    check('boom_mhn_reflective_init_external' in unit['exports'], 'Production Method-init entry absent')
    refs = [_artifact(__file__), _artifact(F.__file__), _artifact(F.T.__file__),
            _artifact(FIXTURE_ASSEMBLY_PATH), candidate_ref, verification_ref,
            _artifact(args.fixture_verification)]
    for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
        check(_artifact(unit[key]['path']) == unit[key], 'Changed production ' + key)
        refs.append(unit[key])
    fixture = json.loads(args.fixture_verification.read_text(encoding='utf8'))
    check(fixture['verified'] and fixture['complete_fixture_COFF_equal'] is True and
          fixture['complete_PE_byte_equal'] is True, 'Complete fixture COFF/PE proof required')
    check(fixture['production_candidate'] == candidate_ref and fixture['production_verification'] == verification_ref and
          fixture['production_object'] == unit['object'], 'Fixture consumed different production code')
    source_fixture = fixture
    # The original fixture and its one replacement-only successor are data
    # receipts. Their temporary drivers are never imported or re-executed.
    if 'previous_fixture_verification' in fixture:
        refs.append(fixture['previous_fixture_verification'])
        source_fixture = _read_reference(fixture['previous_fixture_verification'])
    helper = [ref for ref in source_fixture['inputs'] if Path(ref['path']).name == 'helpers.asm']
    check(len(helper) == 1 and helper[0]['digest'] == _artifact(FIXTURE_ASSEMBLY_PATH)['digest'],
          'Installed fixture ASM differs from the actual tested source')
    for image in (fixture['actual_image'], fixture['canonical_image'], fixture['runtime']):
        check(_artifact(image['path']) == image, 'Changed actual fixture/runtime image')
        refs.append(image)
    check(Path(fixture['actual_image']['path']).read_bytes() == Path(fixture['canonical_image']['path']).read_bytes(),
          'Complete actual/canonical PE bytes differ')
    for ref in fixture['fixture_objects']:
        check(_artifact(ref['path']) == ref, 'Changed retained fixture object')
        refs.append(ref)
    native = []
    for path in args.native_verification:
        ref = _artifact(path); value = json.loads(path.read_text(encoding='utf8'))
        check(value['verified'] and value['production_candidate'] == candidate_ref and
              value['production_verification'] == verification_ref and value['production_object'] == unit['object'] and
              value['fixture_verification'] == _artifact(args.fixture_verification) and
              value['all_owners_heaps_closed'] is True and value['inputs_before_after_equal'] is True,
              'Native receipt is not the same tested production/fixture')
        native.append(ref); refs.append(ref)
    return dict(candidate=candidate_ref, verification=verification_ref, unit=unit,
                fixture=fixture, native_receipts=native, inputs=refs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--production-candidate', type=Path, required=True)
    parser.add_argument('--production-verification', type=Path, required=True)
    parser.add_argument('--fixture-verification', type=Path, required=True)
    parser.add_argument('--native-verification', type=Path, action='append', default=[])
    parser.add_argument('--validate-inputs-only', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    inputs = validate_inputs(args)
    if args.validate_inputs_only:
        check(inputs['inputs'] == [_artifact(ref['path']) for ref in inputs['inputs']], 'Direct inputs changed')
        print(json.dumps(dict(verified=True, validation_only=True, native_executed=False,
            production_object=inputs['unit']['object'], native_receipts=inputs['native_receipts'],
            historical_source_trees_reverified=False)), flush=True)
        return
    check(args.output is not None, '--output required for native execution')
    out = args.output.resolve()
    check(any(out.is_relative_to(ROOT / name) for name in ('.boom', 'target', 'dist')) and not out.exists(),
          'Fresh ignored project output required')
    out.mkdir()
    fixture = inputs['fixture']
    shutil.copyfile(fixture['runtime']['path'], out / 'boom-runtime.dll')
    count = 0
    with os.add_dll_directory(str(out)):
        rt = C.WinDLL(str(out / 'boom-runtime.dll'))
        def make():
            nonlocal count
            path = out / ('case-' + str(count) + '.dll'); count += 1
            shutil.copyfile(fixture['actual_image']['path'], path)
            return Fixture(rt, C.WinDLL(str(path)))
        results = run_smoke_cases(rt, make) + run_cases(rt, make)
    check(inputs['inputs'] == [_artifact(ref['path']) for ref in inputs['inputs']], 'Native inputs changed')
    proof = dict(verified=True, production_candidate=inputs['candidate'], production_verification=inputs['verification'],
        production_object=inputs['unit']['object'], fixture_verification=_artifact(args.fixture_verification),
        case_count=len(results), cases=results, requests=sum(r['requests'] for r in results),
        all_owners_heaps_closed=True, inputs_before_after_equal=True, inputs=inputs['inputs'],
        scope='controlled normal-oop metadata protocol; no original Java target execution or whole VM',
        typed_null_exception_construction_verified=False)
    with (out / 'verification.json').open('x', encoding='utf8', newline='\n') as stream:
        json.dump(proof, stream, indent=2); stream.write('\n')
    print(json.dumps(dict(verified=True, case_count=len(results), requests=proof['requests'])), flush=True)


if __name__ == '__main__':
    main()
