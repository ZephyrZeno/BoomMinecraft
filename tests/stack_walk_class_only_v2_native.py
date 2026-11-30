"""SWCP144 v2 native protocol fixture; Root owns all builds and execution.

Normal objects, Class mirrors, RTYP and Trace TLS use the ASM runtime. The
callback and Thread registry are controlled ASM, not original Java 43024.
No collector runs while a native walk or callback is active.
"""
import argparse
from contextlib import contextmanager
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
ASM = ROOT / 'tests/fixtures/stack_walk_class_only_v2.asm'
KERNEL = ROOT / 'native/providers/stack_walk_class_only_v2.asm.inc'
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.lib')
SERVICE = 'boom_provider_stack_walk_service'
P, Q, U = C.c_void_p, C.c_uint64, C.c_uint32


class Context(C.Structure):
    _fields_ = [('kind', U), ('pc', U), ('method', U), ('depth', U), ('pending', Q), ('opaque', Q)]


def check(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def checked(value):
    check(artifact(value['path']) == value, 'Immutable input differs: ' + value['path'])
    return Path(value['path'])


def read(path):
    return json.loads(Path(path).read_bytes())


def save(path, value):
    with Path(path).open('x', encoding='utf8', newline='\n') as stream:
        stream.write(value if isinstance(value, str) else json.dumps(value, indent=2) + '\n')
    return artifact(path)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fn(dll, name, result, *args):
    function = getattr(dll, name)
    function.restype, function.argtypes = result, args
    return function


def production(candidate, verification):
    c, v = read(candidate), read(verification)
    check(v['verified'] and v['candidate'] == artifact(candidate) and v['complete_COFF_equal'],
          'Exact successful production source/canonical COFF pair required')
    code, = [u for u in c['units'] if SERVICE in u['exports']]
    check(set(code['exports']) == {SERVICE, 'boom_stack_walk_active_count', 'boom_stack_walk_counters'},
          'Isolated v2 kernel unit required, not a legacy combined candidate')
    for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
        checked(code[key])
    text = checked(code['assembly']).read_text(encoding='utf8').replace('\r\n', '\n')
    check(KERNEL.read_text(encoding='utf8') in text and 'SWV2_ERROR_IF_CLEAR MACRO' in text,
          'The production unit must contain this complete v2 kernel')
    for value in c.get('inputs', []):
        if isinstance(value, dict) and 'path' in value and 'digest' in value:
            checked(value)
    return c, code


def tool(command, log):
    save(log.with_suffix('.command.json'), list(map(str, command)))
    with log.open('xb') as stream:
        process = subprocess.run(list(map(str, command)), stdout=stream, stderr=subprocess.STDOUT,
                                 timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
    check(process.returncode == 0, 'Build failed: ' + str(log))


def build_fixture(out, code, runtime_dll, runtime_library):
    out.mkdir(parents=True)
    reader_path = ROOT / 'scripts/provider-native-artifacts.py'
    reader = load('stack_v2_complete_coff', reader_path)
    inputs = [artifact(__file__), artifact(ASM), artifact(KERNEL), artifact(reader_path),
              artifact(runtime_dll), artifact(runtime_library), artifact(SDK),
              artifact(TOOLS / 'ml64.exe'), artifact(TOOLS / 'link.exe')]
    exports = [SERVICE, 'boom_stack_walk_active_count', 'boom_stack_walk_counters',
               'boom_provider_stack_walk_pool', 'boom_java_class_pool',
               'fixture_sw_state', 'fixture_sw_receiver_layout', 'fixture_sw_thread',
               'fixture_sw_mode', 'fixture_sw_scope', 'fixture_sw_continuation',
               'fixture_sw_real_runtime_type', 'fixture_sw_real_class_load',
               'fixture_sw_first', 'fixture_sw_fetch', 'fixture_sw_callback',
               'fixture_sw_new_receiver', 'fixture_sw_new_buffer']
    variants = []
    for name in ('actual', 'canonical'):
        directory = out / name
        directory.mkdir()
        asm, obj, image = directory / 'controlled.asm', directory / 'controlled.obj', directory / 'stack-walk-v2.dll'
        asm.write_bytes(ASM.read_bytes())
        tool([TOOLS / 'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), asm], directory / 'ml64.log')
        production_object = checked(code['object' if name == 'actual' else 'canonical_object'])
        tool([TOOLS / 'link.exe', '/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
              '/INCREMENTAL:NO', '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/OUT:' + str(image),
              production_object, obj, runtime_library, SDK,
              *('/EXPORT:' + export for export in exports)], directory / 'link.log')
        variants.append(dict(assembly=artifact(asm), object=artifact(obj), image=artifact(image),
                             production_object=artifact(production_object), full_COFF=reader.normalized_coff(obj)))
    check(variants[0]['full_COFF'] == variants[1]['full_COFF'], 'Complete fixture COFF differs')
    check(checked(variants[0]['image']).read_bytes() == checked(variants[1]['image']).read_bytes(),
          'Complete fixture PE differs')
    for value in inputs:
        checked(value)
    return save(out / 'verification.json', dict(verified=True, actual=variants[0], canonical=variants[1],
        complete_COFF_equal=True, complete_PE_byte_equal=True, production_object=code['object'],
        production_canonical_object=code['canonical_object'], runtime_dll=artifact(runtime_dll),
        runtime_library=artifact(runtime_library), inputs=inputs, controlled_callback=True,
        original_doStackWalk_43024_executed=False, runtime_heap_Class_RTYP_Trace_are_real_ASM=True))


def fixture(path, code):
    f = read(path)
    check(f['verified'] and f['complete_COFF_equal'] and f['complete_PE_byte_equal'], 'Fixture pair required')
    check(f['production_object'] == code['object'] and f['production_canonical_object'] == code['canonical_object'],
          'Fixture did not reuse the exact production code objects')
    compatibility = f.get('runner_compatibility')
    if compatibility is not None:
        check(compatibility['kind'] == 'same_PE_host_Trace_root_and_diagnostics_v1',
              'Unknown fixture runner compatibility policy')
        check(compatibility['current_runner'] == artifact(__file__), 'Current runner identity differs')
        parent = read(checked(compatibility['parent_fixture_verification']))
        old, frozen = compatibility['previous_runner'], compatibility['immutable_previous_runner']
        check(old['path'] == str(Path(__file__).resolve()) and old['digest'] == frozen['digest'],
              'Only the exact previous runner may be resolved through its immutable snapshot')
        checked(frozen)
        checked(compatibility['source_delta'])
        check(sum(row == old for row in parent['inputs']) == 1,
              'Expected exactly one previous runner input in original fixture proof')
        expected = dict(parent)
        expected['inputs'] = [frozen if row == old else row for row in parent['inputs']]
        expected['inputs'] += [compatibility['current_runner'], compatibility['source_delta']]
        expected['runner_compatibility'] = compatibility
        check(f == expected, 'Fixture compatibility changes exceed one explicit source rebind')
    for value in f['inputs']:
        checked(value)
    for name in ('actual', 'canonical'):
        for key in ('assembly', 'object', 'image', 'production_object'):
            checked(f[name][key])
    checked(f['runtime_dll'])
    reader = load('stack_v2_fixture_rechecked_COFF', ROOT / 'scripts/provider-native-artifacts.py')
    for name in ('actual', 'canonical'):
        check(reader.normalized_coff(checked(f[name]['object'])) == f[name]['full_COFF'],
              'Complete fixture COFF no longer matches its original proof')
    check(f['actual']['full_COFF'] == f['canonical']['full_COFF'] and
          checked(f['actual']['image']).read_bytes() == checked(f['canonical']['image']).read_bytes(),
          'The reused complete fixture COFF/PE pair differs')
    return f


class Fixture:
    """Finite, explicitly controlled identities; no current game metadata claim."""
    def __init__(self, rt, dll):
        self.rt, self.dll, self.keep = rt, dll, []
        self.ctx = Context(0, 37, 91, 4, 0, 0x123456789ABCDEF0)
        self.calls = 0
        self.last_result = None
        # These are test metadata pointers, not Java heap fields. The only DLL
        # supplied here is the exact runtime artifact validated by fixture().
        real_type = C.cast(fn(rt, 'boom_runtime_type', P, P, P, P), P).value
        real_class = C.cast(fn(rt, 'boom_java_class_load', P, P, P, U), P).value
        check(real_type and real_class, 'Verified ASM runtime exports must be present')
        Q.in_dll(dll, 'fixture_sw_real_runtime_type').value = real_type
        Q.in_dll(dll, 'fixture_sw_real_class_load').value = real_class
        self.state = (C.c_ubyte * 384).in_dll(dll, 'fixture_sw_state')
        self.pool = (C.c_ubyte * 144).in_dll(dll, 'boom_provider_stack_walk_pool')
        self.jcls = (C.c_ubyte * 144).in_dll(dll, 'boom_java_class_pool')
        self.heap = fn(rt, 'boom_heap_create', P, Q)(4 << 20)
        check(self.heap, 'Normal ASM heap create')
        self.cell = (Q * 1)(self.heap)
        self.types = [self.buffer(bytes(40)) for _ in range(16)]
        for ident, value in enumerate(self.types):
            kind = 0 if ident == 0 else 3 if ident == 6 else 1
            component = C.addressof(self.types[1]) if ident == 6 else 0
            C.memmove(value, struct.pack('<4I2Q2I', 0x54595045, 1, kind, 0, component, 0, 0, 0), 40)
        self.class_layout = self.buffer(struct.pack('<IIQII', 0x4F424A43, 2, 24, 3, 3))
        self.thread_layout = self.buffer(struct.pack('<IIQII', 0x4F424A43, 2, 8, 0, 1))
        self.result_layout = self.buffer(struct.pack('<IIQII', 0x4F424A43, 2, 8, 0, 1))
        receiver_layout = C.addressof((C.c_ubyte * 24).in_dll(dll, 'fixture_sw_receiver_layout'))
        rows = [struct.pack('<QQIIQII', address, C.addressof(self.types[ident]), ident, 0, size, refs, 0)
                for address, ident, size, refs in ((C.addressof(self.class_layout), 1, 24, 3),
                    (C.addressof(self.thread_layout), 12, 8, 0), (C.addressof(self.result_layout), 13, 8, 0),
                    (receiver_layout, 3, 72, 6))]
        rows.append(struct.pack('<QQIIQII', C.addressof(self.types[6]), C.addressof(self.types[6]), 6, 2, 0, 0, 3))
        self.rows = self.buffer(b''.join(rows))
        self.rmap = self.buffer(struct.pack('<4I2Q', 0x52545950, 1, len(rows), 16, C.addressof(self.rows), 0))
        self.roots, self.reverse = (Q * 16)(), (Q * 128)()
        self.loaders, self.modules, self.module_loaders = (Q * 1)(), (Q * 1)(), (U * 1)()
        records = b''.join(struct.pack('<Q8IQ', C.addressof(t), 1 if ident == 6 else 0xFFFFFFFF,
                                      0xFFFFFFFF, 0, 0, 1, 1, 65, 0, 0)
                           for ident, t in enumerate(self.types))
        self.records = self.buffer(records)
        for offset, value in ((0, 0x4A434C53), (4, 1), (12, 16), (80, 63), (84, 1),
                              (88, 1), (92, 1), (96, 0), (100, 8), (104, 16), (108, 1)):
            self.u(self.jcls, offset, value)
        for offset, value in ((16, C.addressof(self.roots)), (24, C.addressof(self.records)),
            (32, C.addressof(self.class_layout)), (40, C.addressof(self.rmap)), (48, C.addressof(self.cell)),
            (56, C.addressof(self.loaders)), (64, C.addressof(self.modules)), (72, C.addressof(self.reverse)),
            (112, C.addressof(self.types[14])), (120, C.addressof(self.types[15])), (128, C.addressof(self.module_loaders))):
            self.q(self.jcls, offset, value)
        self.mirrors = [fn(rt, 'boom_java_class_load', P, P, P, U)(C.byref(self.ctx), C.addressof(self.jcls), i)
                        for i in range(16)]
        check(all(self.mirrors) and not self.ctx.kind and not self.ctx.pending, 'Real canonical Class mirror bank')
        self.thread = fn(rt, 'boom_object_new', P, P, P, P)(self.heap, C.addressof(self.thread_layout), C.byref(self.ctx))
        self.result = fn(rt, 'boom_object_new', P, P, P, P)(self.heap, C.addressof(self.result_layout), C.byref(self.ctx))
        check(self.thread and self.result, 'Normal Thread-shaped/control result objects')
        self.q(self.state, 0, self.heap)
        self.q(self.state, 16, self.thread)
        self.q(self.state, 32, self.result)
        self.q(self.state, 80, self.result)
        self.args = (Q * 5)(self.heap, self.thread, C.addressof(self.types[6]), 8, self.result)
        self.receiver = self.new_receiver()
        self.frames = self.new_buffer()
        self.q(self.state, 8, self.receiver)
        self.q(self.state, 24, self.frames)
        trace_rows = [(43032, 32, 9, 0), (43033, 32, 9, 0), (43030, 0, 9, 64),
                      (43036, 0, 3, 10), (43151, 8, 7, 64), (221437, 0, 10, 10),
                      (491849, 0, 11, 7), (99, 0, 13, 16), (98, 16, 10, 10), (97, 4, 10, 10)]
        self.trace_rows = self.buffer(b''.join(struct.pack('<IIQIIQ', uid, flags, C.addressof(self.types[holder]),
                                                        length, holder, 0) for uid, flags, holder, length in trace_rows))
        self.trace = self.buffer(struct.pack('<6I3Q', 0x5452504C, 3, 0, 0xFFFFFFFF, len(trace_rows), 0,
                                             C.addressof(self.trace_rows), 0, 0))
        self.skips = (U * 3)(9, 3, 7)
        for offset, value in ((0, 0x53574350), (4, 1), (8, 1), (12, 128), (80, 3)):
            self.u(self.pool, offset, value)
        pointers = {16: C.addressof(self.cell), 24: C.addressof(self.trace), 32: C.addressof(self.jcls),
                    40: C.addressof(self.cell), 48: C.addressof(self.rmap),
                    56: C.addressof(self.types[7]), 64: C.addressof(self.types[6]),
                    72: C.addressof(self.skips), 128: C.addressof(self.types[8]),
                    136: C.addressof(self.types[3])}
        for offset, symbol in ((88, 'fixture_sw_thread'), (96, 'fixture_sw_mode'),
            (104, 'fixture_sw_scope'), (112, 'fixture_sw_continuation'), (120, 'fixture_sw_callback')):
            pointers[offset] = C.cast(getattr(dll, symbol), P).value
        for offset, value in pointers.items():
            self.q(self.pool, offset, value)

    def buffer(self, data):
        result = C.create_string_buffer(data, len(data))
        self.keep.append(result)
        return result

    @staticmethod
    def u(value, offset, data):
        U.from_address(C.addressof(value) + offset).value = data

    @staticmethod
    def q(value, offset, data):
        Q.from_address(C.addressof(value) + offset).value = data

    def new_receiver(self):
        value = fn(self.dll, 'fixture_sw_new_receiver', P, P, P)(C.byref(self.ctx), self.args)
        check(value and not self.ctx.kind, 'ASM normal CallerClassFinder-shaped object')
        return value

    def new_buffer(self):
        value = fn(self.dll, 'fixture_sw_new_buffer', P, P, P)(C.byref(self.ctx), self.args)
        check(value, 'ASM normal reference array allocation')
        return value

    def state_q(self, offset):
        return Q.from_address(C.addressof(self.state) + offset).value

    def active(self):
        return Q.in_dll(self.dll, 'boom_stack_walk_active_count').value

    @contextmanager
    def trace_chain(self, indices=(6, 5, 4, 3, 2)):
        # Each with statement binds its own actual Context address. Tests may
        # replace f.ctx between statements, never while this root is live.
        context = self.ctx
        entry = bytes(context)
        check(not context.kind and not context.pending, 'Trace setup requires a clear Context')
        seed = C.create_string_buffer(48)
        seeded = False
        nodes = []
        try:
            # The real frame runtime grants a root lease only at depth <= 1.
            # Row8 already describes a represented hidden16 frame; it cannot
            # become an additional business caller in the Class-only fill.
            context.depth = 1
            check(fn(self.rt, 'boom_trace_enter', U, P, P, P, P)(C.addressof(self.trace), seed,
                C.addressof(self.trace_rows) + 8 * 32, C.byref(context)) == 0, 'Real Trace root enter')
            seeded = True
            C.memmove(C.byref(context), entry, 32)
            check(U.from_buffer(seed, 28).value == 1 and Q.from_buffer(self.trace, 32).value == 1,
                  'The real seed must own exactly one Context Trace lease')
            for index in indices:
                node = C.create_string_buffer(48)
                check(fn(self.rt, 'boom_trace_enter', U, P, P, P, P)(C.addressof(self.trace), node,
                    C.addressof(self.trace_rows) + index * 32, C.byref(context)) == 0, 'Real Trace TLS enter')
                nodes.append(node)
            yield
            check(self.ctx is context, 'Context address changed while its real Trace root was live')
        finally:
            original = bytes(context)
            context.kind = context.pending = 0
            try:
                for node in reversed(nodes):
                    check(fn(self.rt, 'boom_trace_leave', U, P, P, P)(C.addressof(self.trace), node, C.byref(context)) == 0,
                          'Real Trace TLS leave')
                if seeded:
                    check(fn(self.rt, 'boom_trace_leave', U, P, P, P)(C.addressof(self.trace), seed, C.byref(context)) == 0,
                          'Real Trace root leave')
                    check(Q.from_buffer(self.trace, 32).value == 0, 'Real root lease must be released')
                    check(not fn(self.rt, 'boom_trace_head', P, P, P)(C.addressof(self.trace), C.byref(context)),
                          'Trace TLS head must be empty after the final real root leave')
            finally:
                C.memmove(C.byref(context), original, 32)

    def first(self, count=6, skip=0, receiver=None, frames=None):
        argv = (Q * 8)(receiver or self.receiver, 6, skip, 0, 0, count, 2, frames or self.frames)
        self.calls += 1
        self.last_result = fn(self.dll, 'fixture_sw_first', Q, P, P)(C.byref(self.ctx), argv)
        return self.last_result

    def direct(self, op, argv, pool=None):
        self.calls += 1
        self.last_result = fn(self.dll, SERVICE, Q, P, P, P, U)(C.byref(self.ctx), argv,
                                                             C.addressof(self.pool) if pool is None else pool, op)
        return self.last_result

    def callback_error(self, ctx, mode=1, result=None):
        C.memmove(C.addressof(self.state) + 288, bytes(ctx), 32)
        self.u(self.state, 56, mode)
        self.q(self.state, 80, self.result if result is None else result)

    def close(self):
        check(self.active() == 0, 'Live native anchor leaked')
        check(Q.from_address(self.frames).value == 0, 'Original Thread magic not cleared')
        check(fn(self.rt, 'boom_trace_release', U, P)(C.addressof(self.trace)) == 0, 'Trace TLS/lease teardown')
        check(fn(self.rt, 'boom_heap_destroy', U, P)(self.heap) == 1, 'Normal ASM heap close')

    def diagnostic(self):
        """Known controlled memory only, before teardown; no pointer following."""
        counters = (Q * 8).in_dll(self.dll, 'boom_stack_walk_counters')
        return dict(Context32_hex=bytes(self.ctx).hex(), last_result=self.last_result,
                    controlled_state384_hex=bytes(self.state).hex(), production_counters=list(counters),
                    production_active=self.active(), top_level_requests=self.calls,
                    controlled_original_frames_0_to_7=[Q.from_address(self.frames + i * 8).value for i in range(8)],
                    trace_header48_hex=bytes(self.trace).hex(), only_owned_test_memory_read=True)


def cases(runtime, image, out):
    check(os.name == 'nt', 'Native tests require Windows')
    rt = C.WinDLL(str(runtime))
    results, requests = [], 0

    def case(name, body):
        nonlocal requests
        directory = out / name
        directory.mkdir()
        copy = directory / 'fixture.dll'
        shutil.copy2(image, copy)
        check(artifact(copy)['digest'] == artifact(image)['digest'], 'Case DLL copy differs')
        dll = C.WinDLL(str(copy))
        f = Fixture(rt, dll)
        primary_error = None
        try:
            detail = body(f) or {}
            requests += f.calls
            results.append(dict(case=name, passed=True, top_level_requests=f.calls, **detail))
        except BaseException as error:
            primary_error = error
            save(directory / 'controlled-first-failure.json',
                 dict(error=repr(error), traceback=traceback.format_exc(), fixture=f.diagnostic()))
            raise
        finally:
            try:
                f.close()
            except BaseException as error:
                save(directory / 'controlled-close-failure.json',
                     dict(error=repr(error), traceback=traceback.format_exc(), prior_case_error=repr(primary_error)))
                if primary_error is None:
                    raise
        results[-1]['all_anchors_Trace_leases_and_heap_closed'] = True

    def incoming(f):
        for kind, pending in ((0, 1), (16, f.result), (20, 0), (0, f.result)):
            for op in (0, 1, 2, 99):
                f.ctx = Context(kind, 0xABCD, 0x7654, 127, pending, 0x8877665544332211)
                before = bytes(f.ctx)
                check(f.direct(op, 1, pool=1) == 0 and bytes(f.ctx) == before, 'Incoming full32 short circuit')
        check(f.state_q(40) == 0 and U.from_address(C.addressof(f.state) + 60).value == 0,
              'Incoming error touched controlled callbacks/helpers')
    case('incoming_kind_or_pending_before_unreadable_pool_and_argv', incoming)

    def mirrors(f):
        before = bytes(f.ctx)
        check(fn(f.rt, 'boom_heap_contains', U, P, P)(f.heap, f.result) == 1 and
              Q.from_address(f.result - 8).value == C.addressof(f.result_layout),
              'The forwarded result is the controlled normal heap Object, not a fabricated Class result')
        with f.trace_chain():
            check(f.first() == f.result and bytes(f.ctx) == before, 'Callback normal Object must be forwarded')
        check([Q.from_address(f.frames + i * 8).value for i in range(2, 4)] == [f.mirrors[10], f.mirrors[11]],
              'Two genuine canonical Class mirrors from controlled Trace')
        check(f.state_q(40) == 1 and f.state_q(176) == 4 and Q.from_address(f.frames + 8).value == 0,
              'One callback/end4 and reserved slot1')
        check(all(f.roots[i] == f.mirrors[i] for i in range(16)), 'Class results are in the JCLS root bank')
        return dict(normal_Class_mirrors=True, Object_result_forwarded=True, original_Java_callback=False)
    case('real_JCLS_mirrors_and_controlled_callback_Object_forwarding', mirrors)

    def first_error(f):
        for kind, pending in ((0, f.result), (16, f.result), (32, f.result)):
            for result in (0, f.result):
                expected = Context(kind, 111, 222, 53, pending, 0xFEDCBA9876543210)
                f.ctx = Context(0, 37, 91, 4, 0, 0x123456789ABCDEF0)
                f.callback_error(expected, mode=2, result=result)
                with f.trace_chain():
                    check(f.first() == 0 and bytes(f.ctx) == bytes(expected), 'Cleanup replaced source error32')
                check(not f.active() and Q.from_address(f.frames).value == 0, 'Error leaked anchor/magic')
    case('callback_pending_and_kind_preserved_over_corrupt_magic_cleanup', first_error)

    def helpers(f):
        for ordinal in range(1, 10):
            f.ctx = Context(0, 37, 91, 4, 0, 0x123456789ABCDEF0)
            expected = Context(0, ordinal, 123, 17, f.result, 0x0102030405060708)
            C.memmove(C.addressof(f.state) + 288, bytes(expected), 32)
            f.u(f.state, 60, 0)
            f.u(f.state, 64, ordinal)
            with f.trace_chain():
                check(f.first() == 0 and bytes(f.ctx) == bytes(expected), 'Helper pending-only result was consumed')
            check(not f.active(), 'Helper error published a live anchor')
    case('nonzero_helper_returns_with_pending_only_never_consumed', helpers)

    def cleanup(f):
        f.u(f.state, 56, 3)
        with f.trace_chain():
            check(f.first() == 0 and f.ctx.kind == 7 and not f.ctx.pending, 'Clear Context cleanup failure')
    case('corrupt_magic_without_prior_error_reports_protocol7', cleanup)

    def fetch(f):
        new = f.new_buffer()
        f.q(f.state, 184, new)
        f.u(f.state, 56, 4)
        with f.trace_chain(indices=(7, 6, 5, 4, 3, 2)):
            check(f.first(count=1) == f.result and f.ctx.kind == f.ctx.pending == 0, 'Continuation batch')
        check(f.state_q(200) == 4 and [Q.from_address(new + i * 8).value for i in (2, 3)] ==
              [f.mirrors[11], f.mirrors[13]], 'Cursor must advance once, preserving the final decoded frame')
        check(Q.from_address(new).value == f.thread, 'New-array reserved Thread copy contract')
        # Only the original anchor-bearing buffer is invalidated by the native finally.
        return dict(resized_buffer_magic_retained=True, subsequent_cursor_end_index=4,
                    known_controlled_internal_requests=1, internal_request='callback_fetch')
    case('continuation_fetch_end_index_and_resized_reserved_slots', fetch)

    def nested(f):
        nested_receiver, nested_frames = f.new_receiver(), f.new_buffer()
        f.q(f.state, 208, nested_receiver)
        f.q(f.state, 216, nested_frames)
        f.u(f.state, 56, 5)
        with f.trace_chain():
            check(f.first(count=2) == f.result and not f.ctx.kind and not f.ctx.pending, 'Nested distinct source receiver')
        check(f.state_q(224) == f.result and f.state_q(192) != f.state_q(248), 'Owned anchor generations must differ')
        check(Q.from_address(nested_frames).value == 0 and not f.active(), 'Nested finally')
        return dict(known_controlled_internal_requests=1, internal_request='callback_nested_first')
    case('nested_walks_unique_anchors_and_both_finally_paths', nested)

    def stale(f):
        with f.trace_chain():
            check(f.first() == f.result, 'Initial walk')
            check(f.state_q(192) != 0 and not f.active(), 'The expired anchor was once owned and is now unlinked')
            args = (Q * 6)(f.receiver, 6, f.state_q(192), 1, 2, f.frames)
            f.calls += 1
            check(fn(f.dll, 'fixture_sw_fetch', Q, P, P)(C.byref(f.ctx), args) == 0 and f.ctx.kind == 7,
                  'Expired numeric anchor must not dereference old native stack memory')
            check(f.state_q(40) == 1, 'Expired anchor replay must not re-enter the controlled callback')
    case('expired_anchor_replay_rejected_without_dereference', stale)

    def generated(f):
        with f.trace_chain(indices=(6, 9, 4, 3, 2)):
            check(f.first() == 0 and f.ctx.kind == 20, 'Generated frame must retain the old explicit refusal')
        check(f.state_q(40) == 0, 'Unsupported generated frame reached callback')
    case('generated4_domain_stays_explicit_unsupported', generated)

    def hidden(f):
        with f.trace_chain(indices=(6, 8, 5, 4, 3, 2)):
            check(f.first(count=2) == f.result and not f.ctx.kind, 'Represented hidden16 filter')
        check([Q.from_address(f.frames + i * 8).value for i in (2, 3)] == [f.mirrors[10], f.mirrors[11]],
              'Hidden frame was incorrectly materialized or changed cursor order')
    case('represented_hidden16_filtered_before_Class_fill', hidden)

    def bad_mode(f):
        args = (Q * 8)(f.receiver, 2, 0, 0, 0, 6, 2, f.frames)
        check(f.direct(1, args) == 0 and f.ctx.kind == 20 and f.state_q(40) == 0, 'Other modes remain unsupported')
    case('unsupported_mode_does_not_call_Java_or_publish_anchor', bad_mode)
    return results, requests


def main(args):
    _, code = production(args.candidate, args.verification)
    check(args.output.resolve().is_relative_to(ROOT / '.boom') and not args.output.exists(), 'Fresh ignored output required')
    if args.build_fixture:
        check(args.runtime_dll and args.runtime_library and not args.fixture_verification and not args.validate_inputs,
              'Build requires explicit runtime DLL/importlib; separate from validation/execution')
        print(json.dumps(build_fixture(args.output, code, args.runtime_dll, args.runtime_library)), flush=True)
        return
    check(args.fixture_verification, 'Explicit prebuilt fixture verification required')
    f = fixture(args.fixture_verification, code)
    inputs = [artifact(__file__), artifact(ASM), artifact(KERNEL), artifact(args.candidate), artifact(args.verification),
              artifact(args.fixture_verification), code['object'], code['canonical_object'], f['runtime_dll'],
              f['actual']['image'], f['canonical']['image']]
    args.output.mkdir(parents=True)
    result, count = ([], 0) if args.validate_inputs else cases(checked(f['runtime_dll']), checked(f['actual']['image']), args.output)
    for value in inputs:
        checked(value)
    proof = save(args.output / 'verification.json', dict(verified=True, validation_only=args.validate_inputs,
        production_candidate=artifact(args.candidate), production_verification=artifact(args.verification),
        production_object=code['object'], fixture_verification=artifact(args.fixture_verification),
        groups=len(result), top_level_requests=count, cases=result, all_owners_heaps_closed=True,
        request_count_scope='top-level host calls; not a total of all production service invocations',
        known_controlled_internal_requests=sum(row.get('known_controlled_internal_requests', 0) for row in result),
        inputs_before_after_equal=True, inputs=inputs, real_ASM_heap_RTYP_Class_Trace=True,
        controlled_ASM_callback_and_Thread_registry=True, original_43024_Java_executed=False,
        real_Trace_seed_lease_enter_leave_per_with=bool(result), Trace_ready_or_lease_fields_fabricated=False,
        callback_result_is_controlled_normal_Object=True, automatic_GC_or_callback_GC_tested=False,
        GC_policy='explicit_quiescent_only_unchanged', whole_VM_or_game_executed=False,
        native_facades_executed=False))
    print(json.dumps(proof), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'verification', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('fixture-verification', 'runtime-dll', 'runtime-library'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--build-fixture', action='store_true', help='Root-owned actual/canonical fixture ML/LINK pair')
    parser.add_argument('--validate-inputs', action='store_true', help='No DLL load or native calls')
    args = parser.parse_args()
    try:
        main(args)
    except BaseException as error:
        if args.output.is_dir() and not (args.output / 'first-failure.json').exists():
            save(args.output / 'first-failure.json', dict(error=repr(error), traceback=traceback.format_exc()))
        raise
