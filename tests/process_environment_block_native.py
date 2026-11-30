"""Native ProcessEnvironment Unicode snapshot tests, with no environment-value logs.

The sole real-OS worker starts with an explicit private environment. Controlled
ASM delegates cover errors and guard-page blocks. Runtime objects come from the
assembly heap and unchanged source-layout String factory, without a JVM.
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
import subprocess
import sys
import threading
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
DEFAULT_RUNTIME = ROOT/'.boom/hidden-class-captured-policy-v636-a/fixture-a/boom-runtime.dll'
DEFAULT_LIB = ROOT/'.boom/assembly-runtime-v143-combined-wait-ufl2-393131824107437a95fcc7033259579c/boom-runtime.lib'
FIXTURE = ROOT/'tests/fixtures/process_environment_block.asm'
P, Q, U = C.c_void_p, C.c_uint64, C.c_uint32


class Context(C.Structure):
    _fields_ = [('kind', U), ('pc', U), ('method', U), ('depth', U), ('pending', Q), ('opaque', Q)]


def check(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    p = Path(path).resolve()
    with p.open('rb') as f:
        h = hashlib.file_digest(f, 'sha256').hexdigest()
    return dict(path=str(p), digest=dict(size=p.stat().st_size, sha256=h))


def checked(ref):
    check(artifact(ref['path']) == ref, 'Immutable input changed: '+ref['path'])
    return Path(ref['path'])


def save(path, value):
    p = Path(path)
    with p.open('x', encoding='utf-8', newline='\n') as f:
        f.write(value if isinstance(value, str) else json.dumps(value, indent=2)+'\n')
    return artifact(p)


def module(name, path):
    s = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def fn(dll, name, result, *args):
    f = getattr(dll, name)
    f.restype, f.argtypes = result, args
    return f


def production(candidate, verification):
    c, v = [json.loads(Path(p).read_text()) for p in (candidate, verification)]
    check(v['verified'] and v['candidate'] == artifact(candidate), 'Production verification identity')
    check(v['complete_COFF_equal'] and v['complete_PE_byte_equal'] and v['source_wrapper_exact'], 'Production whole-machine proof')
    check(len(c['units']) == 1 and c['units'][0]['role'] == 'process-environment-block-kernel', 'Single ASM service')
    check(not c['units'][0]['imports'] and c['units'][0]['exports'] == ['boom_process_environment_block_service'], 'Exact service ABI')
    for r in c['inputs']+[c['abi']]:
        checked(r)
    for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
        checked(c['units'][0][key])
    return c


def tool(command, log):
    save(log.with_suffix('.command.json'), [str(x) for x in command])
    with log.open('xb') as f:
        z = subprocess.run([str(x) for x in command], stdout=f, stderr=subprocess.STDOUT,
                           timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    check(z.returncode == 0, 'Build tool failed; see '+str(log))


def build_fixture(out, c, runtime_dll, runtime_lib):
    out.mkdir()
    reader = module('process_environment_complete_COFF', ROOT/'scripts/jimage-owner-candidate.py')
    build_recipe = out/'source-native-driver.py'
    shutil.copyfile(__file__, build_recipe)
    paths = [build_recipe, FIXTURE, ROOT/'native/runtime/java_properties.asm',
             ROOT/'native/kernels/java_string_literals.inc', runtime_dll, runtime_lib,
             TOOLS/'ml64.exe', TOOLS/'link.exe', SDK/'kernel32.lib', SDK/'Synchronization.lib', Path(reader.__file__)]
    before = [artifact(p) for p in paths]
    exports = ['boom_process_environment_block_service', 'boom_java_property_copy', 'boom_java_string_literal',
               'fixture_peb_state', 'fixture_peb_get_w', 'fixture_peb_free_w', 'fixture_peb_get_a',
               'fixture_peb_free_a', 'fixture_peb_copy', 'fixture_peb_check_abi']
    all_units, all_coff, images = [], [], []
    for variant in ('actual', 'canonical'):
        d = out/variant
        d.mkdir()
        objects, units, facts = [checked(c['units'][0]['object' if variant == 'actual' else 'canonical_object'])], [], []
        texts = [('controlled-delegates', FIXTURE.read_text()),
                 ('normal-property-copy', (ROOT/'native/runtime/java_properties.asm').read_text()),
                 ('normal-string-factory', 'option casemap:none\n'+(ROOT/'native/kernels/java_string_literals.inc').read_text()+'\nEND\n')]
        for role, text in texts:
            asm, obj = d/(role+'.asm'), d/(role+'.obj')
            save(asm, text)
            tool([TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(obj), asm], d/(role+'-ml64.log'))
            facts.append(reader.normalized_coff(obj))
            objects.append(obj)
            units.append(dict(role=role, assembly=artifact(asm), object=artifact(obj)))
        shutil.copyfile(runtime_dll, d/'boom-runtime.dll')
        image = d/'process-environment-fixture.dll'
        tool([TOOLS/'link.exe', '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/INCREMENTAL:NO',
              '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/OUT:'+str(image), *objects, runtime_lib, SDK/'kernel32.lib', SDK/'Synchronization.lib',
              *['/EXPORT:'+n for n in exports]], d/'linker.log')
        images.append(artifact(image))
        all_units.append(units)
        all_coff.append(facts)
    check(all_coff[0] == all_coff[1], 'Complete controlled-fixture COFF equality')
    check(checked(images[0]).read_bytes() == checked(images[1]).read_bytes(), 'Complete fixture PE equality')
    check(before == [artifact(r['path']) for r in before], 'Fixture inputs unchanged')
    return save(out/'verification.json', dict(verified=True, production_object=c['units'][0]['object'], inputs=before,
        actual_image=images[0], canonical_image=images[1], runtime=artifact(out/'actual/boom-runtime.dll'),
        actual_units=all_units[0], canonical_units=all_units[1], complete_COFF_equal=True, complete_PE_byte_equal=True,
        source_factory_exact=True, controlled_OS_and_error_callbacks=True, native_executed=False))


def fixture_inputs(path, c):
    f = json.loads(Path(path).read_text())
    check(f['verified'] and f['complete_COFF_equal'] and f['complete_PE_byte_equal'], 'Fixture pair verification')
    check(f['production_object'] == c['units'][0]['object'], 'Fixture uses exact production object')
    for r in f['inputs']+[f['actual_image'], f['canonical_image'], f['runtime']]:
        checked(r)
    for row in f['actual_units']+f['canonical_units']:
        checked(row['assembly'])
        checked(row['object'])
    return f


class Arena:
    """Unmanaged source metadata; managed fields are written only by ASM."""
    def __init__(self, rt, dll, *, budget=2**20):
        self.rt, self.dll = rt, dll
        self.heap = fn(rt, 'boom_heap_create', P, Q)(budget)
        check(self.heap, 'Assembly heap create')
        self.cell = Q(self.heap)
        self.layout = C.create_string_buffer(struct.pack('<IIQII', 0x4f424a43, 2, 14, 1, 4))
        self.jslp = C.create_string_buffer(80)
        self.prop = C.create_string_buffer(112)
        self.pool = C.create_string_buffer(128)
        self.u32(self.jslp, 0, 0x4a534c50)
        self.u32(self.jslp, 4, 1)
        self.u32(self.jslp, 12, 1)
        self.u64(self.jslp, 40, C.addressof(self.layout))
        for offset, value in ((48, 0), (52, 12), (56, 8), (60, 13)):
            self.u32(self.jslp, offset, value)
        self.u32(self.prop, 0, 0x50524f50)
        self.u32(self.prop, 4, 2)
        self.u64(self.prop, 16, C.addressof(self.cell))
        self.u64(self.prop, 24, C.addressof(self.jslp))
        self.u64(self.prop, 88, self.address('fixture_peb_copy'))
        self.u64(self.prop, 104, self.address('boom_java_string_literal'))
        for offset, value in ((0, 0x50424550), (4, 1), (8, 128), (12, 65535), (88, 4680)):
            self.u32(self.pool, offset, value)
        for offset, value in ((16, C.addressof(self.prop)), (64, C.addressof(self.cell)),
                              (72, C.addressof(self.jslp)), (80, C.addressof(self.layout)), (96, 0x649), (104, 0x1649)):
            self.u64(self.pool, offset, value)
        for offset, name in ((24, 'fixture_peb_get_w'), (32, 'fixture_peb_free_w'),
                              (40, 'fixture_peb_get_a'), (48, 'fixture_peb_free_a'), (56, 'fixture_peb_copy')):
            self.u64(self.pool, offset, self.address(name))
        self.ctx = Context(0, 711, 712, 33, 0, 0xfedcba9876543210)
        self.values = []
        self.closed = False

    @staticmethod
    def u32(buf, off, value):
        U.from_address(C.addressof(buf)+off).value = value

    @staticmethod
    def u64(buf, off, value):
        Q.from_address(C.addressof(buf)+off).value = value

    def address(self, name):
        return C.cast(getattr(self.dll, name), P).value

    def call(self, *, pool=None, ctx=None, op=0):
        return fn(self.dll, 'boom_process_environment_block_service', Q, P, P, P, U)(
            C.byref(ctx or self.ctx), None, C.addressof(self.pool) if pool is None else pool, op)

    def block(self, units):
        a = (C.c_uint16*len(units))(*units)
        self.values.append(a)
        return C.addressof(a)

    def decode(self, oop):
        contains = fn(self.rt, 'boom_heap_contains', U, P, P)
        check(contains(self.heap, oop) == 1, 'Normal String is a live assembly-heap object')
        check(Q.from_address(oop-8).value == C.addressof(self.layout), 'Normal source String tag')
        check(Q.from_address(oop-16).value == 14 and U.from_address(oop-20).value == 1, 'Normal packed String layout')
        value, coder = Q.from_address(oop).value, C.c_ubyte.from_address(oop+12).value
        check(contains(self.heap, value) == 1 and coder in (0, 1), 'Normal String reference prefix and coder')
        check(Q.from_address(value-8).value == 264 and U.from_address(value-20).value == 0, 'Normal byte-array payload')
        b = C.string_at(value, Q.from_address(value-16).value)
        units = list(b) if coder == 0 else list(struct.unpack('<'+'H'*(len(b)//2), b))
        h = 0
        for unit in units:
            h = (31*h+unit)&0xffffffff
        check(U.from_address(oop+8).value == h and C.c_ubyte.from_address(oop+13).value == (h == 0), 'Java hash covers all UTF16 units including NUL')
        return units

    def close(self):
        check(fn(self.rt, 'boom_heap_destroy', U, P)(self.heap) == 1, 'Assembly heap destroy')
        self.closed = True


def worker(candidate, verification, fixture, output):
    started = time.monotonic()
    c = production(candidate, verification)
    f = fixture_inputs(fixture, c)
    rt = C.WinDLL(str(checked(f['runtime'])))
    dll = C.WinDLL(str(checked(f['actual_image'])))
    state = (C.c_ubyte*128).in_dll(dll, 'fixture_peb_state')
    cases, owners = [], []
    requests = 0
    def d(off):
        return U.from_address(C.addressof(state)+off).value
    def reset():
        C.memset(C.addressof(state), 0, 128)
    def put(off, value, wide=False):
        (Q if wide else U).from_address(C.addressof(state)+off).value = value
    def arena(**kw):
        a = Arena(rt, dll, **kw)
        owners.append(a)
        return a
    def run(name, body):
        nonlocal requests
        reset()
        before = sum(d(n) for n in (16, 24))
        detail = body()
        check(d(68) == 0 and d(72) == 0, 'Correct Free pointer and Win64 alignment')
        count = detail.pop('requests')
        requests += count
        row = dict(case=name, verified=True, requests=count, **detail)
        cases.append(row)
        print(json.dumps(row), flush=True)
    def text_case():
        a = arena()
        # Private values include a leading '=' drive entry, separators, Unicode,
        # an astral pair and a lone surrogate. They are never printed.
        units = [61, 88, 58, 61, 81, 0, 65, 61, 0x4e2d, 0xd83d, 0xde80, 0xd800, 0, 0]
        put(0, a.block(units), True)
        before = bytes(a.ctx)
        out = (Q*2)()
        oop = fn(dll, 'fixture_peb_check_abi', Q, P, P, P)(C.byref(a.ctx), C.addressof(a.pool), out)
        check(oop and out[0] == oop and out[1] == 0 and bytes(a.ctx) == before, 'Successful Context32 and nonvolatile GPR preservation')
        check(a.decode(oop) == units[:-1] and d(16) == d(20) == d(32) == 1 and d(24) == d(28) == 0, 'UTF16 separators preserved, final terminator discarded, W freed once')
        roots = (Q*1)(oop)
        collect = fn(rt, 'boom_heap_collect', Q, P, P, U)
        check(collect(a.heap, roots, 1) == 0 and a.decode(oop) == units[:-1], 'Rooted String preserves normal byte-array graph')
        check(collect(a.heap, None, 0) == 2, 'Removing explicit returned root reclaims String and value array')
        a.close()
        return dict(requests=1, UTF16_NULs_and_surrogates_preserved=True, normal_UFL2_String=True, paired_W_Free=1, GC_graph_verified=True)
    run('normal_UTF16_multientry_and_real_heap_graph', text_case)
    def empty_guard():
        a = arena()
        k = C.WinDLL('kernel32', use_last_error=True)
        allocate = fn(k, 'VirtualAlloc', P, P, Q, U, U)
        protect = fn(k, 'VirtualProtect', U, P, Q, U, P)
        release = fn(k, 'VirtualFree', U, P, Q, U)
        p = allocate(None, 8192, 0x3000, 4)
        check(p, 'Guard allocation')
        try:
            old = U()
            check(protect(p+4096, 4096, 1, C.byref(old)), 'No-access second page')
            C.c_uint16.from_address(p+4094).value = 0
            put(0, p+4094, True)
            check(a.decode(a.call()) == [] and d(20) == 1, 'Single final code unit on page boundary is sufficient')
        finally:
            check(release(p, 0, 0x8000), 'Guard mapping released')
        a.close()
        return dict(requests=1, final_single_NUL_at_page_boundary=True)
    run('empty_single_NUL_never_reads_next_page', empty_guard)
    def limits():
        a = arena()
        put(0, a.block([65]*65534+[0, 0]), True)
        check(len(a.decode(a.call())) == 65535 and not a.ctx.kind, '65535 exact boundary succeeds')
        put(0, a.block([65]*65535+[0, 0]), True)
        check(a.call() == 0 and a.ctx.kind == 20 and d(20) == 2 and d(32) == 1, '65536 fails without partial copy and still frees W')
        a.close()
        return dict(requests=2, accepted_units=65535, rejected_units=65536, truncation=False)
    run('shared_String_factory_limit_is_explicit_and_never_truncated', limits)
    def fallback():
        a = arena()
        put(36, 2)
        check(a.call() == 0 and a.ctx.kind == 3 and d(16) == d(24) == 1 and not d(20) and not d(28), 'Both OS getters NULL produce OOM')
        a.ctx.kind = 0
        ansi = C.create_string_buffer(b'PRIVATE649=A\0\0')
        a.values.append(ansi)
        put(8, C.addressof(ansi), True)
        check(a.call() == 0 and a.ctx.kind == 20 and d(28) == 1 and not d(32), 'ANSI block paired and default-charset decode explicitly unsupported')
        a.close()
        return dict(requests=2, both_NULL_OOM=True, ANSI_obtained_freed=True, legacy_decode_supported=False)
    run('W_NULL_original_A_probe_with_explicit_legacy_boundary', fallback)
    def incoming():
        a = arena()
        k = C.WinDLL('kernel32')
        p = fn(k, 'VirtualAlloc', P, P, Q, U, U)(None, 4096, 0x3000, 1)
        check(p, 'No-access metadata guard allocation')
        try:
            for kind, pending in ((16, 0x1122334455667788), (0, 0x8877665544332211)):
                a.ctx.kind, a.ctx.pending = kind, pending
                before = bytes(a.ctx)
                check(a.call(pool=p, op=0xffffffff) == 0 and bytes(a.ctx) == before, 'Incoming error preserves every byte before reading pool or op')
            check(sum(d(n) for n in (16, 20, 24, 28, 32)) == 0, 'Incoming pending makes zero external calls')
        finally:
            check(fn(k, 'VirtualFree', U, P, Q, U)(p, 0, 0x8000), 'No-access mapping released')
        a.close()
        return dict(requests=2, kind_and_pending_only=True, inaccessible_pool_not_read=True, full_Context32_preserved=True)
    run('incoming_errors_precede_all_unreadable_metadata_and_OS_access', incoming)
    def callback_errors():
        a = arena()
        put(0, a.block([65, 0, 0]), True)
        for mode in (1, 2, 3, 4, 5):
            a.ctx = Context(0, 711, 712, 33, 0, 0xfedcba9876543210)
            put(56, mode)
            before = bytes(a.ctx)
            check(a.call() == 0, 'Error callback never publishes an oop')
            if mode == 1:
                expected = Context(16, 0x76543210, 0x12345678, 99, 0x1122334455667788, 0x8877665544332211)
            elif mode in (4, 5):
                expected = Context.from_buffer_copy(before)
                expected.pending = 0x1122334455667788
            else:
                expected = Context.from_buffer_copy(before)
                expected.kind = 3 if mode == 2 else 20
            check(bytes(a.ctx) == bytes(expected), 'Full callback Context32 retained or null contract detected')
        for mode in (4, 5):
            a.ctx = Context(0, 711, 712, 33, 0, 0xfedcba9876543210)
            put(56, mode)
            put(60, 1)  # Controlled block only: no Windows allocation is leaked.
            expected = Context.from_buffer_copy(bytes(a.ctx))
            expected.pending = 0x1122334455667788
            check(a.call() == 0 and bytes(a.ctx) == bytes(expected), 'Free failure cannot overwrite pending-only callback state')
        check(d(20) == d(32) == 7, 'Every callback failure pairs W exactly once')
        a.close()
        return dict(requests=7, full_callback_Context32=True, pending_only_zero_and_nonzero_RAX=True, controlled_Free_failure_no_context_override=True)
    run('String_copy_errors_pending_only_and_finally_Free', callback_errors)
    def oom():
        a = arena(budget=4096)
        put(0, a.block([0x4e2d]*2000+[0, 0]), True)
        check(a.call() == 0 and a.ctx.kind == 3 and d(20) == 1, 'Real assembly heap exhaustion still frees Windows block')
        a.close()
        return dict(requests=1, real_assembly_heap_OOM=True, W_freed=True)
    run('real_normal_String_allocation_OOM_finally', oom)
    def guards():
        a = arena()
        original = bytes(a.pool)
        mutations = [(0, 0), (4, 2), (8, 120), (12, 65536), (88, 1), (92, 1), (112, 1), (120, 1)]
        for off, val in mutations:
            C.memmove(a.pool, original, 128)
            a.u32(a.pool, off, val)
            a.ctx.kind = 0
            check(a.call() == 0 and a.ctx.kind == 7, 'Malformed source pool rejected')
        for off in (64, 72, 80):
            C.memmove(a.pool, original, 128)
            a.u64(a.pool, off, C.addressof(a.pool))
            a.ctx.kind = 0
            check(a.call() == 0 and a.ctx.kind == 7, 'Source heap/String-domain mismatch rejected')
        check(not d(16), 'Malformed metadata rejected before OS read')
        a.close()
        return dict(requests=11, pre_OS_contract_guards=11)
    run('source_pool_shape_and_heap_String_domain_guards', guards)
    def real_os():
        a = arena()
        put(36, 1)
        units = a.decode(a.call())
        check(not a.ctx.kind and d(16) == d(20) == 1 and not d(24), 'Real Windows W/Free pair with normal String')
        text = bytes().join(struct.pack('<H', u) for u in units).decode('utf-16-le', 'surrogatepass')
        entries = text.split('\0')
        # All values below belong solely to this explicitly constructed child.
        check('BOOM649_PRIVATE=private-only-649' in entries and 'BOOM649_UNICODE='+chr(0x4e2d)+chr(0x1f680) in entries,
              'Private child sentinel values survive actual Windows snapshot')
        check(not text or text.endswith('\0'), 'Entry terminator retained while final block terminator discarded')
        length = len(units)
        a.close()
        return dict(requests=1, real_Windows_Get_Free_pair=True, explicit_private_child_environment=True,
                    values_recorded=False, UTF16_units=length, private_sentinels_verified=True)
    run('actual_Windows_snapshot_of_sanitized_owned_child', real_os)
    def threads():
        put(36, 1)
        arenas = [arena() for _ in range(4)]
        barrier = threading.Barrier(4)
        errors = []
        def execute(a):
            try:
                barrier.wait(timeout=10)
                for _ in range(16):
                    before = bytes(a.ctx)
                    u = a.decode(a.call())
                    check(u and bytes(a.ctx) == before, 'Concurrent native W snapshot and independent Context32')
            except BaseException:
                errors.append('Concurrent worker assertion failed')
        jobs = [threading.Thread(target=execute, args=(a,)) for a in arenas]
        for j in jobs:
            j.start()
        for j in jobs:
            j.join(20)
        check(not errors and all(not j.is_alive() for j in jobs), 'Four actual OS threads completed')
        check(d(16) == d(20) == d(32) == 64 and not d(24) and not d(28), 'Concurrent snapshots each freed exactly once')
        for a in arenas:
            a.close()
        return dict(requests=64, actual_OS_threads=4, process_environment_mutations=0, paired_snapshots=64)
    run('four_OS_threads_read_only_independent_snapshots', threads)
    check(all(a.closed for a in owners), 'All actual assembly heaps closed')
    save(output, dict(verified=True, production_candidate=artifact(candidate), production_verification=artifact(verification),
        production_object=c['units'][0]['object'], fixture_verification=artifact(fixture), cases=cases,
        case_count=len(cases), requests=requests, all_owners_heaps_closed=True, all_obtained_OS_blocks_paired=True,
        actual_Windows_snapshot_used=True, environment_values_recorded=False, global_environment_mutated=False,
        normal_UFL2_String_factory=True, legacy_default_charset_decode_supported=False, max_UTF16_units=65535,
        explicit_quiescent_GC_only=True, whole_VM_executed=False, original_client_started=False, full_game_ready=False,
        elapsed_seconds=time.monotonic()-started))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for n in ('candidate', 'verification', 'output'):
        p.add_argument('--'+n, type=Path, required=True)
    p.add_argument('--runtime-dll', type=Path, default=DEFAULT_RUNTIME)
    p.add_argument('--runtime-lib', type=Path, default=DEFAULT_LIB)
    p.add_argument('--fixture', type=Path)
    p.add_argument('--reuse-fixture', type=Path)
    p.add_argument('--worker', action='store_true')
    p.add_argument('--validate-inputs-only', action='store_true')
    a = p.parse_args()
    c = production(a.candidate, a.verification)
    if a.validate_inputs_only:
        if a.fixture:
            fixture_inputs(a.fixture, c)
        print(json.dumps(dict(verified=True, candidate=artifact(a.candidate))))
        return
    if a.worker:
        check(a.fixture, 'Explicit fixture required')
        worker(a.candidate, a.verification, a.fixture, a.output)
        return
    out = a.output.resolve()
    check(any(out.is_relative_to(ROOT/n) for n in ('.boom', 'dist')) and not out.exists(), 'Fresh ignored project output required')
    out.mkdir(parents=True)
    before = [artifact(p) for p in (Path(__file__), FIXTURE, a.candidate, a.verification)] + c['inputs']
    try:
        if a.reuse_fixture:
            fixture_inputs(a.reuse_fixture, c)
            f = artifact(a.reuse_fixture)
        else:
            f = build_fixture(out/'fixture', c, a.runtime_dll, a.runtime_lib)
        temp = out/'private-temp'
        temp.mkdir()
        # Deliberately do not copy the invoking process's environment.
        env = dict(SystemRoot=r'C:\Windows', WINDIR=r'C:\Windows', TEMP=str(temp), TMP=str(temp),
                   PATH=r'C:\Windows\System32', PYTHONIOENCODING='utf-8',
                   BOOM649_PRIVATE='private-only-649', BOOM649_UNICODE=chr(0x4e2d)+chr(0x1f680))
        cmd = [sys.executable, str(Path(__file__).resolve()), '--candidate', str(a.candidate.resolve()),
               '--verification', str(a.verification.resolve()), '--fixture', f['path'], '--output', str(out/'verification.json'), '--worker']
        save(out/'native-command.json', cmd)
        with (out/'native.log').open('xb') as log:
            z = subprocess.run(cmd, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
        check(z.returncode == 0, 'Owned native worker failed: '+str(out/'native.log'))
        check(before == [artifact(r['path']) for r in before], 'Native source and production inputs unchanged')
        save(out/'inputs-before-after.json', dict(verified=True, inputs=before, all_equal=True,
            native=artifact(out/'verification.json'), explicit_sanitized_environment=True, values_recorded=False))
        n = json.loads((out/'verification.json').read_text())
        print(json.dumps(dict(verification=artifact(out/'verification.json'), case_count=n['case_count'], requests=n['requests'])))
    except BaseException as e:
        save(out/'first-failure.json', dict(error=repr(e), traceback=traceback.format_exc()))
        raise


if __name__ == '__main__':
    main()
