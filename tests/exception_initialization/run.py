"""Native SCEX160 dispatch regressions with explicitly synthetic constructors.

Builds a test DLL from the production assembly callback body. All operations
under test, including class publication, type lookup and allocation, execute
assembly. Fixture constructors do not demonstrate original Java execution.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
U, Q, P = c.c_uint32, c.c_uint64, c.c_void_p


def require(value, message):
    if not value:
        raise AssertionError(message)


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def checked(ref):
    require(artifact(ref['path']) == ref, 'Input changed: ' + ref['path'])
    return Path(ref['path'])


def bind(library, name, result, *args):
    function = getattr(library, name)
    function.restype, function.argtypes = result, args
    return function


class Context(c.Structure):
    _fields_ = [('kind', U), ('pc', U), ('uid', U), ('depth', U),
                ('pending', Q), ('pool', Q), ('fixture_oop', Q), ('mode', Q),
                ('constructors', U), ('causes', U), ('initializers', U), ('padding', U)]


def main(args):
    out = args.output.resolve()
    require(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored test output required')
    out.mkdir(parents=True)
    components = json.loads(args.components.read_bytes())
    require(components['verified'] and components['actual_canonical_unwind_COFF_equal'] and
            components['previous_entire_unwind_COFF_reproduced'], 'Source-reproduced runtime required')
    refs = [artifact(__file__), artifact(args.components), artifact(args.ml64), artifact(args.link),
            artifact(ROOT / 'native/providers/normal_exception_initialization.asm.inc'),
            artifact(Path(__file__).with_name('fixtures.asm')),
            components['runtime'], components['runtime_import_library']]
    current_unwind = artifact(ROOT / 'native/runtime/unwind.asm')
    require(current_unwind in components['inputs'], 'Runtime contains the current dispatch source')
    refs.append(current_unwind)
    for ref in refs:
        checked(ref)
    source = 'option casemap:none\n'
    source += checked(refs[4]).read_text(encoding='utf8')
    source += checked(refs[5]).read_text(encoding='utf8') + '\nEND\n'
    asm, obj, dll = (out / name for name in ('fixture.asm', 'fixture.obj', 'fixture.dll'))
    asm.write_text(source, encoding='utf8', newline='\n')
    runtime = out / 'boom-runtime.dll'
    runtime.hardlink_to(checked(components['runtime']))
    exports = ['boom_normal_exception_init_failure', 'boom_normal_exception_class_failed',
               'fixture_initializer_constructor', 'fixture_missing_constructor',
               'fixture_init_cause', 'fixture_throw_initializer']
    commands = [[args.ml64, '/nologo', '/c', '/Fo' + str(obj), asm],
                [args.link, '/nologo', '/dll', '/noentry', '/brepro', '/out:' + str(dll),
                 obj, checked(components['runtime_import_library']), *['/export:' + name for name in exports]]]
    for index, command in enumerate(commands):
        with (out / ('build-' + str(index) + '.log')).open('xb') as log:
            result = subprocess.run(list(map(str, command)), cwd=out, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
        require(result.returncode == 0, 'Native test build ' + str(index))
    with os.add_dll_directory(str(out)):
        rt, fixture = c.CDLL(str(runtime)), c.CDLL(str(dll))
    create = bind(rt, 'boom_heap_create', P, Q)
    destroy = bind(rt, 'boom_heap_destroy', U, P)
    allocate = bind(rt, 'boom_object_new', P, P, P, P)
    initial = bind(rt, 'boom_exception_init_failure', P, P)
    failed = bind(rt, 'boom_exception_class_failed', None, P, P)
    ensure = bind(rt, 'boom_class_ensure32', U, P, P)
    address = lambda name: c.cast(getattr(fixture, name), P).value
    # Distinct synthetic layouts and TypeDescs model Throwable, Error, EIIE,
    # NCDF and an unrelated class. No source class IDs or Java Code are claimed.
    layouts = [(Q * 3)(0x24f424a43, 44, (6 << 32) | 5) for _ in range(5)]
    types = [(Q * 5)(0x154595045, 1) for _ in range(5)]
    ancestors = [(Q * len(ids))(*[c.addressof(types[i]) for i in ids])
                 for ids in ((), (0,), (0, 1), (0, 1), ())]
    rows = (Q * 25)()
    for i, (typ, layout, lineage) in enumerate(zip(types, layouts, ancestors)):
        typ[3], typ[4] = c.addressof(lineage), len(lineage)
        rows[5*i:5*i+5] = [c.addressof(layout), c.addressof(typ), i, 44, 5]
    mapping = (Q * 4)(0x152545950, (5 << 32) | 5, c.addressof(rows), 0)
    heap = P(create(16 << 20))
    require(heap.value, 'Native test heap')
    eiie = (Q * 8)(0x2434c4153, 2)
    ncdf = (Q * 8)(0x2434c4153, 2)
    pool = (Q * 20)(0x158454353, 160,
        address('boom_normal_exception_init_failure'), address('boom_normal_exception_class_failed'),
        c.addressof(heap), c.addressof(mapping), c.addressof(types[0]), c.addressof(types[1]),
        c.addressof(layouts[2]), c.addressof(eiie), address('fixture_initializer_constructor'),
        c.addressof(layouts[3]), c.addressof(ncdf), address('fixture_missing_constructor'), address('fixture_init_cause'))
    keepalive = []

    def new(index):
        ctx = Context()
        oop = allocate(heap, layouts[index], c.byref(ctx))
        require(oop and not ctx.kind, 'Fixture object allocation')
        return oop

    cause, error, unrelated = new(0), new(1), new(4)

    def context(kind=16, pending=cause, *, plan=pool, mode=0):
        return Context(kind, 42, 703, 31, pending, c.addressof(plan), cause, mode)

    def descriptor(kind=16, root=cause, state=3):
        cell = Q(root)
        value = (Q * 8)(0x2434c4153, state, 0, 0, kind, 0, 0, c.addressof(cell))
        keepalive.extend((cell, value))
        return value

    cases = []

    def passed(name):
        cases.append(name)

    require(not initial(None), 'Null context')
    passed('null context')
    ctx = context(pending=error)
    require(initial(c.byref(ctx)) == error and ctx.kind == 16 and ctx.pending == error and
            not ctx.constructors, 'Original Error identity')
    passed('Error identity without allocation')
    ctx = context()
    wrapper = initial(c.byref(ctx))
    require(wrapper and wrapper != cause and ctx.kind == 16 and ctx.pending == wrapper and
            P.from_address(wrapper - 8).value == c.addressof(layouts[2]) and
            Q.from_address(wrapper + 16).value == cause and ctx.constructors == 1, 'EIIE wrapping')
    passed('non-Error wraps through constructor fixture')
    for kind in (3, 20, 45057):
        ctx = context(kind, 0)
        require(not initial(c.byref(ctx)) and ctx.kind == kind and not ctx.pending and
                not ctx.constructors, 'Raw diagnostic ' + str(kind))
        failed_ctx = context(0, 0)
        failed(c.byref(failed_ctx), descriptor(kind, 0))
        require(failed_ctx.kind == kind and not failed_ctx.pending and not failed_ctx.constructors,
                'Cached raw diagnostic ' + str(kind))
        passed('raw diagnostic preserved ' + str(kind))
    for kind, oop in ((0, 0), (20, cause), (16, 0), (16, 1), (16, unrelated)):
        ctx = context(kind, oop)
        require(not initial(c.byref(ctx)) and ctx.kind == 7 and not ctx.pending,
                'Invalid initial exception ' + str((kind, oop)))
    passed('clean, pending-only, foreign and non-Throwable inputs rejected')
    for offset, value in ((4, 2), (8, 152), (12, 1), (16, 0), (24, 0), (32, 0), (120, 1), (152, 1)):
        bad = (Q * 20)(*pool)
        if offset in (4, 8, 12):
            U.from_address(c.addressof(bad) + offset).value = value
        else:
            Q.from_address(c.addressof(bad) + offset).value = value
        ctx = context(plan=bad)
        require(not initial(c.byref(ctx)) and ctx.kind == 7 and not ctx.pending, 'Malformed pool init')
        ctx = context(0, 0, plan=bad)
        failed(c.byref(ctx), descriptor())
        require(ctx.kind == 7 and not ctx.pending, 'Malformed pool cached')
    passed('header, callback, pointer and reserved pool corruption rejected')
    for mode, expected in ((1, 45057), (2, 16), (3, 7), (5, 7)):
        ctx = context(mode=mode)
        retained = initial(c.byref(ctx))
        require(ctx.kind == expected and (ctx.pending == cause if mode == 2 else not ctx.pending),
                'Constructor failure context ' + str(mode))
        require(retained == cause if mode in (1, 2) else not retained, 'Constructor retained root')
    passed('constructor Java throw, diagnostic and pending-only contracts')
    eiie[1] = 3
    ctx = context()
    require(initial(c.byref(ctx)) == cause and ctx.kind == 20 and not ctx.pending and not ctx.constructors,
            'Failed factory recursion remains bounded')
    eiie[1] = 0
    ctx = context()
    require(initial(c.byref(ctx)) and ctx.kind == 16 and eiie[1] == 2, 'Factory initialization')
    passed('failed factory bounded and fresh factory initialized')
    ctx = context(0, 0)
    failed(c.byref(ctx), descriptor(root=wrapper))
    missing = ctx.pending
    require(ctx.kind == 16 and missing and P.from_address(missing - 8).value == c.addressof(layouts[3]) and
            Q.from_address(missing + 16).value == wrapper and ctx.constructors == ctx.causes == 1,
            'Cached failure NCDF and cause')
    passed('cached failure creates distinct NCDF through both fixtures')
    for state in (0, 1, 2, 4):
        ctx = context(0, 0)
        failed(c.byref(ctx), descriptor(state=state))
        require(ctx.kind == 7 and not ctx.pending, 'Nonfailed descriptor')
    for root in (0, 1, unrelated):
        ctx = context(0, 0)
        failed(c.byref(ctx), descriptor(root=root))
        require(ctx.kind == 7 and not ctx.pending, 'Invalid retained cause')
    passed('invalid class state and retained cause rejected')
    for kind, oop in ((16, error), (20, 0)):
        ctx = context(kind, oop)
        before = bytes(ctx)
        failed(c.byref(ctx), descriptor())
        require(bytes(ctx) == before, 'Incoming failure retained')
    ctx = context(0, cause)
    failed(c.byref(ctx), descriptor())
    require(ctx.kind == 7 and not ctx.pending, 'Pending-only cached input')
    passed('dirty incoming context preserved; pending-only rejected')
    for mode, expected in ((1, 45057), (2, 16), (3, 7), (5, 7)):
        ctx = context(0, 0, mode=mode)
        failed(c.byref(ctx), descriptor())
        require(ctx.kind == expected and (ctx.pending == cause if mode == 2 else not ctx.pending),
                'Cached constructor failure')
    passed('cached constructor failure propagation')
    for cached in (False, True):
        ctx = context(0, 0, mode=2) if cached else context(mode=2)
        ctx.fixture_oop = unrelated
        if cached:
            failed(c.byref(ctx), descriptor())
        else:
            require(not initial(c.byref(ctx)), 'Invalid thrown callback root')
        require(ctx.kind == 7 and not ctx.pending, 'Non-Throwable from constructor rejected')
    passed('non-Throwable thrown by either constructor fixture rejected')
    ctx = context(0, 0, mode=4)
    failed(c.byref(ctx), descriptor())
    require(ctx.kind == 7 and not ctx.pending and ctx.causes == 1, 'initCause must return receiver')
    passed('initCause receiver return contract enforced')
    # Many callers initialize the same previously unseen failing class. Exactly
    # one sees EIIE; all others see fresh NCDFs rooted to that original failure.
    shared = descriptor(state=0, root=0)
    shared[2] = address('fixture_throw_initializer')

    def worker(index):
        ctx = context(0, 0)
        require(ensure(shared, c.byref(ctx)) == 1 and ctx.kind == 16 and ctx.pending,
                'Concurrent failed initialization')
        return ctx.pending, P.from_address(ctx.pending - 8).value, ctx.initializers

    with ThreadPoolExecutor(max_workers=16) as executor:
        results = list(executor.map(worker, range(256)))
    first = [oop for oop, layout, _ in results if layout == c.addressof(layouts[2])]
    require(len(first) == 1 and sum(count for _, _, count in results) == 1 and shared[1] == 3,
            'One failing initializer publication')
    require(len({oop for oop, _, _ in results}) == len(results), 'Fresh exceptions across contexts')
    require(all(layout == c.addressof(layouts[3]) and Q.from_address(oop + 16).value == first[0]
                for oop, layout, _ in results if oop != first[0]), 'Published shared cause')
    require(Q.from_address(shared[7]).value == first[0], 'Existing class cause root')
    passed('256 callers, 16 threads, one failing initializer and fresh cached exceptions')
    # Exercise the unchanged EXVM/absent paths through the real dispatcher.
    legacy = [('absent', None, 20), ('foreign', (Q * 20)(0x11111222), 7),
              ('not ready', (Q * 20)(0x14558564d, 1), 20),
              ('invalid ready map', (Q * 20)(0x14558564d, 2), 7)]
    for label, plan, expected in legacy:
        cls = descriptor(state=0, root=0)
        cls[2] = address('fixture_throw_initializer')
        ctx = context(0, 0)
        ctx.pool = c.addressof(plan) if plan is not None else 0
        require(ensure(cls, c.byref(ctx)) == 1 and ctx.kind == expected and not ctx.pending and
                Q.from_address(cls[7]).value == cause and cls[1] == 3, 'Legacy first failure ' + label)
        next_ctx = context(0, 0)
        next_ctx.pool = 0
        require(ensure(cls, c.byref(next_ctx)) == 1 and next_ctx.kind == 9 and not next_ctx.pending,
                'Legacy cached failure ' + label)
        passed('legacy ' + label + ' behavior and retained cause')
    ready = (Q * 20)(0x14558564d, 2)
    ready[4], ready[6] = c.addressof(mapping), c.addressof(types[1])
    ctx = context(pending=error, plan=ready)
    require(initial(c.byref(ctx)) == error and ctx.kind == 16 and ctx.pending == error,
            'Legacy ready EXVM Error identity')
    passed('legacy ready EXVM Error identity')
    # Exhaust an isolated tiny heap while retaining a valid original Throwable.
    small = P(create(4096))
    oom_cause = allocate(small, layouts[0], c.byref(Context()))
    require(oom_cause, 'OOM retained original object')
    while allocate(small, layouts[4], c.byref(Context())):
        pass
    oom_pool = (Q * 20)(*pool)
    oom_pool[4] = c.addressof(small)
    ctx = context(pending=oom_cause, plan=oom_pool)
    require(initial(c.byref(ctx)) == oom_cause and ctx.kind == 3 and not ctx.pending,
            'OOM retains source cause and explicit allocation failure')
    passed('allocation exhaustion retains valid original cause without fake Java exception')
    require(destroy(small) == destroy(heap) == 1, 'Quiescent heap cleanup')
    for ref in refs:
        checked(ref)
    report = dict(verified=True, Native_executed=True, cases=cases, count=len(cases),
                  inputs=refs, inputs_before_after_equal=True, fixture=artifact(dll),
                  synthetic_constructor_callbacks=True, original_Java_callbacks_executed=False,
                  complete_game=False, JVM_executed=False)
    (out / 'verification.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, cases=len(cases), evidence=artifact(out / 'verification.json'))), flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ('components', 'output', 'ml64', 'link'):
        cli.add_argument('--' + key, type=Path, required=True)
    main(cli.parse_args())
