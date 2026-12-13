"""Run a generated Win64 supplier against controlled assembly test doubles.

The actual generated object and its root bank are the only production
objects linked here. This harness makes no original Java execution claim.
"""
import argparse
import ctypes
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


I = load('supplier_test_peers', ROOT / 'tests/normal_lambda_private_interface_native.py')
F = load('supplier_test_source', ROOT / 'scripts/normal-lambda-long-supplier-source.py')
U64, artifact = I.U64, I.artifact


def fixture(imports, g):
    box = g['contract']['boxing_member']['method']
    # The two peers intentionally have distinct returns. The first produces
    # arbitrary long bits. The second records the one-cell argument and
    # returns the address of an unrelated sentinel in fixture storage.
    producer, inverse = F.H.project(I.fixture, [
        ('assert uid in(target,object_ctor)', 'assert uid in(target,object_ctor,box)'),
        ('if uid==target:', """if uid==box:
                code+=' mov QWORD PTR [test_target_argv],r8\\n lea rax,test_allocations+128\\n'
            elif uid==target:"""),
        ("code+=f' mov r11d,{uid}", """code+=' mov r9d,DWORD PTR [r10+4]\\n'
            code+=f' mov r11d,{uid}"""),
    ], dict(box=box))
    return producer(imports, g), inverse


def run(machine, output):
    inputs = []

    def pin(ref):
        assert artifact(ref['path']) == ref
        if ref not in inputs:
            inputs.append(ref)
        return Path(ref['path'])

    proof = json.loads(pin(artifact(machine)).read_bytes())
    assert proof['verified'] and proof['compiled']
    g = json.loads(pin(proof['record']).read_bytes())
    plan = g['contract']
    assert F.boxed_domain(plan)
    F.semantics(pin(g['class_file']).read_bytes(), plan, g)
    code, bank = proof['units']
    for unit, source in ((code, proof['assembly']), (bank, proof['failure'])):
        assert pin(unit['assembly']).read_bytes() == pin(source).read_bytes()
    for unit in (code, bank):
        assert unit['complete_COFF_equal']
        for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            pin(unit[key])
    for path in (__file__, I.__file__, F.__file__, F.H.__file__, I.TOOL / 'ml64.exe', I.TOOL / 'link.exe'):
        pin(artifact(path))
    out = output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    text, inverse = fixture(code['imports'], g)
    asm, obj, image = (out / ('controlled.' + k) for k in ('asm', 'obj', 'dll'))
    asm.write_text(text, encoding='ascii')

    def command(name, argv):
        with (out / (name + '.log')).open('xb') as log:
            subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, timeout=45,
                           creationflags=subprocess.CREATE_NO_WINDOW, check=True)

    command('assemble', [I.TOOL / 'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), asm])
    counters = ('count', 'fail_event', 'fail_kind', 'fail_pending', 'alloc_index', 'cleanup_failure', 'result')
    exports = ['test_' + s for s in (*counters, 'events', 'target_argv', 'allocations')]
    exports += ['boom_m' + str(m['id']) for m in g['methods']]
    command('link', [I.TOOL / 'link.exe', '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                     '/OUT:' + str(image), obj, pin(code['object']), pin(bank['object']),
                     *('/EXPORT:' + s for s in exports)])
    dll = ctypes.WinDLL(str(image))
    values = {key: U64.in_dll(dll, 'test_' + key) for key in counters}
    events = (U64 * 1024).in_dll(dll, 'test_events')
    arg = U64.in_dll(dll, 'test_target_argv')
    storage = (U64 * 512).in_dll(dll, 'test_allocations')
    ctor, factory, sam = (m['id'] for m in g['methods'])
    target, box = (plan[key]['method'] for key in ('implementation_member', 'boxing_member'))
    cases = []

    def invoke(uid, argv, ctx, **options):
        for key in counters:
            values[key].value = options.get(key, 0)
        arg.value = 0xDEADBEEF
        fn = getattr(dll, 'boom_m' + str(uid))
        fn.restype = U64
        fn.argtypes = [ctypes.POINTER(I.Context), ctypes.POINTER(U64)]
        value = fn(ctypes.byref(ctx) if ctx is not None else None, argv)
        count = values['count'].value
        assert count <= 256
        return value, [tuple(events[i:i+4]) for i in range(0, 4 * count, 4)]

    def context():
        return I.Context(0, 0x1122, 0x3344, 3, 0, 0x5566778899)

    ctx = context()
    closure, factory_events = invoke(factory, None, ctx)
    assert closure == ctypes.addressof(storage) and ctx.kind == ctx.pending == 0 and ctx.depth == 3
    cases.append('factory')
    argv = (U64 * 1)(closure)
    for bits in (0, 1, 127, 128, (1 << 32) - 1, 1 << 32, (1 << 63) - 1, 1 << 63,
                 (1 << 64) - 1, 0xABCDEF0123456789):
        ctx = context()
        result, sample = invoke(sam, argv, ctx, result=bits)
        assert result == closure + 128 and arg.value == bits and ctx.kind == ctx.pending == 0 and ctx.depth == 3
        assert [(e[0], e[2]) for e in sample if e[0] in (target, box)] == [(target, 0), (box, 3)]
        assert [U64.from_address(e[1]).value for e in sample if e[0] == I.HELPERS['class_ensure32']] == [
            plan['implementation_member']['class_id'], plan['boxing_member']['class_id']]
        cases.append('long_' + hex(bits))
    for uid, args in ((factory, None), (sam, argv), (ctor, argv)):
        for kind, pending in ((1, 0), (0, 1 << 40), (9, 1 << 40)):
            ctx = context()
            ctx.kind, ctx.pending = kind, pending
            before = bytes(ctx)
            assert invoke(uid, args, ctx) == (0, []) and bytes(ctx) == before
            cases.append(f'incoming_{uid}_{kind}_{pending}')
        assert invoke(uid, args, None) == (0, [])
        cases.append(f'null_context_{uid}')
    for uid, args, normal in ((factory, None, factory_events), (sam, argv, sample)):
        for index, event in enumerate(normal, 1):
            if event[0] in (I.HELPERS['heap_contains'], I.HELPERS['trace_leave']):
                continue
            for kind, pending in ((17, 0), (0, 1 << 40), (17, 1 << 40)):
                for cleanup in (0, 1):
                    ctx = context()
                    result, trace = invoke(uid, args, ctx, fail_event=index, fail_kind=kind,
                                           fail_pending=pending, cleanup_failure=cleanup)
                    assert not result and (ctx.kind, ctx.pending) == (kind, pending)
                    assert (ctx.pc, ctx.method, ctx.depth, ctx.aux) == (0xABCDEF, 0x12345678, 3, 0x5566778899)
                    assert len(trace) >= index and trace[index-1][0] == event[0]
                    assert all(e[0] == I.HELPERS['trace_leave'] for e in trace[index:])
                    cases.append(f'failure_{uid}_{index}_{kind}_{pending}_{cleanup}')
    for ref in inputs:
        pin(ref)
    result = dict(verified=True, cases=cases, inputs=inputs, controlled_fixture_inverse=inverse,
                  controlled_assembly=artifact(asm), controlled_DLL=artifact(image), actual_object=code['object'],
                  original_Java_callees_executed=False, full_game_ready=False)
    (out / 'verification.json').write_text(json.dumps(result, indent=2), encoding='utf8')
    print('Native long supplier cases', len(cases))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--machine', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    run(args.machine, args.output)
