"""Execute emitted REF8 code against controlled assembly ABI peers.

The compiler object and root bank are used intact. Heap, type, trace and original
Java constructors are peers, so this establishes native lowering and failure
behavior, not original business execution, collection or complete game startup.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TOOL = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
U64 = ctypes.c_uint64


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def run(args):
    inputs = []

    def pin(ref):
        assert artifact(ref['path']) == ref, ref['path']
        if ref not in inputs:
            inputs.append(ref)
        return Path(ref['path'])

    source = json.loads(pin(artifact(args.source)).read_bytes())
    ns = json.loads(pin(source['namespace']).read_bytes())
    records = ns['new_normal_additions']
    machine = json.loads(pin(artifact(args.compiled)).read_bytes())
    assert source['verified'] and machine['verified'] and machine['source'] == artifact(args.source)
    assert machine['namespace'] == source['namespace'] and machine['complete_COFF_equal']
    code, = [u for u in machine['units'] if u['role'] == 'reference-constructor-Code']
    bank, = [u for u in machine['units'] if u['role'] == 'reference-constructor-roots']
    for unit in (code, bank):
        assert unit['complete_COFF_equal']
        for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            pin(unit[key])
    for g in records:
        pin(g['class_file'])
    old_path = pin(artifact(ROOT / 'tests/normal_lambda_initializer_native.py'))
    spec = importlib.util.spec_from_file_location('reference_constructor_controlled_ABI', old_path)
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    text = inspect.getsource(old.fixture)
    left, right = text.index('    scalar='), text.index('    constructors=')
    text = text[:left] + '    scalar={}\n    unsigned=-1\n' + text[right:]
    before = "code=' mov r10,rcx\\n mov r8,QWORD PTR [rdx]\\n mov r9,QWORD PTR [rdx+8]\\n'"
    assert text.count(before) == 1
    copies = ''.join(f' mov rax,QWORD PTR [rdx+{8*i}]\n mov QWORD PTR [test_args+{8*i}],rax\n' for i in range(16))
    after = "code=' mov r10,rcx\\n mov r8,QWORD PTR [rdx]\\n mov r9,QWORD PTR [rdx+8]\\n' + " + repr(copies)
    text = text.replace(before, after, 1)
    scope = dict(old.__dict__)
    exec(compile(text, str(Path(__file__).resolve()), 'exec'), scope)
    fixture = scope['fixture'](code['imports'], records)
    globals_asm = ('PUBLIC test_args\ntest_args QWORD 16 DUP(0)\n'
                   'PUBLIC test_fault_aux\ntest_fault_aux QWORD 0\n'
                   'PUBLIC test_cleanup\ntest_cleanup QWORD 0\n')
    assert fixture.count('.code\n') == 1
    fixture = fixture.replace('.code\n', globals_asm + '.code\n', 1)
    first_aux = ' mov DWORD PTR [r10+8],012345678h\n'
    assert fixture.count(first_aux) == 1
    fixture = fixture.replace(first_aux, first_aux + ' mov rax,QWORD PTR [test_fault_aux]\n mov QWORD PTR [r10+24],rax\n', 1)
    leave = f' mov r11d,{old.HELPERS["trace_leave"]}\n jmp test_record_return\n'
    assert fixture.count(leave) == 1
    cleanup_fault = ''' cmp QWORD PTR [test_cleanup],0
 je test_constructor_leave_record
 mov DWORD PTR [r10],29
 mov DWORD PTR [r10+4],022222222h
 mov DWORD PTR [r10+8],033333333h
 mov rax,05555555555555555h
 mov QWORD PTR [r10+16],rax
 mov rax,06666666666666666h
 mov QWORD PTR [r10+24],rax
test_constructor_leave_record:
'''
    fixture = fixture.replace(leave, cleanup_fault + leave, 1)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    asm, obj, dll_path = out / 'controlled.asm', out / 'controlled.obj', out / 'controlled.dll'
    asm.write_text(fixture, encoding='ascii')

    def command(argv, name):
        with (out / (name + '.log')).open('xb') as stream:
            process = subprocess.run(argv, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                                     creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert process.returncode == 0, (name, (out / (name + '.log')).read_text(errors='replace'))

    command([str(TOOL / 'ml64.exe'), '/nologo', '/c', '/Fo' + str(obj), str(asm)], 'assemble')
    names = ['count', 'fail_event', 'fail_kind', 'fail_pending', 'alloc_index', 'ctor_rax',
             'events', 'allocations', 'args', 'fault_aux', 'cleanup']
    exports = ['test_' + n for n in names] + ['boom_m' + str(m['id']) for g in records for m in g['methods']]
    response = out / 'link.rsp'
    response.write_text('\n'.join(['/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                                   '"/OUT:' + str(dll_path) + '"', '"' + str(obj) + '"',
                                   '"' + str(pin(code['object'])) + '"', '"' + str(pin(bank['object'])) + '"']
                                  + ['/EXPORT:' + name for name in exports]) + '\n', encoding='ascii')
    command([str(TOOL / 'link.exe'), '@' + str(response)], 'link')
    dll = ctypes.WinDLL(str(dll_path))
    values = {n: U64.in_dll(dll, 'test_' + n) for n in names if n not in ('events', 'allocations', 'args')}
    event_array = (U64 * 256).in_dll(dll, 'test_events')
    actual_args = (U64 * 16).in_dll(dll, 'test_args')

    class Context(ctypes.Structure):
        _fields_ = [('kind', ctypes.c_uint32), ('pc', ctypes.c_uint32), ('method', ctypes.c_uint32),
                    ('depth', ctypes.c_uint32), ('pending', U64), ('aux', U64)]

    def context():
        return Context(0, 0x1122, 0x3344, 3, 0, 0x1122334455667788)

    def reset(alloc=128):
        for name in ('count', 'fail_event', 'fail_kind', 'fail_pending', 'cleanup'):
            values[name].value = 0
        values['alloc_index'].value = alloc
        values['fault_aux'].value = 0x0123456789ABCDEF

    def invoke(uid, ctx, argv):
        fn = getattr(dll, 'boom_m' + str(uid))
        fn.restype = U64
        fn.argtypes = [ctypes.POINTER(Context), ctypes.POINTER(U64)]
        return fn(ctypes.byref(ctx) if ctx is not None else None, argv)

    def events():
        count = values['count'].value
        assert count < 64
        return [tuple(event_array[4*i + j] for j in range(4)) for i in range(count)]

    cases, coverage = [], []

    def good(name, condition):
        assert condition, name
        cases.append(name)

    for g in records:
        cid = g['type_id']
        ctor_uid = g['contract']['implementation_member']['method']
        sam_uid = g['methods'][2]['id']
        arity = len(g['contract']['sam_arguments'])
        reset(0)
        ctx = context()
        closure = invoke(g['methods'][1]['id'], ctx, None)
        other = invoke(g['methods'][1]['id'], ctx, None)
        good(f'factory:{cid}', closure and other and closure != other and ctx.kind == ctx.pending == 0 and ctx.depth == 3)
        sample = None
        args = [0x1234000000000000 + 0x101*i for i in range(arity)]
        for pattern in (args, [0] * arity, [v if i % 2 else 0 for i, v in enumerate(args)]):
            reset()
            ctx = context()
            result = invoke(sam_uid, ctx, (U64 * (arity + 1))(closure, *pattern))
            ev = events()
            calls = [e for e in ev if e[0] == ctor_uid]
            allocations = [e for e in ev if e[0] == old.HELPERS['object_new']]
            good(f'arguments:{cid}:{len(cases)}', len(calls) == len(allocations) == 1
                 and result == calls[0][1] == allocations[0][3]
                 and result not in (0, closure, values['ctor_rax'].value)
                 and list(actual_args)[1:arity+1] == pattern
                 and ctx.kind == ctx.pending == 0 and ctx.depth == 3)
            if sample is None:
                sample = ev
        argv = (U64 * (arity + 1))(closure, *args)
        for member in g['methods']:
            for kind, pending in ((7, 0), (0, 1 << 44), (7, 1 << 44)):
                reset()
                ctx = context()
                ctx.kind, ctx.pending = kind, pending
                before = bytes(ctx)
                result = invoke(member['id'], ctx, None if member['name'] == '$capture' else argv)
                good(f'incoming:{cid}:{member["id"]}:{kind}:{pending}', result == 0 and bytes(ctx) == before and not events())
            reset()
            good(f'null_Context:{cid}:{member["id"]}', invoke(member['id'], None, argv) == 0 and not events())
        for index, event in enumerate(sample, 1):
            if event[0] in (old.HELPERS['heap_contains'], old.HELPERS['trace_leave']):
                continue
            for kind, pending in ((17, 0), (0, 1 << 44), (17, 1 << 44)):
                reset()
                values['fail_event'].value = index
                values['fail_kind'].value = kind
                values['fail_pending'].value = pending
                values['cleanup'].value = 1
                ctx = context()
                result = invoke(sam_uid, ctx, argv)
                good(f'first_failure:{cid}:{index}:{kind}:{pending}', result == 0 and ctx.kind == kind
                     and ctx.pending == pending and ctx.pc == 0xABCDEF and ctx.method == 0x12345678
                     and ctx.aux == values['fault_aux'].value and ctx.depth == 3
                     and all(e[0] == old.HELPERS['trace_leave'] for e in events()[index:]))
        reset()
        values['cleanup'].value = 1
        ctx = context()
        good(f'cleanup_failure:{cid}', invoke(sam_uid, ctx, argv) == 0 and ctx.kind == 29
             and ctx.pending == 0x5555555555555555 and ctx.aux == 0x6666666666666666 and ctx.depth == 3)
        coverage.append(dict(type_id=cid, original_constructor=ctor_uid, SAM=sam_uid, arity=arity,
                             successful_event_program=sample))
    for path in (__file__, TOOL / 'ml64.exe', TOOL / 'link.exe'):
        pin(artifact(path))
    for ref in tuple(inputs):
        pin(ref)
    receipt = dict(verified=True, cases=cases, coverage=coverage, records=len(records),
                   actual_compiler_object=code['object'], actual_root_object=bank['object'],
                   fixture=artifact(asm), DLL=artifact(dll_path), inputs=inputs,
                   inputs_before_after_equal=True, original_Java_callees_executed=False,
                   real_heap_or_GC_executed=False, original_game_executed=False, full_game_ready=False)
    path = out / 'verification.json'
    path.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(verified=True, native_cases=len(cases), records=len(records), receipt=artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'compiled', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
