"""Exercise emitted bound Suppliers and their virtual calls in a Win64 test DLL.

The production virtual dispatch kernel and compiled methods run here. The
heap, runtime type lookup, trace services and final platform constructors are
controlled. The optional result fixture also controls the virtual target and
Long.valueOf boundary. Neither fixture establishes that the game started.
"""
import argparse
import ctypes
import importlib.util
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'native/kernels/batch_virtual_dispatch.inc'
spec = importlib.util.spec_from_file_location(
    'protected_supplier_peers', Path(__file__).with_name('normal_lambda_private_interface_native.py'))
I = importlib.util.module_from_spec(spec)
spec.loader.exec_module(I)
U64, artifact = I.U64, I.artifact


def fixture(code, dispatch, methods, records):
    kernel = 'boom_batch_virtual_invoke'
    invocations = {t['invocation'] for t in dispatch['tables']}
    assert set(dispatch['units'][0]['exports']) >= invocations
    imports = set(code['imports']) - invocations
    targets = {m['method'] for t in dispatch['tables'] for m in t['targets']}
    assert targets == {m['UID'] for m in methods}
    constructors, fields = {}, set()
    for unit in methods:
        entries = [name for name in unit['imports'] if re.fullmatch(r'boom_m\d+', name)]
        assert len(entries) == 1 and int(entries[0][6:]) not in targets
        constructors[unit['UID']] = entries[0]
        for name in set(unit['imports']) - set(entries) - {'boom_exception_materialize'}:
            if re.fullmatch(r'boom_field_map\d+', name):
                fields.add(name)
            else:
                imports.add(name)
    assert 'boom_m' + str(records[0]['object_constructor']['method']) in imports
    host = records[0]['contract']['host']['class_id']
    assert all(g['contract']['host']['class_id'] == host for g in records)
    assert set(dispatch['units'][0]['imports']) == {kernel, f'boom_t{host}'} | {f'boom_m{uid}' for uid in targets}
    text = dispatch_kernel(I.fixture(sorted(imports), records[0]), host, kernel)
    for field in sorted(fields):
        text += f'PUBLIC {field}\n{field} PROC\n lea rax,[rcx+8]\n ret\n{field} ENDP\n'
    for name in sorted(set(constructors.values())):
        text += f'''PUBLIC {name}
{name} PROC
 mov r10,rcx
 mov r8,QWORD PTR [rdx]
 mov r9,QWORD PTR [rdx+8]
 mov r11d,{int(name[6:])}
 xor eax,eax
 jmp test_record_return
{name} ENDP
'''
    return text + 'END\n', constructors


def dispatch_kernel(text, host, kernel):
    assert text.endswith('END\n')
    # The controlled receiver is [runtime ID, captured field]. Only type
    # lookup is simulated. The real Dispatch40 binary search chooses the UID.
    text = text.removesuffix('END\n') + f'''
.data
ALIGN 8
test_receiver_row QWORD 0,0,0
.code
boom_runtime_row PROC
 test rcx,rcx
 jz test_receiver_null
 mov eax,DWORD PTR [rcx]
 mov DWORD PTR [test_receiver_row+16],eax
 cmp eax,-1
 je test_receiver_foreign
 lea rax,boom_t{host}
 jmp test_receiver_ready
test_receiver_foreign:
 xor eax,eax
test_receiver_ready:
 mov QWORD PTR [test_receiver_row+8],rax
 lea rax,test_receiver_row
 ret
test_receiver_null:
 mov DWORD PTR [r8],17
 xor eax,eax
 ret
boom_runtime_row ENDP
boom_type_assignable PROC
 xor eax,eax
 cmp rcx,rdx
 sete al
 ret
boom_type_assignable ENDP
PUBLIC boom_exception_materialize
boom_exception_materialize PROC
 ret
boom_exception_materialize ENDP
PUBLIC {kernel}
'''
    return text + KERNEL.read_text(encoding='ascii') + '\n'


def result_fixture(code, dispatch, records):
    """Retain production factory, SAM and virtual lookup. Control only their dependencies."""
    targets = {m['method'] for t in dispatch['tables'] for m in t['targets']}
    host, = {g['contract']['host']['class_id'] for g in records}
    box, = {g['contract']['boxing_member']['method'] for g in records if 'boxing_member' in g['contract']}
    assert box not in targets
    invokes = {t['invocation'] for t in dispatch['tables']}
    assert invokes <= set(code['imports']) and f'boom_m{box}' in code['imports']
    imports = set(code['imports']) - invokes - {f'boom_m{box}'}
    text = dispatch_kernel(I.fixture(sorted(imports), records[0]), host, 'boom_batch_virtual_invoke')
    for uid in sorted(targets | {box}):
        value = 'lea rax,test_allocations+64' if uid == box else 'mov rax,QWORD PTR [test_result]'
        text += f'''PUBLIC boom_m{uid}
boom_m{uid} PROC
 mov r10,rcx
 mov r8,QWORD PTR [rdx]
 mov r9d,DWORD PTR [rcx+4]
 mov r11d,{uid}
 {value}
 jmp test_record_return
boom_m{uid} ENDP
'''
    return text + 'END\n', targets


def run(machine, output, *, controlled_results=False):
    inputs = []

    def pin(ref):
        assert artifact(ref['path']) == ref
        if ref not in inputs:
            inputs.append(ref)
        return Path(ref['path'])

    def read(ref):
        return json.loads(pin(ref).read_bytes())

    proof = read(artifact(machine))
    dispatch, platform = read(proof['dispatch']), read(proof['original_overrides'])
    assert proof['verified'] and proof['compiled'] and dispatch['verified'] and platform['verified']
    assert dispatch['actual_build'] == platform['actual_build'] and dispatch['actual_PE'] == platform['actual_PE']
    records = [read(ref) for ref in proof['records']]
    if controlled_results:
        code, bank, tables = proof['units']
        dispatch = dict(dispatch['dispatch'], units=[tables])
    else:
        code, bank = proof['units']
    for g in records:
        pin(g['class_file'])
    for unit, source in ((code, proof['assembly']), (bank, proof['failure']),
                         (dispatch['units'][0], dispatch['assembly'])):
        assert pin(unit['assembly']).read_bytes() == pin(source).read_bytes()
    units = [code, bank, *dispatch['units']]
    if not controlled_results:
        units.extend(platform['units'])
    for unit in units:
        assert unit['complete_COFF_equal']
        for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            pin(unit[key])
    for path in (__file__, I.__file__, KERNEL, I.TOOL / 'ml64.exe', I.TOOL / 'link.exe'):
        pin(artifact(path))
    out = output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    if controlled_results:
        text, targets = result_fixture(code, dispatch, records)
        assert targets == {m['UID'] for m in platform['units']}
    else:
        text, constructors = fixture(code, dispatch, platform['units'], records)
    asm, obj, dll = (out / ('controlled.' + k) for k in ('asm', 'obj', 'dll'))
    asm.write_text(text, encoding='ascii')

    def command(name, argv):
        with (out / (name + '.log')).open('xb') as log:
            subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, timeout=60,
                           creationflags=subprocess.CREATE_NO_WINDOW, check=True)

    command('assemble', [I.TOOL / 'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), asm])
    counters = ('count', 'fail_event', 'fail_kind', 'fail_pending', 'alloc_index', 'cleanup_failure', 'result')
    exports = ['test_' + name for name in (*counters, 'events', 'allocations')]
    for g in records:
        exports += [g['contract']['binding_label'], 'boom_m' + str(g['methods'][2]['id'])]
    command('link', [I.TOOL / 'link.exe', '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                     '/NOEXP', '/NOIMPLIB', '/OUT:' + str(dll), obj, *(pin(u['object']) for u in units),
                     *('/EXPORT:' + s for s in exports)])
    image = ctypes.WinDLL(str(dll))
    values = {key: U64.in_dll(image, 'test_' + key) for key in counters}
    events = (U64 * 1024).in_dll(image, 'test_events')
    storage = (U64 * 512).in_dll(image, 'test_allocations')
    base = ctypes.addressof(storage)
    cases = []

    def invoke(symbol, arg, context, **options):
        for key in counters:
            values[key].value = options.get(key, 0)
        fn = getattr(image, symbol)
        fn.restype = U64
        fn.argtypes = [ctypes.POINTER(I.Context), ctypes.POINTER(U64)]
        result = fn(ctypes.byref(context) if context is not None else None, (U64 * 1)(arg))
        count = values['count'].value
        assert count <= 256 and values['alloc_index'].value <= 2
        return result, [tuple(events[i:i+4]) for i in range(0, 4 * count, 4)]

    def clean():
        return I.Context(0, 0x1122, 0x3344, 3, 0, 0x5566778899)

    tables = {t['member']['uid']: t for t in dispatch['tables']}
    methods = {u['UID']: u for u in platform['units']}
    executed = set()
    for g in records:
        plan = g['contract']
        factory, sam = plan['binding_label'], 'boom_m' + str(g['methods'][2]['id'])
        table = tables[plan['implementation_member']['method']]
        print('testing', factory, sam, flush=True)
        for row in table['rows'] + [dict(receiver=0xfffffffe, error=13), dict(receiver=0xffffffff, error=13),
                                    dict(receiver=None, error=17)]:
            cid = row['receiver']
            receiver = (U64 * 2)(cid or 0, 0x1122334455667788)
            address = ctypes.addressof(receiver) if cid is not None else 0
            ctx = clean()
            closure, _ = invoke(factory, address, ctx)
            assert closure == base and storage[0] == address and ctx.kind == ctx.pending == 0 and ctx.depth == 3
            bits = 0xfedcba9876543210 if 'boxing_member' in plan else base + 128
            value, trace = invoke(sam, closure, ctx, alloc_index=1, result=bits)
            calls = [e[1] for e in trace if e[0] == I.HELPERS['trace_enter']]
            if row['error']:
                assert not value and ctx.kind == row['error'] and ctx.pending == 0
                assert not set(methods).intersection(calls)
                if controlled_results:
                    assert not any(e[0] in targets or e[0] == I.HELPERS['class_ensure32'] for e in trace)
            elif controlled_results:
                uid = row['target']
                target, = [e for e in trace if e[0] in targets]
                assert target == (uid, address, 4, bits)
                assert ctx.kind == ctx.pending == 0 and ctx.depth == 3
                checkpoints = [trace.index(target)]
                init = [e for e in trace if e[0] == I.HELPERS['class_ensure32']]
                if 'boxing_member' in plan:
                    boxed, = [e for e in trace if e[0] == plan['boxing_member']['method']]
                    ensure, = init
                    assert boxed == (plan['boxing_member']['method'], bits, 7, base + 64)
                    assert value == base + 64
                    checkpoints.extend([trace.index(ensure), trace.index(boxed)])
                    assert checkpoints == sorted(checkpoints)
                else:
                    assert not init and value == bits
                executed.add(uid)
                for index in checkpoints:
                    for kind, pending in ((17, 0), (0, 1 << 40), (17, 1 << 40)):
                        failure = clean()
                        result, failed = invoke(sam, closure, failure, alloc_index=1, result=bits,
                                                fail_event=index+1, fail_kind=kind, fail_pending=pending)
                        assert not result and failure.depth == 3 and (failure.kind, failure.pending) == (kind, pending)
                        assert failed[:index+1] == trace[:index+1]
                        assert [e[0] for e in failed[index+1:]] == [I.HELPERS['trace_leave']]
                        cases.append([factory, uid, 'failure', trace[index][0], kind, pending])
            else:
                uid = row['target']
                assert value == base + 64 and ctx.kind == ctx.pending == 0 and ctx.depth == 3
                assert [u for u in calls if u in methods] == [uid]
                event, = [e for e in trace if e[0] == int(constructors[uid][6:])]
                assert event[1] == value
                if any(name.startswith('boom_field_map') for name in methods[uid]['imports']):
                    assert event[2] == receiver[1]
                executed.add(uid)
                index = trace.index(event) + 1
                for kind, pending in ((17, 0), (17, 1 << 40)):
                    failure = clean()
                    result, _ = invoke(sam, closure, failure, alloc_index=1, fail_event=index,
                                       fail_kind=kind, fail_pending=pending)
                    assert not result and (failure.kind, failure.pending) == (kind, pending)
                    cases.append([factory, uid, 'constructor_failure', kind, pending])
            cases.append([factory, cid, row.get('target'), row['error']])
        for entry in (factory, sam):
            for kind, pending in ((17, 0), (0, 1 << 40), (17, 1 << 40)):
                ctx = clean()
                ctx.kind, ctx.pending = kind, pending
                saved = bytes(ctx)
                assert invoke(entry, base, ctx) == (0, []) and bytes(ctx) == saved
                cases.append([entry, 'incoming', kind, pending])
            assert invoke(entry, base, None) == (0, [])
            cases.append([entry, 'null_context'])
    assert executed == set(methods)
    for ref in inputs:
        pin(ref)
    result = dict(verified=True, inputs=inputs, cases=cases, actual_objects=[u['object'] for u in units],
                  original_overrides_executed=[] if controlled_results else sorted(executed),
                  controlled_targets=sorted(executed) if controlled_results else [], controlled_services=True,
                  original_platform_constructors_executed=False, controlled_assembly=artifact(asm),
                  controlled_DLL=artifact(dll), full_game_ready=False)
    (out / 'verification.json').write_text(json.dumps(result, indent=2), encoding='utf8')
    print('Bound Supplier native cases', len(cases), 'controlled' if controlled_results else 'overrides', len(executed))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--machine', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--controlled-results', action='store_true', help='Control target results and Long.valueOf')
    args = parser.parse_args()
    run(args.machine, args.output, controlled_results=args.controlled_results)
