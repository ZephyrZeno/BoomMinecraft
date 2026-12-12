"""Execute the original Species_LI COFF against a small assembly test image.

The JDK parent constructor, transformHelper and invokeBasic destination are
instrumented peers. Real frame, class, type, map, object and heap routines run.
No guest registration, JVM execution or game launch takes place.
"""
from pathlib import Path
import argparse
import ctypes as C
import importlib.util
import json
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('species_test_io', ROOT/'scripts/stage-jdk-runtime-resources.py')
IO = importlib.util.module_from_spec(spec)
spec.loader.exec_module(IO)
TOOL = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
U64, U32 = C.c_uint64, C.c_uint32


class Context(C.Structure):
    _fields_ = [('kind', U32), ('pc', U32), ('method', U32), ('depth', U32), ('pending', U64), ('aux', U64)]


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def fixture(record, translation, trace):
    typ = record['type_id']
    methods = record['methods']
    require(record['raw_class_name'] == 'java/lang/invoke/BoundMethodHandle$Species_LI' and
            [m['name'] for m in methods] == ['speciesData', '<init>', 'make'] +
            ['copyWithExtend' + s for s in 'LIJFD'] + ['copyWith'], 'This native fixture requires the LI shape')
    rows = ''.join(f'PUBLIC boom_trace_method{m["id"]}\nboom_trace_method{m["id"]} DWORD {m["id"]},{m["frame_flags"]}\n'
                   f' QWORD OFFSET boom_t{typ}\n DWORD {m["code_length"]},{typ}\n QWORD 0\n' for m in methods)
    require(trace.count(rows) == 1, 'Visible frame rows differ from the candidate')
    links = IO.load(translation['links'])
    calls = {b['kind']: b['method_uid'] for b in links['bindings'] if 'method_uid' in b}
    ctor, helper = calls['NormalConstructor'], calls['FinalReceiverVirtual']
    out = [f'''option casemap:none
EXTERN boom_t{typ}:BYTE
EXTERN boom_layout{typ}:BYTE
.data
ALIGN 8
PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 0
PUBLIC boom_class4865
boom_class4865 DWORD 0434C4153h,2,2,0
 QWORD 0,0,0,0,0,0
PUBLIC boom_mhn_invoke_exact_pool
boom_mhn_invoke_exact_pool QWORD 0
PUBLIC boom_java_class_pool
boom_java_class_pool QWORD 0
PUBLIC probe
probe QWORD 32 DUP(0)
PUBLIC boom_runtime_type_map
boom_runtime_type_map DWORD 052545950h,2,2,{typ+1}
 QWORD OFFSET probe_rows,0,OFFSET probe_slots
 DWORD 15,0
probe_slots QWORD 16 DUP(0)
PUBLIC boom_trace_pool
boom_trace_pool DWORD 05452504Ch,3,0,0FFFFFFFFh
 DWORD {len(methods)},0
 QWORD OFFSET probe_frames,0,0
.const
ALIGN 8
probe_frames LABEL BYTE
{rows}ALIGN 8
PUBLIC probe_plain
probe_plain DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
probe_rows QWORD OFFSET boom_layout{typ},OFFSET boom_t{typ}
 DWORD {typ},0
 QWORD 46
 DWORD 5,0
 QWORD OFFSET probe_plain,OFFSET boom_t4591
 DWORD 4591,0
 QWORD 8
 DWORD 0,0
''']
    for cid in record['type']['ancestors']:
        out.append(f'PUBLIC boom_t{cid}\nboom_t{cid} DWORD 054595045h,1,{2 if cid == 4775 else 1},0\n QWORD 0,0,0\n')
    out.append(f'''.code
PUBLIC boom_m{ctor}
boom_m{ctor} PROC
 inc QWORD PTR [probe+0]
 mov r8,QWORD PTR [rdx]
 mov QWORD PTR [probe+8],r8
 mov r9,QWORD PTR [rdx+8]
 mov QWORD PTR [r8],r9
 mov r9,QWORD PTR [rdx+16]
 mov QWORD PTR [r8+8],r9
 mov WORD PTR [r8+44],01A5h
 xor eax,eax
 ret
boom_m{ctor} ENDP
PUBLIC boom_m{helper}
boom_m{helper} PROC
 inc QWORD PTR [probe+16]
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [probe+24],rax
 mov rax,QWORD PTR [rdx+8]
 mov QWORD PTR [probe+32],rax
 mov rax,QWORD PTR [probe+40]
 ret
boom_m{helper} ENDP
PUBLIC boom_mhn_invoke_exact_external
boom_mhn_invoke_exact_external PROC
 inc QWORD PTR [probe+48]
 mov QWORD PTR [probe+56],r8
 mov QWORD PTR [probe+64],r9
 mov r10d,DWORD PTR [r8+16]
 cmp r10d,5
 ja probe_bad
 lea r11,probe
probe_copy:
 mov rax,QWORD PTR [rdx+r10*8]
 mov QWORD PTR [r11+r10*8+72],rax
 dec r10d
 jns probe_copy
 mov eax,DWORD PTR [probe+128]
 mov DWORD PTR [rcx],eax
 mov rax,QWORD PTR [probe+120]
 ret
probe_bad:
 inc QWORD PTR [probe+136]
 mov DWORD PTR [rcx],7
 xor eax,eax
 ret
boom_mhn_invoke_exact_external ENDP
PUBLIC boom_exception_materialize
boom_exception_materialize PROC
 inc QWORD PTR [probe+144]
 xor eax,eax
 ret
boom_exception_materialize ENDP
''')
    for name in ('boom_java_class_load', 'boom_mirror_load', 'boom_mirror_typeid',
                 'boom_exception_init_failure', 'boom_exception_class_failed'):
        out.append(f'PUBLIC {name}\n{name} PROC\n inc QWORD PTR [probe+136]\n xor eax,eax\n ret\n{name} ENDP\n')
    return ''.join(out) + 'END\n'


def execute(dll, record, translation, fields):
    typ = record['type_id']
    ids = [m['id'] for m in record['methods']]
    sites = {s['uses'][0]['ordinal']: s for s in translation['basic_sites']}
    canonical = translation['canonical_types']
    probe = (U64 * 32).in_dll(dll, 'probe')
    cases = []

    def test(label, result):
        require(result, label)
        cases.append(label)

    def symbol(label):
        return C.addressof(U64.in_dll(dll, label))

    def call(label, *args):
        fn = getattr(dll, label)
        fn.restype = U64
        fn.argtypes = [U64] * len(args)
        return fn(*args)

    def invoke(ordinal, *values, depth=0):
        ctx = Context(0, 0, 0, depth, 0, 0)
        args = (U64 * len(values))(*values)
        value = call('boom_m' + str(ids[ordinal]), C.addressof(ctx), C.addressof(args))
        require(ctx.depth == depth and ctx.pending == 0 and not probe[17], 'Unbalanced frames or unexpected peer')
        return value, ctx

    heap = call('boom_heap_create', 1 << 20)
    require(heap, 'Assembly heap allocation failed')
    U64.in_dll(dll, 'boom_heap_ptr').value = heap
    cell = U64.in_dll(dll, f'boom_s{typ}_0')
    try:
        def plain():
            value = call('boom_heap_alloc', heap, 8, 0, symbol('probe_plain'))
            require(value, 'Plain peer allocation failed')
            return value

        mt, form, obj, data, handle, extra = [plain() for _ in range(6)]
        negative = 0x80000011
        receiver, ctx = invoke(2, mt, form, obj, negative)
        test('original_make_and_private_constructor', receiver and not ctx.kind and
             probe[0] == 1 and probe[1] == receiver and U32.from_address(symbol(f'boom_class{typ}') + 8).value == 2)
        test('compact_header_and_scalar_neighbors', U64.from_address(receiver - 16).value == 46 and
             U32.from_address(receiver - 20).value == 5 and U64.from_address(receiver + 32).value == obj and
             U32.from_address(receiver + 40).value == negative and C.c_uint16.from_address(receiver + 44).value == 0x1a5)
        for fid, offset in fields:
            ctx = Context()
            addr = call(f'boom_field_map{fid}', receiver, C.addressof(ctx))
            test(f'checked_field_{fid}', addr == receiver + offset and ctx.kind == 0)
        test('speciesData_initial_null', invoke(0, receiver)[0] == 0)
        result, ctx = invoke(3, receiver, mt, form, extra)
        test('missing_species_data', not result and (ctx.kind, ctx.pc, ctx.method) == (4, 4, ids[3]) and not probe[2])
        cell.value = data
        result, ctx = invoke(0, receiver)
        test('speciesData_reference', result == data and not ctx.kind)
        probe[5], probe[15] = handle, receiver
        for i, value in enumerate((extra, 0x80000000, 0xfedcba9876543210, 0x7fc12345, 0xfff8000000004321, None)):
            ordinal = 3 + i
            ext = [] if value is None else [value]
            result, ctx = invoke(ordinal, receiver, mt, form, *ext)
            method = record['methods'][ordinal]['name']
            test(method + '_arguments', result == receiver and not ctx.kind and
                 list(probe[2:7]) == [i+1, data, i, handle, i+1] and
                 list(probe[9:14+len(ext)]) == [handle, mt, form, obj, negative, *ext])
            site = sites[ordinal]
            abi = (U32 * 8).from_address(probe[7])
            qwords = (U64 * 8).from_address(probe[7])
            typed = list((U32 * abi[4]).from_address(qwords[4]))
            test(method + '_typed_site', probe[8] == symbol('boom_mhn_invoke_exact_pool') and
                 list(abi) == [0x4953484d, 1, 64, 2, 4+len(ext), 4591, typ, site['constant']] and
                 typed == site['user_parameter_type_ids'] and
                 list(qwords[5:]) == [canonical['source_epoch'], canonical['namespace_token'], 0])
        probe[15] = obj
        value, ctx = invoke(3, receiver, mt, form, extra)
        test('wrong_cast_target', not value and (ctx.kind, ctx.pc, ctx.method) == (12, 21, ids[3]))
        probe[15] = receiver
        probe[16] = 20
        value, ctx = invoke(3, receiver, mt, form, extra)
        test('invokeBasic_error', not value and (ctx.kind, ctx.pc, ctx.method) == (20, 18, ids[3]))
        probe[16] = 0
        value, ctx = invoke(3, 0, mt, form, extra)
        test('null_instance_field', not value and (ctx.kind, ctx.pc, ctx.method) == (4, 10, ids[3]))
        value, ctx = invoke(0, receiver, depth=128)
        test('stack_limit', not value and ctx.kind == 10)
        # Only the receiver is explicitly rooted. Its fifth reference must
        # retain obj. The int and two adjacent bytes are deliberately nonzero.
        cell.value = 0
        roots = (U64 * 1)(receiver)
        count = call('boom_heap_collect', heap, C.addressof(roots), 1)
        test('explicit_gc_keeps_reference_prefix', count == 3 and
             all(call('boom_heap_contains', heap, ptr) == 1 for ptr in [mt, form, obj, receiver]) and
             all(call('boom_heap_contains', heap, ptr) == 0 for ptr in [data, handle, extra]))
        test('explicit_gc_drops_unrooted_receiver', call('boom_heap_collect', heap, 0, 0) == 4)
        test('release_trace_pool', call('boom_trace_release', symbol('boom_trace_pool')) == 0)
    finally:
        require(call('boom_heap_destroy', heap) == 1, 'Heap cleanup failed')
    return cases


def run(machine_path, output):
    machine_path = Path(machine_path).resolve()
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh ignored output directory required')
    output.mkdir(parents=True)
    refs = [IO.artifact(p) for p in (machine_path, __file__, IO.__file__, TOOL/'ml64.exe', TOOL/'link.exe',
                                    SDK/'kernel32.lib', SDK/'synchronization.lib')]
    machine = IO.load(refs[0])
    source = IO.load(machine['source'])
    translation = IO.load(source['translation'])
    record = IO.load(source['append'])['record']
    refs.extend([machine['source'], source['translation'], source['append'], translation['links']])
    require(machine['verified'] and machine['complete_COFF_equal'] and source['verified'] and
            translation['verified'] and machine['actual_parent'] == source['actual_parent'] == translation['actual_parent'],
            'Machine and source must share a current parent')
    units = {u['role']: u for u in machine['units']}
    trace = units['contiguous-frames']['assembly']
    refs.append(trace)
    asm = output/'peers.asm'
    asm.write_text(fixture(record, translation, IO.checked(trace).read_text('utf8')), encoding='ascii', newline='\n')
    refs.append(IO.artifact(asm))
    commands = []

    def command(stage, args):
        argv = list(map(str, args))
        path = output/(stage + '.log')
        with path.open('xb') as log:
            result = subprocess.run(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=90, creationflags=subprocess.CREATE_NO_WINDOW)
        require(result.returncode == 0, 'Inspect ' + str(path))
        commands.append(dict(argv=argv, exit_code=0, log=IO.artifact(path), CreateNoWindow=True))

    runtime = ['objects', 'heap', 'classes32', 'frames', 'field_address', 'runtime_type_index', 'runtime_types', 'types']
    objects = []
    for name in runtime + ['peers']:
        path = asm if name == 'peers' else ROOT/'native/runtime'/(name + '.asm')
        obj = output/(name + '.obj')
        refs.append(IO.artifact(path))
        command(name, [TOOL/'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), path])
        objects.append(obj)
    for plan in source['units']:
        if plan['role'] in ('StackTraceElement-original-frame-ROM', 'contiguous-frames'):
            continue
        unit = units[plan['role']]
        require(unit['complete_COFF_equal'] and plan['assembly']['digest'] == unit['assembly']['digest'],
                'Source and actual machine unit differ')
        refs.extend([plan['assembly'], unit['assembly'], unit['object']])
        objects.append(IO.checked(unit['object']))
    inherited = next(p for p in source['units'] if p['role'] == 'original-inherited-field-maps')
    fields = [(r['field_id'], r['child_offset']) for r in inherited['detail']['receivers']]
    fields += [(r['id'], r['offset']) for r in record['own_instance_fields']]
    require([offset for _, offset in fields] == [0, 8, 16, 24, 44, 45, 32, 40], 'Exact LI address probes required')
    typ = record['type_id']
    exports = [f'boom_m{m["id"]}' for m in record['methods']] + [f'boom_field_map{fid}' for fid, _ in fields]
    exports += ['probe', 'probe_plain', 'boom_heap_ptr', 'boom_heap_create', 'boom_heap_alloc',
                'boom_heap_destroy', 'boom_heap_collect', 'boom_heap_contains', 'boom_mhn_invoke_exact_pool',
                'boom_trace_pool', 'boom_trace_release', f'boom_class{typ}', f'boom_s{typ}_0']
    path = output/'species-test.dll'
    command('link', [TOOL/'link.exe', '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                     '/OUT:' + str(path), *objects, SDK/'kernel32.lib', SDK/'synchronization.lib',
                     *('/EXPORT:' + name for name in exports)])
    for ref in refs:
        IO.checked(ref)
    cases = execute(C.WinDLL(str(path)), record, translation, fields)
    for ref in refs:
        IO.checked(ref)
    IO.write_json(output/'verification.json', dict(verified=True, cases=cases, commands=commands, inputs=refs,
        machine=refs[0], test_DLL=IO.artifact(path), real_assembly_runtime=runtime, visible_frame_subset=True,
        isolated_peers=['super constructor', 'transformHelper', 'invokeBasic destination', 'exception materialization'],
        automatic_gc=False, game_started=False, runtime_admission_complete=False, full_game_ready=False))
    print(json.dumps(dict(verified=True, cases=len(cases), receipt=IO.artifact(output/'verification.json'))))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
