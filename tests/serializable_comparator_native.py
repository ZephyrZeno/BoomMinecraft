"""Exercise the compiled Comparator factory using the real Win64 assembly heap.

Only the Java object/class literals, interface targets, requireNonNull and
exception materialization are controlled peers. This is a development test.
"""
import argparse
import ctypes as C
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cmp_native_io', ROOT/'scripts/stage-jdk-runtime-resources.py')
IO = importlib.util.module_from_spec(spec)
spec.loader.exec_module(IO)
TOOL = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
RUNTIME = ('classes32', 'frames', 'objects', 'heap', 'types', 'runtime_type_index',
           'runtime_types', 'field_address', 'typed_arrays', 'covariant_arrays', 'array_clone')
FACTORY = 'boom_batch_call_6353_61_186'
COMPARE = 'boom_m550420'
WRITE = 'boom_m550421'
U64, U32 = C.c_uint64, C.c_uint32


class Context(C.Structure):
    _fields_ = [('kind', U32), ('pc', U32), ('uid', U32), ('depth', U32), ('pending', U64), ('aux', U64)]


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def peers(record, literal_ids, methods):
    """Supply only the test data layouts and the leaf methods outside this image."""
    need([m['id'] for m in record['methods']] == [550418, 550419, 550420, 550421]
         and record['type_id'] == 116660 and record['contract']['binding_label'] == FACTORY,
         'Different compiler namespace or site')
    need(len(literal_ids) == 7 and literal_ids[0] == literal_ids[3] and literal_ids[2] == literal_ids[6]
         and len(set(literal_ids)) == 5, 'Unexpected canonical strings')
    data = ['''option casemap:none
EXTERN boom_t116660:BYTE
EXTERN boom_layout116660:BYTE
EXTERN boom_field_address:PROC
.data
ALIGN 8
PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 0
PUBLIC probe
probe QWORD 32 DUP(0)
PUBLIC boom_java_class_pool
boom_java_class_pool QWORD 0
PUBLIC boom_java_string_literal_pool
boom_java_string_literal_pool QWORD 7 DUP(0)
PUBLIC boom_trace_pool
boom_trace_pool DWORD 05452504Ch,3,0,0FFFFFFFFh,7,0
 QWORD OFFSET frame_rows,0,0
PUBLIC boom_runtime_type_map
boom_runtime_type_map DWORD 052545950h,2,5,116661
 QWORD OFFSET type_rows,0,OFFSET type_slots
 DWORD 15,0
type_slots QWORD 16 DUP(0)
PUBLIC boom_batch_array_clone_pool
boom_batch_array_clone_pool DWORD 041434C50h,1
 QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map,0
''']
    for cid in (4591, 4937, 4986, 6353):
        data.append(f'PUBLIC boom_class{cid}\nboom_class{cid} DWORD 0434C4153h,2,2,0\n'
                    f' QWORD 0\n DWORD {cid},0\n QWORD 0,0,0,0\n')
    data.append('''.const
ALIGN 8
PUBLIC boom_layout4986
boom_layout4986 DWORD 04F424A43h,2
 QWORD 76
 DWORD 9,10
PUBLIC function_layout
function_layout DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
PUBLIC key_layout
key_layout DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
''')
    for ident, kind, marking in [(4591, 1, 1), (4434, 2, 4), (4507, 2, 0), (6353, 2, 0),
                                 (7089, 2, 0), (58257, 3, 0), (4986, 1, 0)]:
        parent = 'OFFSET boom_t4591' if ident in (58257, 4986) else '0'
        data.append(f'PUBLIC boom_t{ident}\nboom_t{ident} DWORD 054595045h,1,{kind},{marking}\n'
                    f' QWORD {parent},0\n DWORD 0,0\n')
    for kind, target in [('function', 7089), ('key', 4507)]:
        data.append(f'{kind}_type DWORD 054595045h,1,1,0\n'
                    f' QWORD OFFSET boom_t4591,OFFSET {kind}_ancestors\n DWORD 2,0\n'
                    f'{kind}_ancestors QWORD OFFSET boom_t4591,OFFSET boom_t{target}\n')
    data.append('''type_rows LABEL QWORD
 QWORD OFFSET function_layout,OFFSET function_type
 DWORD 8001,0
 QWORD 8
 DWORD 0,0
 QWORD OFFSET key_layout,OFFSET key_type
 DWORD 8002,0
 QWORD 8
 DWORD 0,0
 QWORD OFFSET boom_layout4986,OFFSET boom_t4986
 DWORD 4986,0
 QWORD 76
 DWORD 9,0
 QWORD OFFSET boom_layout116660,OFFSET boom_t116660
 DWORD 116660,0
 QWORD 8
 DWORD 1,0
 QWORD OFFSET boom_t58257,OFFSET boom_t58257
 DWORD 58257,2
 QWORD 0
 DWORD 0,3
frame_rows LABEL QWORD
''')
    frames = [(m['id'], m['class_id'], m['code_length'], m['frame_flags']) for m in record['methods']]
    frames += [(m['UID'], m['Class'], len(bytes.fromhex(m['Code_hex'])), int(m['name'] == '<init>'))
               for m in methods]
    need({row[0] for row in frames} == {42386, 47450, 63311, 550418, 550419, 550420, 550421},
         'Missing original method frame')
    for uid, cid, length, flags in sorted(frames):
        data.append(f'PUBLIC boom_trace_method{uid}\nboom_trace_method{uid} DWORD {uid},{flags}\n'
                    f' QWORD OFFSET boom_t{cid}\n DWORD {length},{cid}\n QWORD 0\n')
    code = ['.code\n']
    for field, offset in enumerate([0, 8, 16, 24, 32, 40, 48, 72, 56, 64], 29188):
        width, ref = (4, 0) if offset == 72 else (8, 1)
        data.append(f'field_{field} DWORD 0464D4150h,1,1,{width},{ref},0\n'
                    f' QWORD OFFSET row_{field}\nrow_{field} DWORD 4986,{offset}\n')
        code.append(f'PUBLIC boom_field_map{field}\nboom_field_map{field} PROC\n'
                    f' lea r8,field_{field}\n lea r9,boom_runtime_type_map\n'
                    f' jmp boom_field_address\nboom_field_map{field} ENDP\n')
    code.append('''PUBLIC boom_batch_call_6353_180_185
boom_batch_call_6353_180_185 PROC
 mov r10,QWORD PTR [probe]
 cmp r10,2
 jae unexpected
 inc QWORD PTR [probe]
 lea r11,probe
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [r11+r10*8+8],rax
 mov rax,QWORD PTR [rdx+8]
 mov QWORD PTR [r11+r10*8+24],rax
 cmp QWORD PTR [probe+48],0
 je apply_ok
 cmp r10,0
 jne apply_ok
 mov DWORD PTR [rcx],17
 mov rax,QWORD PTR [probe+48]
 mov QWORD PTR [rcx+16],rax
 xor eax,eax
apply_ok:
 ret
boom_batch_call_6353_180_185 ENDP
PUBLIC boom_batch_call_6353_185_185
boom_batch_call_6353_185_185 PROC
 inc QWORD PTR [probe+40]
 mov r8,QWORD PTR [rdx]
 mov r9,QWORD PTR [rdx+8]
 test r9,r9
 jz unexpected
 mov r8,QWORD PTR [r8]
 cmp r8,QWORD PTR [r9]
 setg al
 setl dl
 movzx eax,al
 movzx edx,dl
 sub eax,edx
 ret
boom_batch_call_6353_185_185 ENDP
PUBLIC boom_java_class_load
boom_java_class_load PROC
 cmp r8d,6353
 jne unexpected
 mov rax,QWORD PTR [rdx]
 ret
boom_java_class_load ENDP
PUBLIC boom_java_string_literal
boom_java_string_literal PROC
 inc QWORD PTR [probe+56]
 mov rax,QWORD PTR [probe+64]
 test rax,rax
 jz literal_ok
 mov QWORD PTR [rcx+16],rax
 ret
literal_ok:
''')
    for index, ident in enumerate(literal_ids):
        code.append(f' cmp r8d,{ident}\n jne not_{index}\n mov rax,QWORD PTR [rdx+{8*index}]\n ret\nnot_{index}:\n')
    code.append(''' jmp unexpected
boom_java_string_literal ENDP
PUBLIC boom_m65265
boom_m65265 PROC
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [probe+72],rax
 test rax,rax
 jz unexpected
 ret
boom_m65265 ENDP
PUBLIC boom_exception_materialize
boom_exception_materialize PROC
 inc QWORD PTR [probe+80]
 xor eax,eax
 ret
boom_exception_materialize ENDP
unexpected:
 inc QWORD PTR [probe+88]
 mov DWORD PTR [rcx],7
 xor eax,eax
 ret
''')
    for name in ('boom_mirror_load', 'boom_mirror_typeid', 'boom_exception_init_failure',
                 'boom_exception_class_failed'):
        code.append(f'PUBLIC {name}\n{name} PROC\n inc QWORD PTR [probe+88]\n xor eax,eax\n ret\n{name} ENDP\n')
    return ''.join(data + code) + 'END\n'


def execute(dll, ids):
    def call(name, *args):
        fn = getattr(dll, name)
        fn.argtypes = [U64] * len(args)
        fn.restype = U64
        return fn(*args)

    def symbol(name):
        return C.addressof(U64.in_dll(dll, name))

    trace = symbol('boom_trace_pool')
    probe = (U64 * 32).in_dll(dll, 'probe')
    checks = []

    def check(name, ok):
        need(ok, name)
        checks.append(name)

    def invoke(name, *args, depth=0, pending=0, failure=0, literal=0):
        C.memset(C.addressof(probe), 0, C.sizeof(probe))
        probe[6], probe[8] = failure, literal
        ctx = Context(0, 0, 0, depth, pending, 0)
        argv = (U64 * len(args))(*args)
        result = call(name, C.addressof(ctx), C.addressof(argv))
        clean = Context()
        need(ctx.depth == depth and not probe[11] and not call('boom_trace_head', trace, C.addressof(clean))
             and not clean.kind and not U64.from_address(trace + 32).value, f'{name}: unbalanced trace or bad peer')
        return result, ctx

    heap = call('boom_heap_create', 1 << 20)
    need(heap, 'Heap creation failed')
    U64.in_dll(dll, 'boom_heap_ptr').value = heap

    def box(value, layout='key_layout'):
        p = call('boom_heap_alloc', heap, 8, 0, symbol(layout))
        need(p, 'Heap allocation failed')
        U64.from_address(p).value = value
        return p

    def live(p):
        return call('boom_heap_contains', heap, p) == 1

    def collect(*roots):
        values = (U64 * len(roots))(*roots)
        result = call('boom_heap_collect', heap, C.addressof(values), len(roots))
        need(result < 100000, 'Collection failed')
        return result

    try:
        capture = box(101, 'function_layout')
        comparator, ctx = invoke(FACTORY, capture)
        check('capture', live(comparator) and not ctx.kind and not ctx.pending
              and U64.from_address(comparator).value == capture)
        check('class initialization', U32.from_address(symbol('boom_class116660') + 8).value == 2)
        other, ctx = invoke(FACTORY, capture)
        check('fresh comparison object', other != comparator and live(other) and not ctx.kind)
        check('capture survives quiescent GC', collect(comparator) == 1 and live(comparator)
              and live(capture) and not live(other))
        for target in (4434, 6353, 4591, 7089):
            flag = call('boom_runtime_instanceof', comparator, symbol('boom_runtime_type_map'),
                        symbol(f'boom_t{target}'), C.addressof(ctx))
            check('instanceof ' + str(target), flag == int(target != 7089) and not ctx.kind)
        values = [-2**63, -200, -1, 0, 1, 2, 17, 2**63 - 1]
        left = list(map(box, values))
        right = list(map(box, values))
        for x, a in zip(values, left):
            for y, b in zip(values, right):
                result, ctx = invoke(COMPARE, comparator, a, b)
                expected = ((x > y) - (x < y)) & 0xffffffff
                check(f'compare {x} {y}', result == expected and not ctx.kind and not ctx.pending
                      and list(probe[:6]) == [2, capture, capture, a, b, 1])
        a, b = left[0], right[1]
        result, ctx = invoke(COMPARE, comparator, a, b, failure=capture)
        check('first apply threw', not result and ctx.kind == 17 and ctx.pending == capture
              and ctx.pc == 2 and ctx.uid == 63311 and probe[0] == 1 and probe[5] == 0)
        result, ctx = invoke(COMPARE, comparator, 0, b)
        check('null first key', not result and ctx.kind == 4 and ctx.pc == 17 and ctx.uid == 63311
              and probe[0] == 2 and not probe[5])
        result, ctx = invoke(COMPARE, comparator, capture, b)
        check('invalid comparable cast', not result and ctx.kind == 12 and ctx.pc == 7
              and ctx.uid == 63311 and probe[0] == 1 and not probe[5])
        result, ctx = invoke(FACTORY, a)
        check('wrong capture type', not result and ctx.kind == 12 and not probe[0])
        result, ctx = invoke(COMPARE, a, a, b)
        check('wrong receiver layout', not result and ctx.kind == 7 and not probe[0])
        for name, args in ((FACTORY, [capture]), (COMPARE, [comparator, a, b]), (WRITE, [comparator])):
            result, ctx = invoke(name, *args, depth=128)
            check(name + ' depth limit', not result and ctx.kind == 10 and ctx.depth == 128)
            result, ctx = invoke(name, *args, pending=capture)
            check(name + ' incoming throwable', not result and not ctx.kind and ctx.pending == capture
                  and not ctx.uid and not probe[0] and not probe[7])
        for name in (COMPARE, WRITE):
            result, ctx = invoke(name, 0, a, b)
            check(name + ' null receiver', not result and ctx.kind == 4 and not probe[0])
        host = box(6353)
        U64.in_dll(dll, 'boom_java_class_pool').value = host
        literals = {ident: box(ident) for ident in sorted(set(ids))}
        literal_refs = [literals[i] for i in ids]
        (U64 * 7).in_dll(dll, 'boom_java_string_literal_pool')[:] = literal_refs
        result, ctx = invoke(WRITE, comparator, literal=capture)
        check('pending only in literal helper', not result and not ctx.kind and ctx.pending == capture
              and ctx.uid == 550421 and ctx.pc == 7 and probe[7] == 1 and not probe[9])
        payload, ctx = invoke(WRITE, comparator)
        check('writeReplace returned new object', live(payload) and not ctx.kind and not ctx.pending
              and probe[7] == 7 and U32.from_address(payload + 72).value == 6)
        cells = list((U64 * 9).from_address(payload))
        clone, original = cells[8], probe[9]
        check('serialized class and method strings', cells[:8] == [host, *literal_refs])
        check('independent array clone', live(clone) and live(original) and clone != original
              and U64.from_address(original).value == U64.from_address(clone).value == capture
              and U32.from_address(clone - 20).value == 1 and U64.from_address(clone - 8).value == symbol('boom_t58257'))
        U64.from_address(original).value = 0
        check('clone independent of input slot', U64.from_address(clone).value == capture)
        check('collection through serialized payload', collect(payload) > 0 and live(payload) and all(map(live, cells))
              and live(capture) and not live(original) and not live(comparator))
        check('no hidden retention', collect() == 9 and not live(capture) and not live(payload))
    finally:
        need(call('boom_trace_release', trace) == 0, 'Could not release trace state')
        call('boom_heap_destroy', heap)
    return checks


def run(batch, output):
    batch = IO.destination(batch.resolve(strict=True))
    output = IO.destination(output.resolve())
    need(batch.parent == ROOT/'.boom' and not output.exists(), 'Expected a batch and a fresh output')
    refs = {}

    def pin(p):
        ref = IO.artifact(p)
        need(refs.setdefault(ref['path'], ref) == ref, 'Input changed')
        return ref

    def local(ref):
        # An archived batch can move volumes. Resolve only in that batch and
        # verify every referenced byte with the original digest.
        path = Path(ref['path'])
        need(path.is_absolute() and '..' not in path.parts, 'Invalid recorded path')
        owner, = [p for p in path.parents if p.name == batch.name and p.parent.name == '.boom']
        p = batch/path.relative_to(owner)
        q = IO.checked(dict(ref, path=str(p)))
        pin(q)
        return q

    def read(ref):
        return IO.load(pin(local(ref)))

    machine = IO.load(pin(batch/'machine-b/verification.json'))
    assembly = read(machine['source'])
    source = read(assembly['source'])
    record = read(source['record'])
    local(record['class_file'])
    need(machine['verified'] and machine['all_complete_COFF_equal'] and not machine['actual_graph_installed']
         and source['verified'] and assembly['verified'] and len(machine['units']) == 4
         and machine['actual_parent'] == assembly['actual_parent'] == source['actual_parent'],
         'Inconsistent candidate inputs')
    objects = []
    need([u['role'] for u in machine['units']] == ['comparator-Code', 'comparator-failure-root',
                                                   'serialized-lambda-array-clone', 'serialized-lambda-constructor'],
         'Unexpected assembly unit')
    for unit, src in zip(machine['units'], assembly['units'], strict=True):
        obj = local(unit['object'])
        need(unit['complete_COFF_equal'] and not obj.samefile(local(unit['canonical_object']))
             and local(unit['assembly']).read_bytes() == local(src['assembly']).read_bytes(),
             'Inconsistent source or duplicate object')
        objects.append(obj)
    literal_ids = assembly['assembly']['string_ids']
    methods, original = [], {}
    for path in ('fixture-candidate.json', 'next-candidate-a.json'):
        candidate = IO.load(pin(batch/path))
        need(candidate['verified'] and candidate['actual_build'] == machine['actual_parent']
             and not candidate['failed_methods'], 'Invalid original replay')
        rows = {r['method']['id']: r for r in read(candidate['report'])['methods']}
        for m in candidate['original_methods']:
            row = rows[m['UID']]
            need(row['assembly']['digest']['sha256'] == m['assembly_SHA256']
                 and row['method']['code_sha256'] == m['Code_SHA256'], 'Different replayed method')
            original[m['UID']] = local(row['assembly'])
            methods.append(m)
    need(set(original) == {42386, 47450, 63311} and len(methods) == 3
         and original[47450] == local(assembly['units'][-1]['assembly']), 'Incomplete original methods')
    for p in (__file__, IO.__file__, TOOL/'ml64.exe', TOOL/'link.exe', SDK/'kernel32.lib', SDK/'synchronization.lib'):
        pin(p)
    output.mkdir()
    asm = output/'peers.asm'
    asm.write_text(peers(record, literal_ids, methods), encoding='ascii', newline='\n')
    commands = []

    def command(name, argv):
        log = output/(name + '.log')
        with log.open('xb') as stream:
            result = subprocess.run(list(map(str, argv)), cwd=ROOT, stdin=subprocess.DEVNULL,
                                    stdout=stream, stderr=subprocess.STDOUT, timeout=90,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
        need(result.returncode == 0, 'See ' + str(log))
        commands.append(dict(exit_code=result.returncode, log=pin(log)))

    sources = [ROOT/'native/runtime'/(name + '.asm') for name in RUNTIME]
    for p in [*sources, original[42386], original[63311], asm]:
        pin(p)
        obj = output/(p.stem + '.obj')
        command(p.stem, [TOOL/'ml64.exe', '/nologo', '/c', '/Fo' + str(obj), p])
        pin(obj)
        objects.append(obj)
    dll = output/'comparator.dll'
    exports = (FACTORY, COMPARE, WRITE, 'boom_heap_ptr', 'boom_heap_create', 'boom_heap_destroy', 'boom_heap_alloc',
               'boom_heap_collect', 'boom_heap_contains', 'boom_class116660', 'boom_runtime_instanceof',
               'boom_trace_release', 'boom_trace_head', 'boom_trace_pool', 'boom_java_class_pool',
               'boom_java_string_literal_pool', 'function_layout', 'key_layout', 'probe', 'boom_runtime_type_map',
               'boom_t4434', 'boom_t6353', 'boom_t4591', 'boom_t7089', 'boom_t58257')
    command('link', [TOOL/'link.exe', '/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                     '/OUT:' + str(dll), *objects, SDK/'kernel32.lib', SDK/'synchronization.lib',
                     *('/EXPORT:' + symbol for symbol in exports)])
    pin(dll)
    for ref in refs.values():
        IO.checked(ref)
    cases = execute(C.WinDLL(str(dll)), literal_ids)
    for ref in refs.values():
        IO.checked(ref)
    proof = dict(verified=True, cases=cases, checks=len(cases), original_methods=sorted(original), commands=commands,
                 runtime_modules=RUNTIME, inputs=list(refs.values()), inputs_before_after_equal=True,
                 real_heap_and_explicit_gc=True, controlled_peers=True, game_executed=False,
                 serialization_stream_executed=False, full_game_ready=False)
    (output/'verification.json').write_text(json.dumps(proof, indent=2) + '\n', encoding='utf8')
    print('Assembly Comparator checks passed', len(cases), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--batch', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    run(args.batch, args.output)
