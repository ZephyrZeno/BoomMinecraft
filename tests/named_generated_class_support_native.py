"""Execute ordinary-Class ASM glue against the actual assembly runtime DLL.

The Java initializer and Class-literal service are explicitly test-only ASM
callbacks. This verifies descriptor/storage/init/glue protocols, not original
Proxy initialization, complete metadata admission, or game startup.
"""
import argparse
import ctypes as C
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import threading

ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
spec = importlib.util.spec_from_file_location('named_native_inputs', ROOT/'scripts/original-source-delta.py')
A = importlib.util.module_from_spec(spec); spec.loader.exec_module(A)
U, Q, P = C.c_uint32, C.c_uint64, C.c_void_p


class Context(C.Structure):
    _fields_ = [('kind', U), ('pc', U), ('method', U), ('depth', U), ('pending', Q), ('opaque', Q)]


def check(condition, message):
    if not condition: raise AssertionError(message)


def fn(dll, name, result, *args):
    value = getattr(dll, name); value.restype = result; value.argtypes = args
    return value


def build(out, proof, ns, model, fieldmap):
    commands = []
    def run(name, argv):
        with (out/(name+'.log')).open('xb') as log:
            result = subprocess.run(list(map(str, argv)), cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)
        check(result.returncode == 0, name)
        commands.append(dict(argv=list(map(str, argv)), exit_code=result.returncode,
            log=A.artifact(out/(name+'.log')), CreateNoWindow=True))
    exports = ['boom_class_ensure32', 'boom_field_address']
    definition = out/'runtime.def'
    definition.write_text('LIBRARY boom-runtime.dll\nEXPORTS\n'+'\n'.join(exports)+'\n', encoding='ascii')
    run('runtime-import-library', [TOOLS/'lib.exe', '/nologo', '/machine:x64', '/def:'+str(definition), '/out:'+str(out/'runtime.lib')])
    row, = ns['named_additions']; typ = row['type_id']; parent, = model['superclass_and_default_interface_initialization']
    check(not row['initialization_interfaces'] and model['initializer_body'], 'Current native fixture requires one superclass and one clinit')
    fixture = ['option casemap:none\n', '.data\nALIGN 8\nPUBLIC fixture_counts\nfixture_counts DWORD 0,0,0,0\n',
               'PUBLIC fixture_literal_id\nfixture_literal_id DWORD 0\nALIGN 8\nPUBLIC fixture_literal_pool\nfixture_literal_pool QWORD 0\n',
               'PUBLIC fixture_parent_failure\nfixture_parent_failure QWORD 0\nPUBLIC boom_java_class_pool\nboom_java_class_pool BYTE 144 DUP(0)\n',
               f'PUBLIC boom_class{parent}\nboom_class{parent} DWORD 0434C4153h,2,0,0\n QWORD OFFSET fixture_parent_init\n DWORD {parent},0\n QWORD 0,0,0,OFFSET fixture_parent_failure\n', '.const\n']
    if model.get('external_static_storage'):
        storage = A.checked(proof['external_storage_source']).read_text(encoding='utf8')
        label = f'PUBLIC {model["root_symbol"]}\n{model["root_symbol"]} LABEL QWORD\n'
        check(storage.count(label) == 1, 'Unique current source-owned static/failure tail')
        at = storage.index(label); end = storage.index('.const\nboom_probe_static_root_count', at)
        fragment = storage[at:end]
        expected = label + ''.join(f'PUBLIC {name}\n{name} QWORD ?\n' for name in model['static_symbols']+[model['failure_root']])
        check(fragment == expected, 'Exact full-source tail for every isolated static/failure cell')
        fixture.extend(['.data?\nALIGN 8\n', fragment, '.const\n'])
    for ancestor in row['type']['ancestors']:
        fixture.append(f'ALIGN 8\nPUBLIC boom_t{ancestor}\nboom_t{ancestor} DWORD 054595045h,1,1,0\n QWORD 0,0\n DWORD 0,0\n')
    fixture.extend([f'EXTERN boom_layout{typ}:BYTE\nEXTERN boom_t{typ}:BYTE\n',
        f'ALIGN 8\nPUBLIC fixture_parent_layout\nfixture_parent_layout DWORD 04F424A43h,2\n QWORD 8\n DWORD 1,1\n',
        'ALIGN 8\nPUBLIC fixture_unrelated_layout\nfixture_unrelated_layout DWORD 04F424A43h,2\n QWORD 0\n DWORD 0,0\n',
        f'ALIGN 8\nfixture_runtime_rows LABEL BYTE\n QWORD OFFSET fixture_parent_layout,OFFSET boom_t{parent}\n DWORD {parent},0\n QWORD 8\n DWORD 1,0\n',
        f' QWORD OFFSET boom_layout{typ},OFFSET boom_t{typ}\n DWORD {typ},0\n QWORD 8\n DWORD 1,0\n',
        ' QWORD OFFSET fixture_unrelated_layout,OFFSET boom_t4591\n DWORD 4591,0\n QWORD 0\n DWORD 0,0\n',
        f'.data\nALIGN 8\nPUBLIC boom_runtime_type_map\nboom_runtime_type_map DWORD 052545950h,2,3,{ns["type_capacity"]}\n QWORD OFFSET fixture_runtime_rows,0,OFFSET fixture_runtime_slots\n DWORD 63,0\n',
        '.data?\nALIGN 8\nfixture_runtime_slots QWORD 64 DUP(?)\n'])
    fixture.append('''.code
fixture_parent_init PROC FRAME
 .endprolog
 lock inc DWORD PTR [fixture_counts]
 lock inc DWORD PTR [fixture_counts+8]
 cmp DWORD PTR [fixture_counts+8],1
 je fixture_parent_order_ok
 mov DWORD PTR [fixture_counts+12],1
fixture_parent_order_ok:
 xor eax,eax
 ret
fixture_parent_init ENDP
''')
    fixture.append(f'''PUBLIC {model['initializer_body']}
{model['initializer_body']} PROC FRAME
 .endprolog
 lock inc DWORD PTR [fixture_counts+4]
 lock inc DWORD PTR [fixture_counts+8]
 cmp DWORD PTR [fixture_counts+8],2
 je fixture_body_order_ok
 mov DWORD PTR [fixture_counts+12],1
fixture_body_order_ok:
 mov r10d,200000
fixture_body_delay:
 pause
 dec r10d
 jnz fixture_body_delay
 xor eax,eax
 ret
{model['initializer_body']} ENDP
PUBLIC boom_java_class_load
boom_java_class_load PROC FRAME
 .endprolog
 mov DWORD PTR [fixture_literal_id],r8d
 mov QWORD PTR [fixture_literal_pool],rdx
 mov eax,r8d
 ret
boom_java_class_load ENDP
END
''')
    fixture_source = out/'fixture.asm'; fixture_source.write_text(''.join(fixture), encoding='utf8', newline='\n')
    fixture_object = out/'fixture.obj'
    run('fixture', [TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(fixture_object), fixture_source])
    exports = model['exports'] + ['fixture_counts', 'fixture_literal_id', 'fixture_literal_pool', 'boom_java_class_pool',
        f'boom_class{parent}', 'boom_runtime_type_map', 'fixture_parent_layout', 'fixture_unrelated_layout', 'boom_field_map29878']
    if model.get('external_static_storage'):exports += [model['root_symbol'],*model['static_symbols'],model['failure_root']]
    dlls = []
    for name, key in [('actual', 'object'), ('canonical', 'canonical_object')]:
        dll = out/(name+'.dll')
        run('link-'+name, [TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/out:'+str(dll),
            A.checked(proof['unit'][key]), A.checked(fieldmap['unit'][key]), fixture_object, out/'runtime.lib', *['/export:'+name for name in exports]])
        dlls.append(dll)
    return dlls, commands, A.artifact(fixture_source)


def execute(runtime, dll, ns, model):
    row, = ns['named_additions']; typ = row['type_id']; cases = []
    addr = lambda name, length=8: C.addressof((C.c_ubyte*length).in_dll(dll, name))
    root = addr(model['root_symbol'], model['root_cells']*8)
    check(all(addr(label) == root+index*8 for index, label in enumerate(model['static_symbols']+[model['failure_root']])), 'Contiguous reference statics and failure root')
    check(C.string_at(root, model['root_cells']*8) == bytes(model['root_cells']*8), 'Zero-initialized native BSS')
    cases.append('six reference/failure root cells retain contiguous zero-initialized storage')
    layout = addr(f'boom_layout{typ}', 24)
    check(struct.unpack('<IIQII', C.string_at(layout,24)) == (0x4f424a43,2,8,1,1), 'Inherited Proxy layout bytes')
    descriptor = addr(f'boom_t{typ}', 40)
    magic, abi, kind, flags, parent_ptr, ancestors, count, reserved = struct.unpack('<4I2Q2I', C.string_at(descriptor,40))
    check((magic,abi,kind,flags,count,reserved) == (0x54595045,1,1,0,len(row['type']['ancestors']),0), 'Ordinary TYPE descriptor')
    check(parent_ptr != 0 and ancestors != 0, 'Parent and ancestor relocation bytes')
    check(parent_ptr in struct.unpack('<'+'Q'*count, C.string_at(ancestors,8*count)), 'Superclass belongs to complete ancestor table')
    cases.append('actual Layout24 and TYPE40 preserve inherited reference payload and ancestry')
    create = fn(runtime,'boom_heap_create',P,Q); destroy = fn(runtime,'boom_heap_destroy',U,P)
    heap = create(1<<20); check(heap, 'Actual heap allocation')
    try:
        context = Context(0,7,11,0,0,0)
        obj = fn(runtime,'boom_object_new',P,P,P,P)(heap,layout,C.byref(context))
        check(obj and context.kind == 0 and C.string_at(obj,8) == bytes(8), 'Actual object allocation using inherited layout')
        check(fn(runtime,'boom_heap_contains',U,P,P)(heap,obj) != 0, 'Real heap membership')
        cases.append('actual assembly heap allocates the inherited reference layout')
        child = fn(runtime,'boom_object_new',P,P,P,P)(heap,layout,C.byref(context))
        check(child and not context.kind, 'Second actual inherited-layout object')
        Q.from_address(obj).value = child
        Q.from_address(root).value = obj
        span = (Q*2)(root,model['root_cells'])
        collect = fn(runtime,'boom_heap_collect_spans',Q,P,P,Q)
        check(collect(heap,C.byref(span),1) == 0, 'Static root retains parent and inherited reference child')
        Q.from_address(root).value = 0
        Q.from_address(root+40).value = child
        check(collect(heap,C.byref(span),1) == 1 and fn(runtime,'boom_heap_contains',U,P,P)(heap,child),
              'Failure cell independently retains child after static root clears')
        Q.from_address(root+40).value = 0
        check(collect(heap,C.byref(span),1) == 1, 'Clearing final failure root releases remaining object')
        check(C.string_at(root,48) == bytes(48), 'Root bank restored after isolated GC test')
        cases.append('actual assembly span collector retains static/failure roots and inherited references, then reclaims objects after roots clear')
    finally:
        destroy(heap)
    heap = create(1<<20); check(heap, 'Actual field-map test heap')
    try:
        context = Context(0,23,29,0,0,0)
        allocate = fn(runtime,'boom_object_new',P,P,P,P)
        obj = allocate(heap,layout,C.byref(context))
        base_layout = addr('fixture_parent_layout',24)
        base = allocate(heap,base_layout,C.byref(context))
        unrelated = allocate(heap,addr('fixture_unrelated_layout',24),C.byref(context))
        check(obj and base and unrelated and not context.kind, 'Three actual receiver kinds')
        check(fn(runtime,'boom_runtime_index_prepare',U,P,P)(addr('boom_runtime_type_map',48),C.byref(context)) == 0,
              'Actual RTYP2 index preparation for high generated type ID')
        strict = fn(runtime,'boom_object_check',P,P,P,P)
        check(not strict(obj,base_layout,C.byref(context)) and context.kind == 7,
              'Regression reproduces strict parent-layout rejection for subclass')
        context.kind = 0
        mapped = fn(dll,'boom_field_map29878',P,P,P)
        before = bytes(context)
        check(mapped(obj,C.byref(context)) == obj and bytes(context) == before,
              'Source-projected map admits generated subclass at actual inherited offset')
        check(mapped(base,C.byref(context)) == base and bytes(context) == before,
              'Original superclass receiver remains admitted')
        check(not mapped(unrelated,C.byref(context)) and context.kind == 7, 'Unrelated receiver rejected')
        context.kind = 0
        check(not mapped(None,C.byref(context)) and context.kind == 4, 'Null receiver reports NullPointer category')
        before = bytes(context)
        check(not mapped(obj,C.byref(context)) and bytes(context) == before, 'Pending failure preserved')
        cases.append('actual projected FMAP admits parent and generated subclass, reproduces old strict-layout failure, and rejects unrelated/null receivers')
    finally:
        destroy(heap)
    class_ptr = addr(f'boom_class{typ}',64)
    class_before = struct.unpack('<4IQ2I4Q', C.string_at(class_ptr,64))
    check(class_before[:4] == (0x434c4153,2,0,0) and class_before[5:7] == (typ,0) and class_before[-1] == root+40, 'Class64 initializer/failure-root descriptor')
    ensure = fn(runtime,'boom_class_ensure32',U,P,P); barrier = threading.Barrier(8)
    def worker(index):
        context = Context(0,100+index,200+index,0,0,0)
        before = bytes(context); barrier.wait(timeout=30)
        for _ in range(32):check(ensure(class_ptr,C.byref(context)) == 0 and bytes(context) == before, 'Concurrent initialization Context contract')
        return 32
    with ThreadPoolExecutor(max_workers=8) as pool:check(sum(pool.map(worker,range(8))) == 256, 'Eight-thread initialization workload')
    counts = (U*4).in_dll(dll,'fixture_counts')
    check(list(counts) == [1,1,2,0], 'Parent once, own callback once, superclass before subclass')
    state,owner = struct.unpack('<2I',C.string_at(class_ptr+8,8))
    check((state,owner) == (2,0) and U.from_address(class_ptr+48).value == 0, 'Published initialized state with no owner/waiters')
    cases.append('eight threads complete 256 ensure calls; actual ASM state machine invokes superclass and own test callback exactly once in order')
    for literal in model['class_literals']:
        context = Context(0,17,19,0,0,0); before = bytes(context)
        result = fn(dll,literal['label'],Q,P)(C.byref(context))
        check(result == literal['represented_type'] and bytes(context) == before and
            U.in_dll(dll,'fixture_literal_id').value == literal['represented_type'] and
            Q.in_dll(dll,'fixture_literal_pool').value == addr('boom_java_class_pool',144), 'Literal forwards exact Context/pool/type to test-only callback')
    cases.append('two source-bound Class-literal getters forward exact pool and represented type IDs to test-only ASM service')
    context = Context(7,31,37,0,0,0); before = bytes(context)
    check(ensure(class_ptr,C.byref(context)) == 1 and bytes(context) == before and list(counts) == [1,1,2,0], 'Existing Context failure rejects entry without reinitialization')
    cases.append('existing Context failure propagates without running initialization again')
    return cases


def main(args):
    out = args.output.resolve(); check(out.is_relative_to(ROOT/'.boom') and not out.exists(), 'Fresh ignored output directory')
    proof_ref = A.artifact(args.support); proof = json.loads(A.checked(proof_ref).read_bytes())
    check(proof['verified'] and proof['unit']['complete_COFF_equal'] and not proof['executed'], 'Paired actual support proof required')
    ns = json.loads(A.checked(proof['namespace']).read_bytes()); model = json.loads(A.checked(proof['model']).read_bytes())
    check(model['type_id'] == 116048 and model['root_cells'] == 6, 'Qualified actual ordinary Proxy support')
    runtime_ref = A.artifact(args.runtime)
    check(runtime_ref['digest']['sha256'] == 'cf016e9c32f930edac7a0f84cadf5a75d6a03951ba8e31c85fc9c3f10f610d6e', 'Published actual assembly runtime required')
    out.mkdir(parents=True)
    fieldmap_ref = A.artifact(args.fieldmap); fieldmap = json.loads(A.checked(fieldmap_ref).read_bytes())
    check(fieldmap['verified'] and fieldmap['unit']['complete_COFF_equal'] and
          fieldmap['actual_parent'] == proof['actual_parent'] and fieldmap['namespace'] == proof['namespace'],
          'Same actual graph and reserved namespace for inherited field map')
    dlls, commands, fixture = build(out,proof,ns,model,fieldmap)
    runtime = C.WinDLL(str(args.runtime.resolve())); cases = {}
    for dll in dlls:cases[dll.stem] = execute(runtime,C.WinDLL(str(dll)),ns,model)
    for ref in [proof_ref,runtime_ref,fieldmap_ref,proof['namespace'],proof['model'],proof['unit']['object'],proof['unit']['canonical_object']]:A.checked(ref)
    result = dict(verified=True, paired_native_cases=cases, cases_per_binary=len(cases['actual']),
        build_commands=commands, support=proof_ref, inherited_field_map=fieldmap_ref, runtime=runtime_ref, fixture=fixture,
        DLLs=[A.artifact(dll) for dll in dlls], inputs=[A.artifact(__file__),A.artifact(A.__file__)],
        actual_heap_and_Class_initialization_state_machine=True, eight_threads_per_binary=8,
        initialization_calls_per_binary=256, test_only_ASM_initializer_and_literal_callbacks=True,
        original_Proxy_initializer_executed=False, canonical_Class_literal_service_executed=False,
        failure_exception_materialization_verified=False, isolated_GC_root_span_lifetime_verified=True,
        actual_game_GC_root_registration_verified=False,
        actual_game_graph_changed=False, Class_defined=False, full_game=False)
    if model.get('external_static_storage'):
        result.update(external_storage_fragment_source=proof['external_storage_source'],
            test_only_isolated_static_root_tail=True,full_original_static_bank_registration_executed=False)
    with (out/'verification.json').open('x',encoding='utf8') as stream:json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(verified=True,verification=A.artifact(out/'verification.json'),cases_per_binary=len(cases['actual']))),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--support',type=Path,required=True)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--fieldmap',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    main(parser.parse_args())
