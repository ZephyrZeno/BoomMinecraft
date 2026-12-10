"""Build/run an isolated Native2 routing fixture with actual ASM memory owners.

Default action is Source only. An explicit ``--action run`` assembles/links and
executes the fixture. No JVM, Java Code, real Class definition, loaded entry,
PD publication, current graph or game is involved. The strict-native1 symbol is
an explicitly instrumented callback; its returned ordinary heap oop is a test
token, never evidence that a java.lang.Class was defined.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
DEFAULT_MODEL = ROOT / '.boom/hashcode-domain-v866-a/define-buffer-source-a/source-model-b.json'
P, Q, U, S = C.c_void_p, C.c_uint64, C.c_uint32, C.c_int32


def require(value, message):
    if not value:
        raise AssertionError(message)


def module(name):
    spec = importlib.util.spec_from_file_location('native2_fixture_' + name.replace('-', '_'),
        ROOT / 'scripts' / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def save(path, value):
    raw = value if isinstance(value, bytes) else value.encode('utf-8') if isinstance(value, str) else (
        json.dumps(value, indent=2) + '\n').encode('utf-8')
    with Path(path).open('xb') as stream:
        stream.write(raw)
    return artifact(path)


class Context(C.Structure):
    _fields_ = [('kind', U), ('pc', U), ('uid', U), ('depth', U), ('pending', Q), ('opaque', Q)]


class NativeJob(C.Structure):
    _fields_ = [('owner', Q), ('address', Q), ('bytes', Q), ('other', Q), ('value', Q), ('result', Q),
        ('token', Q), ('generation', Q), ('width', U), ('flags', U), ('op', U), ('status', U),
        ('os_error', U), ('reserved', U), ('completed', Q), ('reserved_q', Q * 4)]


class ImageJob(C.Structure):
    _fields_ = [('owner', Q), ('path', Q), ('units', Q), ('token', Q), ('view', Q), ('length', Q),
        ('status', U), ('winerr', U), ('expected', Q)]


def exact_proc(text, name):
    matches = list(re.finditer(r'(?ms)^' + re.escape(name) + r' PROC[^\n]*\n.*?^'
        + re.escape(name) + r' ENDP(?=\n|$)', text))
    require(len(matches) == 1, 'Unique whole original procedure: ' + name)
    return matches[0][0]


def fixture_bindings(model):
    """Native test descriptors, not original Java construction/VM admission."""
    direct = model['direct_rows']
    other = model['native']['class_id']
    ids = [r['class_id'] for r in direct] + [other]
    require(len(set(ids)) == 3, 'Distinct native fixture runtime identities')
    text = '''OPTION CASEMAP:NONE
.data
ALIGN 8
PUBLIC boom_heap_ptr,fixture_strict_hook,fixture_strict_calls,fixture_release_failures
boom_heap_ptr QWORD 0
fixture_strict_hook QWORD 0
fixture_strict_calls QWORD 0
fixture_release_failures DWORD 0
ALIGN 8
PUBLIC boom_provider_jimage_native_map_pool
boom_provider_jimage_native_map_pool DWORD 050414D4Ah,1
 QWORD 0,0
 DWORD 0,0
 QWORD 0,0,0,0,0,0
PUBLIC boom_provider_owned_unsafe_pool
boom_provider_owned_unsafe_pool DWORD 04E574F55h,1
 QWORD 0
 DWORD 0,32
 QWORD 0
; Deliberately only the bridge's metadata prefix is a native1 fixture.
; The actual strict native1 orchestrator is NOT linked to this routing DLL.
PUBLIC boom_class_define_builtin_pool
boom_class_define_builtin_pool DWORD 044464243h,1,192,0
 QWORD 10 DUP(0)
 QWORD OFFSET boom_heap_ptr
 QWORD 11 DUP(0)
ALIGN 8
PUBLIC boom_runtime_type_map
boom_runtime_type_map DWORD 052545950h,2,3,'''+str(max(ids) + 1)+'''
 QWORD OFFSET fixture_runtime_rows,0,OFFSET fixture_runtime_slots
 DWORD 15,0
fixture_runtime_slots QWORD 16 DUP(0)
.const
ALIGN 8
fixture_runtime_rows LABEL BYTE
'''
    for index, row in enumerate(direct):
        text += f" QWORD OFFSET fixture_layout{index},OFFSET fixture_type{index}\n DWORD {row['class_id']},0\n QWORD {row['payload_bytes']}\n DWORD {row['reference_prefix']},0\n"
    text += f' QWORD OFFSET fixture_other_layout,OFFSET fixture_other_type\n DWORD {other},0\n QWORD 8\n DWORD 0,0\n'
    for index, row in enumerate(direct):
        # Packed ABI2 maximum slots is derived from payload bytes. The fixture
        # constructs normal objects; original Java Buffer constructors are not
        # executed, and no original Class is claimed loaded or initialized.
        count = max(row['reference_prefix'] + 4, (row['payload_bytes'] + 7) // 8)
        require(row['reference_prefix'] * 8 + count - row['reference_prefix'] <= row['payload_bytes'] <= count * 8,
            'Valid packed native fixture object layout')
        text += f'ALIGN 8\nPUBLIC fixture_layout{index}\nfixture_layout{index} DWORD 04F424A43h,2\n QWORD {row["payload_bytes"]}\n DWORD {row["reference_prefix"]},{count}\n'
        text += f'fixture_type{index} DWORD 054595045h,1,1,0\n QWORD 0,0\n DWORD 0,0\n'
    text += '''ALIGN 8
PUBLIC fixture_other_layout
fixture_other_layout DWORD 04F424A43h,1
 QWORD 8
 DWORD 0,1
fixture_other_type DWORD 054595045h,1,1,0
 QWORD 0,0
 DWORD 0,0
.code
PUBLIC boom_class_define_builtin
boom_class_define_builtin PROC
 inc QWORD PTR [fixture_strict_calls]
 ; Same four native arguments, no extra pre/post Java wrapper.
 jmp QWORD PTR [fixture_strict_hook]
boom_class_define_builtin ENDP
EXTERN fixture_real_span_release:PROC
PUBLIC boom_native_memory_span_release
boom_native_memory_span_release PROC
 cmp DWORD PTR [fixture_release_failures],0
 je fixture_release_real
 dec DWORD PTR [fixture_release_failures]
 ; Fault injection reports failure WITHOUT releasing the actual owner lease.
 mov DWORD PTR [rcx+52],2
 mov eax,2
 ret
fixture_release_real:
 jmp fixture_real_span_release
boom_native_memory_span_release ENDP
END
'''
    return text


def source(output, model_path):
    output = Path(output).resolve()
    require(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh isolated ignored output')
    M = module('class-define-buffer-source')
    model_ref = artifact(model_path)
    model = json.loads(Path(model_ref['path']).read_bytes())
    M.validate_model(model)
    require(model['native']['method'] == 41576 and model['native']['class_id'] == 4496
        and [r['class_id'] for r in model['direct_rows']] == [5455, 5457], 'Actual locked Native2 Source model')
    for key, ref in model['source_kernels'].items():
        require(artifact(ref['path']) == ref, 'Source model kernel changed: ' + key)
    output.mkdir(parents=True)
    bridge, _, _, bridge_proof = M.render_service(model)
    data, _, _ = M.data_assembly(model)
    runtime_path = ROOT / 'native/runtime/runtime_types.asm'
    runtime_text = runtime_path.read_text(encoding='utf-8')
    row_parts = [exact_proc(runtime_text, name) for name in ('runtime_lookup', 'boom_runtime_row')]
    runtime_fragment = ('OPTION CASEMAP:NONE\nEXTERN boom_runtime_lookup_indexed:PROC\n'
        'PUBLIC boom_runtime_row\n.code\n' + '\n\n'.join(row_parts) + '\nEND\n')
    for original in row_parts:
        require(runtime_fragment.count(original) == 1, 'Whole unchanged original runtime lookup closure')
    span_path = ROOT / 'native/providers/native_memory_borrowed_span.asm.inc'
    span = span_path.read_text(encoding='utf-8')
    changed_span = re.sub(r'\bboom_native_memory_span_release\b', 'fixture_real_span_release', span)
    require(changed_span != span and re.sub(r'\bfixture_real_span_release\b',
        'boom_native_memory_span_release', changed_span) == span, 'Exact test-only release export inverse')
    units = {'bridge': bridge, 'bridge-data': data, 'fixture': fixture_bindings(model),
        'runtime-row': runtime_fragment, 'borrowed-span': 'OPTION CASEMAP:NONE\n' + changed_span.rstrip() + '\nEND\n'}
    paths = dict(heap='native/runtime/heap.asm', arrays='native/runtime/arrays.asm',
        objects='native/runtime/objects.asm', roots='native/runtime/heap_root_spans.asm',
        runtime_index='native/runtime/runtime_type_index.asm', native_owner='native/kernels/native_memory_owner64.asm.inc',
        image_owner='native/kernels/jimage_owner64.asm.inc', image_copy='native/kernels/jimage_unsafe_copy64.asm.inc')
    refs = [artifact(__file__), artifact(M.__file__), model_ref, artifact(runtime_path), artifact(span_path)]
    for name, file in paths.items():
        path = ROOT / file
        refs.append(artifact(path))
        text = path.read_text(encoding='utf-8')
        units[name] = text if path.suffix == '.asm' else 'OPTION CASEMAP:NONE\n' + text.rstrip() + '\nEND\n'
    outputs = {name: save(output / (name + '.asm'), text) for name, text in units.items()}
    exports = {'boom_class_define_buffer', 'boom_class_define_buffer_drain', 'boom_native_memory_init',
        'boom_native_memory_service', 'boom_native_memory_close', 'boom_jimage_owner_init',
        'boom_jimage_owner_open', 'boom_jimage_owner_release', 'boom_jimage_owner_close',
        'boom_heap_create', 'boom_heap_destroy', 'boom_heap_contains', 'boom_heap_collect_spans',
        'boom_object_new', 'boom_runtime_index_prepare'}
    data_exports = {'boom_heap_ptr', 'fixture_strict_hook', 'fixture_strict_calls', 'fixture_release_failures',
        'boom_provider_jimage_native_map_pool', 'boom_provider_owned_unsafe_pool', 'boom_class_define_buffer_pool',
        'boom_class_define_buffer_roots', 'boom_class_define_buffer_slots', 'boom_runtime_type_map',
        'fixture_layout0', 'fixture_layout1', 'fixture_other_layout'}
    plan = dict(verified=True, Source_only=True, units=outputs, inputs=refs, model=model_ref,
        exports=sorted(exports), data_exports=sorted(data_exports), bridge_proof=bridge_proof,
        original_runtime_lookup_complete_unchanged_procedures=True,
        original_Span64_only_release_export_renamed_for_failure_wrapper=True,
        actual_heap_array_runtime_lookup_owners_and_leases=True,
        original_Java_Buffer_constructors_executed=False, strict_native1_replaced_by_explicit_fixture_callback=True,
        standard_native_Frame_Trace_envelope_executed=False,
        real_Class_definition=False, registered=False, assembled=False, linked=False, executed=False,
        required_cases=['owned_Direct_and_readonly_DirectR', 'JIMAGE_retained_lease', 'explicit_offset_once',
            'negative_or_outside_off_len', 'address_and_end_overflow', 'invalid_Buffer_state',
            'wrong_concrete_type', 'no_owner_or_unknown_memory', 'partial_owned_interval',
            'read_busy_with_real_writer_lease', 'strict_callback_failure', 'lease_release_failure_then_drain',
            'physical_root_span_collection', 'all_roots_and_slots_zero_after_cleanup', 'full_prior_Context_preservation'])
    plan_ref = save(output / 'source-plan.json', plan)
    return M, model, plan, plan_ref


def build(output, plan):
    require(os.name == 'nt', 'Windows AMD64 fixture')
    objects = []
    commands = []
    for name, ref in plan['units'].items():
        asm = Path(ref['path'])
        require(artifact(asm) == ref, 'Changed fixture Source')
        obj = output / (name + '.obj')
        command = [str(TOOLS / 'ml64.exe'), '/nologo', '/c', '/Fo' + str(obj), str(asm)]
        commands.append(command)
        with (output / (name + '.build.log')).open('xb') as log:
            result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)
        require(result.returncode == 0, 'Fixture assembly failed: ' + name)
        objects.append(obj)
    # Independently re-assemble the complete unmodified production bridge.
    duplicate = output / 'bridge-pair.asm'
    duplicate.write_bytes(Path(plan['units']['bridge']['path']).read_bytes())
    paired = output / 'bridge-pair.obj'
    command = [str(TOOLS / 'ml64.exe'), '/nologo', '/c', '/Fo' + str(paired), str(duplicate)]
    commands.append(command)
    with (output / 'bridge-pair.build.log').open('xb') as log:
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)
    require(result.returncode == 0, 'Independent bridge assembly failed')
    coff = module('jimage-owner-candidate')
    primary = coff.normalized_coff(output / 'bridge.obj')
    require(primary == coff.normalized_coff(paired), 'Complete nondebug production bridge COFF differs')
    libraries = [SDK / 'kernel32.lib', SDK / 'synchronization.lib']
    dll, rsp = output / 'native2-fixture.dll', output / 'link.rsp'
    response = '\n'.join(['/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
        '/INCREMENTAL:NO', '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/OUT:"' + str(dll) + '"',
        *['/EXPORT:' + n for n in plan['exports']], *['/EXPORT:' + n + ',DATA' for n in plan['data_exports']],
        *['"' + str(p) + '"' for p in objects + libraries]]) + '\n'
    save(rsp, response)
    command = [str(TOOLS / 'link.exe'), '@' + str(rsp)]
    commands.append(command)
    with (output / 'link.log').open('xb') as log:
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)
    require(result.returncode == 0, 'Native2 fixture link failed')
    result = dict(verified=True, assembled=True, linked=True, executed=False,
        objects=[artifact(p) for p in objects], DLL=artifact(dll), response=artifact(rsp),
        paired_bridge=[artifact(output / 'bridge.obj'), artifact(paired)],
        all_nondebug_bridge_COFF_equal=True, commands=commands,
        tools=[artifact(TOOLS / 'ml64.exe'), artifact(TOOLS / 'link.exe'), *[artifact(p) for p in libraries]],
        real_Class_definition=False, production_registration=False)
    save(output / 'build.json', result)
    return result


def function(image, name, result, *arguments):
    fn = getattr(image, name)
    fn.restype, fn.argtypes = result, list(arguments)
    return fn


def execute(output, model, plan, machine):
    """Actual native operations; the only strict definition body is a fixture."""
    require(C.sizeof(Context) == 32 and C.sizeof(NativeJob) == 128 and C.sizeof(ImageJob) == 64,
        'Exact actual native ABI structures')
    image = C.WinDLL(machine['DLL']['path'])
    call = function(image, 'boom_class_define_buffer', Q, P, P, P, U)
    drain = function(image, 'boom_class_define_buffer_drain', U, P)
    heap = function(image, 'boom_heap_create', P, Q)(8 << 20)
    require(heap, 'Actual ASM heap creation')
    heap_cell = Q.in_dll(image, 'boom_heap_ptr'); heap_cell.value = heap
    pool = C.addressof((U * 32).in_dll(image, 'boom_class_define_buffer_pool'))
    roots = (Q * 512).in_dll(image, 'boom_class_define_buffer_roots')
    slots = (Q * 1024).in_dll(image, 'boom_class_define_buffer_slots')
    jmap = (Q * 10).in_dll(image, 'boom_provider_jimage_native_map_pool')
    uown = (Q * 4).in_dll(image, 'boom_provider_owned_unsafe_pool')
    calls = Q.in_dll(image, 'fixture_strict_calls')
    fail_release = U.in_dll(image, 'fixture_release_failures')
    runtime = C.addressof((Q * 6).in_dll(image, 'boom_runtime_type_map'))
    ctx = Context()
    require(function(image, 'boom_runtime_index_prepare', U, P, P)(runtime, C.byref(ctx)) == 0 and ctx.kind == 0,
        'Actual indexed RTYP preparation')
    allocate = function(image, 'boom_object_new', P, P, P, P)
    contains = function(image, 'boom_heap_contains', U, P, P)
    collect = function(image, 'boom_heap_collect_spans', Q, P, P, Q)
    layouts = [C.addressof((Q * 3).in_dll(image, 'fixture_layout' + str(i))) for i in range(2)]
    other_layout = C.addressof((Q * 3).in_dll(image, 'fixture_other_layout'))
    def obj(layout=other_layout):
        c = Context()
        pointer = allocate(heap, layout, C.byref(c))
        require(pointer and c.kind == 0, 'Actual normal ASM object allocation')
        return int(pointer)
    result_token = obj()
    token_root = (Q * 1)(result_token)
    spans = (Q * 4)(C.addressof(roots), 512, C.addressof(token_root), 1)
    def gc():
        value = collect(heap, spans, 2)
        require(value != 0xffffffffffffffff, 'Actual physical root-span collection')
        return int(value)
    native_owner = (Q * 16)()
    require(function(image, 'boom_native_memory_init', U, P, Q, U, Q)(native_owner, 128, 8, 65536) == 0,
        'Actual NativeOwner128 initialization')
    native_service = function(image, 'boom_native_memory_service', U, P)
    def memory(op, **kwargs):
        job = NativeJob(owner=C.addressof(native_owner), op=op, **kwargs)
        status = native_service(C.byref(job))
        require(status == job.status, 'Actual NativeOwner job/status')
        return job
    allocation = memory(0, bytes=128)
    require(allocation.status == 0 and allocation.result and allocation.generation, 'Real native allocation')
    address = allocation.result
    payload = bytes((i * 37 + 9) & 255 for i in range(128))
    for i, byte in enumerate(payload):
        require(memory(4, address=address + i, bytes=1, value=byte, width=1).status == 0, 'Real owned write setup')
    # Source-bound bindings are native fixture setup only, not Java VM startup.
    uown[1] = C.addressof(native_owner)
    U.from_address(C.addressof(uown) + 16).value = 1
    image_owner = (Q * 16)()
    require(function(image, 'boom_jimage_owner_init', U, P, U, U)(image_owner, 128, 2) == 0,
        'Actual JIMAGE owner initialization')
    image_file = output / 'readonly-fixture.jimage'
    image_bytes = struct.pack('<7I', 0xcafedada, 0x10000, 0, 0, 0, 0, 1) + bytes(range(256))
    save(image_file, image_bytes)
    key = C.create_string_buffer(str(image_file).encode('utf-16-le'))
    opened = ImageJob(owner=C.addressof(image_owner), path=C.addressof(key), units=len(str(image_file)))
    require(function(image, 'boom_jimage_owner_open', U, P)(C.byref(opened)) == opened.status == 0,
        'Actual read-only image mapping and retained lease')
    require(opened.token and opened.view and opened.length == len(image_bytes), 'Real complete JIMAGE view')
    jmap[1] = C.addressof(image_owner)
    U.from_address(C.addressof(jmap) + 24).value = 1
    expectations, callback_errors, observations = {}, [], []
    @C.WINFUNCTYPE(Q, P, P, P, U)
    def strict(context, arguments, strict_pool, operation):
        try:
            c = Context.from_address(context)
            argv = list((Q * 7).from_address(arguments))
            expected = expectations
            require(operation == 0 and c.kind == 0 and c.pending == 0, 'Fixture raw strict ABI/context')
            require(argv[0:2] == expected['argv'][0:2] and argv[3] == 0
                and argv[4:] == expected['argv'][4:], 'Original loader/name/len/PD/sourceLocation preserved')
            array = argv[2]
            require(array == roots[5] and contains(heap, array) == 1
                and Q.from_address(array - 8).value == 264 and U.from_address(array - 20).value == 0
                and Q.from_address(array - 16).value == len(expected['bytes']), 'Genuine rooted normal byte[]')
            require(C.string_at(array, len(expected['bytes'])) == expected['bytes'], 'Exact bounded copied payload')
            require(list(roots[:5]) == [expected['argv'][i] for i in (0, 1, 2, 5, 6)], 'All five original oop arguments rooted')
            # Native read lease must already be dropped before Java can run.
            require(Q.from_address(C.addressof(native_owner) + 40).value == 0, 'No NativeOwner lease across strict callback')
            if expected.get('active_drain'):
                saved = bytes(roots)
                require(drain(pool) == 2 and bytes(roots) == saved, 'Drain cannot erase an active Java call')
            freed = gc()
            require(all(contains(heap, p) for p in roots[:6] if p), 'Physical Native2 roots survive actual collection')
            if expected.get('strict_failure'):
                c.kind, c.pending = 16, result_token
                return 0
            expected['callback_collection_freed'] = freed
            return result_token
        except BaseException as error:
            callback_errors.append(repr(error))
            c = Context.from_address(context)
            if c.kind == 0 and c.pending == 0:
                c.kind = 7
            return 0
    Q.in_dll(image, 'fixture_strict_hook').value = C.cast(strict, P).value
    def args_for(source=address, capacity=128, position=13, limit=81, off=11, length=23, direct=0, wrong=False):
        buffer = obj(other_layout if wrong else layouts[direct])
        if not wrong:
            offsets = model['direct_rows'][direct]['offsets']
            Q.from_address(buffer + offsets['address']).value = source
            for name, value in [('capacity', capacity), ('position', position), ('limit', limit)]:
                S.from_address(buffer + offsets[name]).value = value
        return (Q * 7)(obj(), obj(), buffer, off & 0xffffffffffffffff, length & 0xffffffffffffffff, obj(), obj())
    def case(name, argv, *, kind=0, copied=None, strict_failure=False, pending_cleanup=False, active_drain=False, operation=0):
        nonlocal expectations
        calls.value = 0
        expectations = dict(argv=list(argv), bytes=copied or b'', strict_failure=strict_failure, active_drain=active_drain)
        c = Context(0, 0x12345678, 0x89abcdef, 17, 0, 0x123456789abcdef0)
        result = call(C.byref(c), argv, pool, operation)
        require(not callback_errors, 'Fixture callback: ' + repr(callback_errors))
        require(c.kind == kind and (c.pc, c.uid, c.depth, c.opaque) ==
            (0x12345678, 0x89abcdef, 17, 0x123456789abcdef0), 'Context kind/metadata: ' + name)
        expected_calls = int(copied is not None)
        require(calls.value == expected_calls, 'Strict callback count: ' + name)
        require(result == (result_token if kind == 0 else 0), 'Only fixture token returned: ' + name)
        require(c.pending == (result_token if strict_failure else 0), 'Pending preserved: ' + name)
        if not pending_cleanup:
            require(not any(roots) and not any(slots), 'Complete roots/slots cleanup: ' + name)
            require(drain(pool) == 0, 'Clean real drain: ' + name)
        observations.append(dict(case=name, passed=True, kind=c.kind, strict_callback_calls=int(calls.value),
            fixture_token_returned=bool(result), real_Class_defined=False, retained_cleanup=pending_cleanup))
    # Preserve prior Context before dereferencing deliberately invalid pool/argv.
    for kind, pending in [(16, 0), (0, result_token), (20, result_token)]:
        c = Context(kind, 0x11223344, 0xaabbccdd, 83, pending, 0x123456789abcdef0)
        before, old_calls = bytes(c), calls.value
        require(call(C.byref(c), 1, 1, 0xffffffff) == 0 and bytes(c) == before and calls.value == old_calls,
            'All original Context32 bytes preserved before any other input access')
        observations.append(dict(case='prior_Context_' + str(kind) + '_' + str(bool(pending)), passed=True,
            full_32_bytes_preserved=True, real_Class_defined=False))
    case('owned_Direct_offset_not_added_to_position', args_for(), copied=payload[11:34], active_drain=True)
    case('owned_DirectR', args_for(direct=1, off=7, length=19), copied=payload[7:26])
    null_buffer = args_for(); null_buffer[2] = 0
    case('null_ByteBuffer', null_buffer, kind=4)
    case('unsupported_operation', args_for(), kind=7, operation=1)
    image_address = opened.view + 28
    case('JIMAGE_real_retained_read_lease', args_for(source=image_address, capacity=256, limit=200, off=17, length=29),
        copied=bytes(range(256))[17:46])
    for name, changes in [('negative_off', dict(off=-1)), ('negative_len', dict(length=-1)),
        ('off_past_capacity', dict(off=129, length=0)), ('len_past_capacity', dict(off=120, length=9)),
        ('position_past_limit', dict(position=82)), ('limit_past_capacity', dict(limit=129)),
        ('negative_capacity', dict(capacity=-1)), ('address_plus_off_wrap', dict(source=2**64 - 2, off=4, length=1)),
        ('end_wrap', dict(source=2**64 - 2, off=0, length=2))]:
        case(name, args_for(**changes), kind=5)
    case('wrong_concrete_TYPE', args_for(wrong=True), kind=20)
    unknown = C.create_string_buffer(128)
    case('unknown_unowned_readable_host_memory', args_for(source=C.addressof(unknown)), kind=20)
    case('partial_owned_range', args_for(source=address + 120, off=0, length=16), kind=20)
    U.from_address(C.addressof(jmap) + 24).value = 0
    U.from_address(C.addressof(uown) + 16).value = 0
    case('no_bound_owner', args_for(), kind=20)
    U.from_address(C.addressof(jmap) + 24).value = 1
    U.from_address(C.addressof(uown) + 16).value = 1
    writer = memory(8, address=address, bytes=128, flags=2)
    require(writer.status == 0 and writer.token and writer.generation, 'Actual exclusive writer lease')
    case('actual_read_busy_while_writer_leased', args_for(), kind=20)
    require(memory(9, token=writer.token).status == 0, 'Release actual writer lease')
    case('strict_callback_pending_failure', args_for(), kind=16, copied=payload[11:34], strict_failure=True)
    fail_release.value = 2
    case('release_failure_keeps_real_token_and_roots', args_for(), kind=20, pending_cleanup=True)
    require(Q.from_address(C.addressof(native_owner) + 40).value == 1 and slots[12] != 0
        and U.from_address(C.addressof(slots)).value == 2 and any(roots), 'Persistent real lease token and cleanup phase')
    saved_roots = bytes(roots)
    gc()
    require(drain(pool) == 2 and bytes(roots) == saved_roots and slots[12] != 0,
        'Failed drain must preserve exact roots and real token')
    require(drain(pool) == 0 and not any(roots) and not any(slots)
        and Q.from_address(C.addressof(native_owner) + 40).value == 0, 'Successful drain releases real lease then clears all roots')
    observations.append(dict(case='drain_failed_then_real_release', passed=True, retained_until_real_release=True,
        physical_roots_survived_collection=True, real_Class_defined=False))
    release = ImageJob(owner=C.addressof(image_owner), token=opened.token)
    require(function(image, 'boom_jimage_owner_release', U, P)(C.byref(release)) == release.status == 0,
        'Release actual image view lease')
    case('JIMAGE_without_lease_is_rejected', args_for(source=image_address, capacity=256, limit=200, off=17, length=29), kind=20)
    require(function(image, 'boom_jimage_owner_close', U, P)(image_owner) == 0, 'Actual JIMAGE close after users')
    require(U.from_address(C.addressof(image_owner) + 24).value == 2
        and all(Q.from_address(C.addressof(image_owner) + at).value == 0 for at in (32, 48, 56, 64, 72, 80)),
        'Actual closed JIMAGE owner retains no mappings, handles, entries or leases')
    require(memory(2, address=address).status == 0, 'Actual native allocation free after all leases')
    require(function(image, 'boom_native_memory_close', U, P)(native_owner) == 0, 'Actual NativeOwner close after users')
    require(U.from_address(C.addressof(native_owner) + 24).value == 3
        and all(Q.from_address(C.addressof(native_owner) + at).value == 0 for at in (32, 40, 48, 64, 72, 80)),
        'Actual closed NativeOwner retains no allocations, metadata or leases')
    require(drain(pool) == 0 and not any(roots) and not any(slots), 'Final roots/leases clear')
    function(image, 'boom_heap_destroy', None, P)(heap)
    result = dict(verified=True, executed=True, cases=observations, case_count=len(observations),
        actual_normal_ASM_heap_and_primitive_byte_arrays=True, actual_runtime_Row40_and_index=True,
        actual_readonly_JIMAGE_owner_mapping_and_lease=True, actual_NativeOwner128_read_and_writer_leases=True,
        actual_physical_root_span_collection=True, failed_release_token_kept_and_drained=True,
        strict_native1_is_explicit_fixture_callback=True, returned_oop_is_ordinary_fixture_token=True,
        original_Java_Buffer_constructors_executed=False, original_Java_Code_executed=False,
        standard_native_Frame_Trace_envelope_executed=False,
        real_Class_definition=False, production_VM_acceptance=False, current_graph_modified=False, game_started=False)
    save(output / 'execution.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--action', choices=('source', 'build', 'run'), default='source')
    parser.add_argument('--source-model', type=Path, default=DEFAULT_MODEL)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    _, model, plan, plan_ref = source(output, args.source_model)
    machine = build(output, plan) if args.action in ('build', 'run') else None
    execution = execute(output, model, plan, machine) if args.action == 'run' else None
    require(all(artifact(r['path']) == r for r in plan['inputs']), 'Fixture inputs changed')
    proof = dict(verified=True, Source_only=args.action == 'source', action=args.action,
        source_plan=plan_ref, build=artifact(output / 'build.json') if machine else None,
        execution=artifact(output / 'execution.json') if execution else None,
        inputs_before_after_equal=True, real_Class_definition=False, production_registration=False, game_started=False)
    ref = save(output / 'verification.json', proof)
    print(json.dumps(dict(verified=True,proof=ref,action=args.action,
        executed=bool(execution),real_Class_definition=False),indent=2))


if __name__ == '__main__':
    main()
