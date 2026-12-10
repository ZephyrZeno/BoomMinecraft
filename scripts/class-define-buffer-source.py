"""Original ClassLoader.defineClass2: qualified direct memory -> rooted byte[].

This module projects Source only. It never installs roots, admits a memory
address, publishes a Class, or invokes a native/Java implementation. The raw
bridge calls the existing strict defineClass1 service after copying; the
original ByteBuffer Java pre/post protocol therefore runs exactly once.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import types
import zipfile

ROOT = Path(__file__).resolve().parents[1]
POOL = 'boom_class_define_buffer_pool'
SERVICE = 'boom_class_define_buffer'
ROOTS = 'boom_class_define_buffer_roots'
SLOTS = 'boom_class_define_buffer_slots'
DRAIN = 'boom_class_define_buffer_drain'
KERNEL = ROOT / 'native/providers/class_define_buffer.asm.inc'
DESCRIPTOR = '(Ljava/lang/ClassLoader;Ljava/lang/String;Ljava/nio/ByteBuffer;IILjava/security/ProtectionDomain;Ljava/lang/String;)Ljava/lang/Class;'
WRAPPER = '(Ljava/lang/String;Ljava/nio/ByteBuffer;Ljava/security/ProtectionDomain;)Ljava/lang/Class;'
BUFFER = 'java/nio/Buffer'
DIRECT = ('java/nio/DirectByteBuffer', 'java/nio/DirectByteBufferR')
PARENTS = {DIRECT[1]: DIRECT[0], DIRECT[0]: 'java/nio/MappedByteBuffer',
    'java/nio/MappedByteBuffer': 'java/nio/ByteBuffer', 'java/nio/ByteBuffer': BUFFER}
FIELD_SPECS = (('address', 'J', 8, 6), ('capacity', 'I', 4, 5),
    ('position', 'I', 4, 5), ('limit', 'I', 4, 5))
DEFAULT_SYMBOLS = dict(pool=POOL, heap_cell='boom_heap_ptr', runtime='boom_runtime_type_map',
    strict='boom_class_define_builtin_pool', rows='boom_class_define_buffer_rows',
    JMAP='boom_provider_jimage_native_map_pool', UOWN='boom_provider_owned_unsafe_pool',
    roots=ROOTS, slots=SLOTS, root_span='boom_class_define_buffer_root_span')


def require(value, message):
    if not value:
        raise ValueError(message)


def module(name):
    spec = importlib.util.spec_from_file_location('define_buffer_' + name.replace('-', '_'),
        ROOT / 'scripts' / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


B = module('class-define-builtin-source')
I = module('verify-translation-ir')


def project(class_row, original_Class, original_methods):
    origin = class_row['origin']
    require(class_row['name'] == 'java/lang/ClassLoader' and origin['loader'] == 'bootstrap'
        and origin['source_id'] == 'jdk:java.base' and not origin.get('generated'),
        'Original bootstrap java.base ClassLoader required')
    digest = hashlib.sha256(original_Class).hexdigest()
    require(digest == origin['sha256'] and original_Class[6:8] == b'\x00A',
        'Whole original Java21 ClassLoader bytes differ')
    name, methods = original_methods(original_Class)
    require(name == class_row['name'] and len(methods) == len(class_row['method_ids'])
        and len(set(class_row['method_ids'])) == len(methods), 'Complete original ClassLoader inventory')
    matches = [(uid, m) for uid, m in zip(class_row['method_ids'], methods)
        if (m['name'], m['descriptor']) == ('defineClass2', DESCRIPTOR)]
    require(len(matches) == 1, 'Unique original defineClass2 declaration')
    uid, native = matches[0]
    require(native['access'] == 0x108 and native['code'] is None,
        'Original static native defineClass2 must have no Code')
    return validate_native(dict(method=uid, class_id=class_row['id'], owner=name,
        name=native['name'], descriptor=native['descriptor'], access=native['access'],
        class_sha256=digest, code_sha256=None, operation=0, argv_slots=7))


def validate_native(native):
    require((native['owner'], native['name'], native['descriptor'], native['access'],
        native['code_sha256'], native['operation'], native['argv_slots']) ==
        ('java/lang/ClassLoader', 'defineClass2', DESCRIPTOR, 0x108, None, 0, 7),
        'Exact original seven-slot static defineClass2 contract')
    require(all(type(native[k]) is int and 0 <= native[k] < 2**32 for k in ('method', 'class_id'))
        and isinstance(native['class_sha256'], str)
        and re.fullmatch('[0-9a-f]{64}', native['class_sha256']), 'Source IDs and whole Class digest')
    return native


def assembly(native, native_adapter):
    """Private function globals retain the complete existing Frame inverse."""
    validate_native(native)
    globals_ = dict(B.assembly.__globals__, validate_native=validate_native, POOL=POOL, SERVICE=SERVICE)
    private = types.FunctionType(B.assembly.__code__, globals_, B.assembly.__name__,
        B.assembly.__defaults__, B.assembly.__closure__)
    private.__kwdefaults__ = B.assembly.__kwdefaults__
    text, proof = private(native, native_adapter)
    require('boom_class_define_builtin' not in text and 'boom_m41573' not in text,
        'Native envelope dispatches only to the direct-buffer bridge')
    return text, dict(proof, isolated_function_globals=True,
        original_Java_ByteBuffer_pre_post_unchanged=True)


def direct_rows(*, classes, originals, layouts, ufmp, field_maps, runtime_types):
    """Join exact original declarations, UFMP, FMAP, packed layouts and TYPE.

    All arguments are decoded Source values; originals maps CID to whole raw
    bytes. The accepted concrete domain is explicitly the two original direct
    ByteBuffer classes. A subclass or a same-sized layout is not an admission.
    """
    classes, layouts = list(classes), list(layouts)
    required = set(PARENTS) | {BUFFER}
    byname = {(c['origin']['loader'], c['name']): c for c in classes}
    require(len(byname) == len(classes), 'Distinct original Class identities')
    require(all(('bootstrap', name) in byname for name in required),
        'Complete original direct-buffer superclass chain')
    wanted = {name: byname['bootstrap', name] for name in required}
    raw = {}
    for name, cls in wanted.items():
        origin = cls['origin']
        blob = originals[cls['id']]
        require(origin['source_id'] == 'jdk:java.base' and not origin.get('generated') and blob[6:8] == b'\x00A'
            and hashlib.sha256(blob).hexdigest() == origin['sha256'], 'Exact original java.base buffer Class')
        parsed = I.Source(blob)
        require(parsed.name == name and parsed.access == cls['access']
            and len(parsed.methods) == len(cls['method_ids'])
            and [{k: f[k] for k in ('name', 'descriptor', 'access')} for f in parsed.fields] == cls['fields'],
            'Whole original buffer Class inventory')
        require(name not in PARENTS or parsed.parent == cls['superclass'] == PARENTS[name],
            'Original direct-buffer inheritance chain')
        raw[name] = parsed
    layout_by_id = {r['class_id']: r for r in layouts}
    require(len(layout_by_id) == len(layouts), 'Distinct packed layout identities')
    fields = {(r['class_id'], r['field_index']): r for r in ufmp}
    require(len(fields) == len(ufmp), 'Distinct original UFMP slots')
    maps = {r['id']: r for r in field_maps}
    require(len(maps) == len(field_maps), 'Distinct original field maps')
    runtime_types = list(runtime_types)
    types_ = {r['id']: r for r in runtime_types}
    require(len(types_) == len(runtime_types), 'Distinct original TYPE identities')
    for name, cls in wanted.items():
        type_ = types_[cls['id']]
        require(type_['kind'] == 1 and type_['defining_loader'] == 'bootstrap'
            and type_['name'] == name and type_['source_sha256'] == cls['origin']['sha256'],
            'Whole original buffer chain TYPE identity')
        if name in PARENTS:
            require(type_['parent_component'] == wanted[PARENTS[name]]['id'],
                'Original direct-buffer TYPE superclass join')
    buffer = wanted[BUFFER]
    declared = {}
    for name, descriptor, width, kind in FIELD_SPECS:
        slots = [i for i, f in enumerate(buffer['fields']) if (f['name'], f['descriptor']) == (name, descriptor)]
        require(len(slots) == 1, 'Unique original Buffer field: ' + name)
        slot = slots[0]
        source = fields[buffer['id'], slot]
        original = buffer['fields'][slot]
        require(all(source[k] == original[k] for k in ('name', 'descriptor', 'access'))
            and not (original['access'] & 8) and source['class_sha256'] == buffer['origin']['sha256']
            and source['reference'] is False and source['storage_bytes'] == width and source['kind'] == kind,
            'Original Buffer field and UFMP declaration identity: ' + name)
        mapping = maps[source['address_map']]
        require((mapping['declaring_class'], mapping['declaring_field'], mapping['storage_bytes'], mapping['reference'])
            == (buffer['id'], slot, width, False), 'Actual inherited Buffer field map: ' + name)
        declared[name] = (slot, source, mapping)
    records = []
    for name in DIRECT:
        cls = wanted[name]
        type_ = types_[cls['id']]
        require(type_['kind'] == 1 and type_['defining_loader'] == 'bootstrap'
            and type_['name'] == name and type_['source_sha256'] == cls['origin']['sha256']
            and buffer['id'] in type_['ancestors'], 'Original concrete direct-buffer TYPE identity')
        methods = [(uid, m) for uid, m in zip(cls['method_ids'], raw[name].methods)
            if (m['name'], m['descriptor']) == ('isDirect', '()Z')]
        require(len(methods) == 1, 'Concrete original isDirect declaration')
        uid, method = methods[0]
        code = raw[name].code(method)
        require(method['access'] == 1 and code is not None and code['bytes'] == b'\x04\xac',
            'Whole original isDirect Code returns true')
        layout = layout_by_id[cls['id']]
        require(layout['diagnostic'] is None and layout['candidate'] is not None
            and layout['source_sha256'] == cls['origin']['sha256'], 'Source-qualified normal direct-buffer layout')
        candidate = layout['candidate']
        payload, refs = candidate['payload_bytes'], candidate['reference_prefix']
        require(type(payload) is int and type(refs) is int and 0 <= refs * 8 <= payload < 2**31,
            'Finite normal payload and reference prefix')
        offsets, joins = {}, {}
        for field, descriptor, width, kind in FIELD_SPECS:
            slot, source, mapping = declared[field]
            entries = [f for f in candidate['fields'] if (f['member']['owner'], f['member']['index']) == (buffer['id'], slot)]
            actual = [r for r in mapping['rows'] if r['receiver_class'] == cls['id']]
            require(len(entries) == len(actual) == 1, 'Exact inherited packed field and receiver: ' + field)
            entry = entries[0]
            offset = entry['offset']
            require((entry['member']['name'], entry['member']['descriptor'], entry['storage_bytes'], entry['reference'])
                == (field, descriptor, width, False) and type(offset) is int and offset % width == 0
                and refs * 8 <= offset and offset + width <= payload and actual[0]['offset'] == offset,
                'Packed layout / UFMP / FMAP offset join: ' + field)
            offsets[field] = offset
            joins[field] = dict(field_id=source['id'], declaring_class=buffer['id'], declaring_slot=slot,
                address_map=source['address_map'], offset=offset, storage_bytes=width, kind=kind,
                class_sha256=buffer['origin']['sha256'])
        spans = sorted((offsets[f], offsets[f] + w) for f, _, w, _ in FIELD_SPECS)
        require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), 'Distinct complete scalar field ranges')
        records.append(dict(class_id=cls['id'], name=name, class_sha256=cls['origin']['sha256'],
            defining_loader=0, payload_bytes=payload, reference_prefix=refs, offsets=offsets,
            original_isDirect=dict(method=uid, code_hex=code['bytes'].hex(),
                code_sha256=hashlib.sha256(code['bytes']).hexdigest()), field_joins=joins))
    return sorted(records, key=lambda r: r['class_id'])


def original_protocol(class_row, blob):
    """Keep complete original wrapper Code and its actual CP calls."""
    raw = I.Source(blob)
    matches = [(uid, m) for uid, m in zip(class_row['method_ids'], raw.methods)
        if (m['name'], m['descriptor']) == ('defineClass', WRAPPER)]
    require(len(matches) == 1, 'Unique original ByteBuffer defineClass wrapper')
    uid, method = matches[0]
    code = raw.code(method)
    require(code is not None and method['access'] == 0x14, 'Original protected final ByteBuffer wrapper')
    calls = [dict(pc=ins['pc'], opcode=ins['opcode'], **raw.member(ins['operand']['Constant']))
        for ins in I.stream(code['bytes']) if ins['opcode'] in (0xb6, 0xb7, 0xb8, 0xb9)]
    names = [r['name'] for r in calls]
    require(names.count('defineClass2') == names.count('preDefineClass') == names.count('postDefineClass') == 1
        and names.index('preDefineClass') < names.index('defineClass2') < names.index('postDefineClass')
        and names[0:2] == ['remaining', 'isDirect'], 'Original direct branch and single pre/native/post order')
    native = next(r for r in calls if r['name'] == 'defineClass2')
    require(native['owner'] == class_row['name'] and native['descriptor'] == DESCRIPTOR
        and native['opcode'] == 0xb8, 'Actual original static defineClass2 CP target')
    return dict(method=uid, class_id=class_row['id'], class_sha256=class_row['origin']['sha256'],
        code_hex=code['bytes'].hex(), code_sha256=hashlib.sha256(code['bytes']).hexdigest(), calls=calls,
        original_direct_branch=True, original_pre_post_exactly_once=True)


def checked_slice(address, capacity, position, limit, offset, length):
    """Build-time integer oracle for the bridge's explicit native bounds.

    This does not admit the resulting address: a real lease is still mandatory.
    Native int arguments are decoded signed low DWORDs before these checks.
    """
    require(all(type(x) is int for x in (address, capacity, position, limit, offset, length)),
        'Integer direct-buffer range')
    require(0 <= capacity <= 0x7fffffff and 0 <= position <= limit <= capacity,
        'Actual Buffer capacity/position/limit')
    require(0 <= offset <= capacity and 0 <= length <= capacity - offset,
        'Explicit nonnegative off/len within capacity')
    require(0 < address < 2**64 and address + offset < 2**64
        and address + offset + length < 2**64, 'Complete address interval without wrap')
    return dict(address=address + offset, length=length, memory_admitted=False)


def index(summary, classes, S):
    """Small original Source intake; S supplies checked/artifact/original_class."""
    classes = list(classes)
    names = set(PARENTS) | {BUFFER, 'java/lang/ClassLoader'}
    wanted = [c for c in classes if c['origin']['loader'] == 'bootstrap' and c['name'] in names]
    require(len(wanted) == len(names), 'Complete finite original buffer/native inventory')
    originals = {c['id']: S.original_class(summary, c) for c in wanted}
    wanted_ids = set(originals)
    with S.checked(summary['layouts']).open(encoding='utf-8') as stream:
        layouts = [r for line in stream if (r := json.loads(line))['class_id'] in wanted_ids]
    with zipfile.ZipFile(S.checked(summary['unsafe_fields']['index'])) as z:
        ufmp = [r for line in z.open('fields.jsonl') if (r := json.loads(line))['class_id'] in wanted_ids]
    with zipfile.ZipFile(S.checked(summary['runtime_metadata']['index'])) as z:
        maps = [r for line in z.open('fields.jsonl') if (r := json.loads(line))['declaring_class'] in wanted_ids]
        runtime = [r for line in z.open('types.jsonl') if (r := json.loads(line))['id'] in wanted_ids or r['name'] in ('B', '[B')]
    direct = direct_rows(classes=wanted, originals=originals, layouts=layouts, ufmp=ufmp,
        field_maps=maps, runtime_types=runtime)
    cls, = [c for c in wanted if c['name'] == 'java/lang/ClassLoader']
    F = module('verify-batch-frames')
    native = project(cls, originals[cls['id']], F.original_methods)
    bytes_, = [r for r in runtime if r['name'] == '[B']
    component, = [r for r in runtime if r['name'] == 'B']
    require(bytes_['kind'] == 3 and component['kind'] == 0 and component['marker_flags'] == 1
        and bytes_['parent_component'] == component['id'], 'Original primitive byte[] Source identity')
    arrays = (ROOT / 'native/runtime/arrays.asm').read_text(encoding='utf-8')
    require('array_shifts BYTE 0,0,0,0,0,1,2,3,0,1,2,3,3' in arrays
        and 'lea r9, [r12+256]' in arrays, 'Actual array allocation kind/width Source ABI')
    kernels = [KERNEL, ROOT / 'native/providers/native_memory_borrowed_span.asm.inc',
        ROOT / 'native/kernels/native_memory_owner64.asm.inc', ROOT / 'native/kernels/jimage_unsafe_copy64.asm.inc',
        ROOT / 'native/providers/jimage_native_map.asm.inc', ROOT / 'native/providers/unsafe_owned_memory.asm.inc',
        ROOT / 'native/runtime/arrays.asm', ROOT / 'native/runtime/heap.asm', ROOT / 'native/providers/class_define_builtin.asm.inc']
    return _sealed(dict(schema='boom-class-define-buffer-Source-v1', native=native, direct_rows=direct,
        original_protocol=original_protocol(cls, originals[cls['id']]), byte_array=dict(type_id=bytes_['id'],
            component_id=component['id'], allocation_kind=8, heap_tag=264, reference_prefix=0, payload_offset=0),
        slot_count=64, slot_bytes=128, roots_per_slot=8, root_cells=512,
        native_root_spans=[dict(symbol=ROOTS, count=512, width=8)],
        owned_memory_sources=['live_leased_JIMAGE_RO_shared_lock_through_copy',
            'native_memory_Owner128_current_allocation_read_Span64_lease'],
        cleanup=dict(service=DRAIN, phase='after_all_Java_users_before_either_owner_close',
            failed_release='persistent_Span64_token_and_rooted_arguments_retained_until_real_release'),
        source_inputs=[summary['layouts'], summary['unsafe_fields']['index'], summary['runtime_metadata']['index']],
        source_kernels={str(p.relative_to(ROOT)): S.artifact(p) for p in kernels},
        original_arguments_preserved=['loader', 'name', 'protection_domain', 'source_location'],
        byte_copy_native1_offset=0, strict_service='boom_class_define_builtin',
        original_Java_pre_post_unchanged=True, automatic_GC=False, concurrent_GC=False,
        root_span_installed=False, memory_admitted=False, Source_only=True,
        assembled=False, linked=False, executed=False))


def _sealed(model):
    """Detect changed decoded Source records; this is not runtime admission."""
    require('source_qualification_sha256' not in model, 'Source model sealed only once')
    return dict(model, source_qualification_sha256=_model_digest(model))


def _model_digest(model):
    value = {k: v for k, v in model.items() if k != 'source_qualification_sha256'}
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
        ensure_ascii=True).encode('utf-8')).hexdigest()


def validate_model(model):
    require(model['source_qualification_sha256'] == _model_digest(model),
        'Changed qualified Source model; repeat original input qualification')
    require(model['schema'] == 'boom-class-define-buffer-Source-v1' and model['Source_only'] is True
        and model['root_span_installed'] is False and model['memory_admitted'] is False,
        'Uninstalled Source-only direct-buffer projection')
    require(all(model[k] is False for k in ('assembled', 'linked', 'executed', 'automatic_GC', 'concurrent_GC')),
        'No machine execution or concurrent/automatic GC admitted by Source')
    validate_native(model['native'])
    require((model['slot_count'], model['slot_bytes'], model['roots_per_slot'], model['root_cells']) == (64, 128, 8, 512)
        and model['native_root_spans'] == [dict(symbol=ROOTS, count=512, width=8)]
        and model['strict_service'] == 'boom_class_define_builtin'
        and model['byte_copy_native1_offset'] == 0, 'Exact persistent slots, physical root span and strict transaction')
    require(model['byte_array']['allocation_kind'] == 8 and model['byte_array']['heap_tag'] == 264
        and model['byte_array']['reference_prefix'] == model['byte_array']['payload_offset'] == 0,
        'Normal byte[] allocation ABI')
    rows = model['direct_rows']
    require(len(rows) == 2 and {r['name'] for r in rows} == set(DIRECT)
        and [r['class_id'] for r in rows] == sorted({r['class_id'] for r in rows}),
        'Both distinct original concrete direct classes in CID order')
    for row in rows:
        require(row['defining_loader'] == 0 and re.fullmatch('[0-9a-f]{64}', row['class_sha256'])
            and row['original_isDirect']['code_hex'] == '04ac'
            and row['original_isDirect']['code_sha256'] == hashlib.sha256(b'\x04\xac').hexdigest(),
            'Original concrete direct Class/isDirect evidence')
        payload, refs = row['payload_bytes'], row['reference_prefix']
        spans = []
        for field, _, width, kind in FIELD_SPECS:
            offset = row['offsets'][field]
            join = row['field_joins'][field]
            require(type(offset) is int and offset % width == 0 and refs * 8 <= offset
                and offset + width <= payload < 2**31
                and join['offset'] == offset and join['storage_bytes'] == width and join['kind'] == kind,
                'Source-bound complete scalar offset range')
            spans.append((offset, offset + width))
        spans.sort()
        require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), 'Nonoverlapping original scalar fields')
    return model


def data_assembly(model, symbols=None):
    validate_model(model)
    symbols = dict(DEFAULT_SYMBOLS if symbols is None else symbols)
    require(set(symbols) == set(DEFAULT_SYMBOLS) and len(set(symbols.values())) == len(symbols)
        and all(re.fullmatch('[A-Za-z_][A-Za-z_0-9]*', v) for v in symbols.values()), 'Distinct explicit native Source symbols')
    require(all(symbols[k] == DEFAULT_SYMBOLS[k] for k in ('pool', 'rows', 'roots', 'slots', 'root_span')),
        'Canonical envelope pool and physical root/span exports cannot be renamed')
    external = {symbols[k] for k in ('heap_cell', 'runtime', 'strict', 'JMAP', 'UOWN')}
    text = 'OPTION CASEMAP:NONE\n' + ''.join('EXTERN ' + n + ':BYTE\n' for n in sorted(external))
    text += f".data\nALIGN 16\nPUBLIC {symbols['roots']}\n{symbols['roots']} QWORD 512 DUP(0)\n"
    text += f"ALIGN 16\nPUBLIC {symbols['slots']}\n{symbols['slots']} BYTE 8192 DUP(0)\n.const\nALIGN 8\n"
    text += f"PUBLIC {symbols['root_span']}\n{symbols['root_span']} QWORD OFFSET {symbols['roots']},512\n"
    text += f"ALIGN 8\nPUBLIC {symbols['rows']}\n{symbols['rows']} LABEL BYTE\n"
    for row in model['direct_rows']:
        values = [row['class_id'], row['payload_bytes'], row['reference_prefix']]
        values += [row['offsets'][field] for field, _, _, _ in FIELD_SPECS] + [0]
        text += ' DWORD ' + ','.join(map(str, values)) + '\n'
    text += f"ALIGN 8\nPUBLIC {symbols['pool']}\n{symbols['pool']} DWORD 046425544h,1,128,{len(model['direct_rows'])}\n"
    text += ' QWORD ' + ','.join('OFFSET ' + symbols[k] for k in
        ('heap_cell', 'runtime', 'strict', 'rows', 'JMAP', 'UOWN', 'roots', 'slots')) + '\n'
    text += ' DWORD 64,512,128,64,264,2147483647\n QWORD 0,0,0\nEND\n'
    exports = {symbols[k] for k in ('pool', 'rows', 'roots', 'slots', 'root_span')}
    return text, exports, external


def render_service(model, kernel=None):
    validate_model(model)
    kernel = KERNEL.read_text(encoding='utf-8') if kernel is None else kernel
    require(kernel == KERNEL.read_text(encoding='utf-8'), 'Unchanged complete qualified bridge kernel Source')
    require(isinstance(kernel, str) and kernel.count(SERVICE + ' PROC FRAME\n') == 1
        and kernel.count(DRAIN + ' PROC FRAME\n') == 1,
        'Complete direct-buffer bridge and persistent-lease drain Source')
    require('call boom_class_define_builtin\n' in kernel and 'boom_m41573' not in kernel,
        'Direct strict native service, without Java pre/post wrapper recursion')
    text = 'OPTION CASEMAP:NONE\n' + kernel.rstrip() + '\nEND\n'
    require(text.removeprefix('OPTION CASEMAP:NONE\n').removesuffix('\nEND\n') == kernel.rstrip(),
        'Whole bridge Source identity')
    procs = set(re.findall(r'^EXTERN ([A-Za-z_][A-Za-z_0-9]*):PROC$', kernel, re.M))
    return text, {SERVICE, DRAIN}, procs, dict(Source_only=True, whole_kernel_inverse=True,
        source_sha256=hashlib.sha256(kernel.encode()).hexdigest(), root_span_installed=False,
        arbitrary_native_memory=False, rooted_byte_array_before_strict_native1=True,
        failed_lease_release_retained_for_drain=True, machine_validation_pending=True)


def derive_cleanup_entry(entry):
    """Drain borrowed spans after Java/unload, while both owners and heap live.

    The existing nonzero cleanup branch preserves the VM and reports failure.
    The drain takes only its pool, so it cannot replace the original Context.
    This Source transform does not register the separately verified root bank.
    """
    require(isinstance(entry, str) and '\r' not in entry,
        'Exact LF process entry Source required')
    require(DRAIN not in entry and POOL not in entry,
        'Direct-buffer cleanup must be installed exactly once')
    markers = ['vpe_all_workers_joined:\n', ' call boom_main_jimage_unload_modules\n',
        'vpe_jimage_modules_unloaded:\n', 'vpe_native_owner_error:\n',
        ' call boom_heap_destroy\n', ' call boom_main_jimage_resources_close\n',
        ' call boom_main_native_memory_close\n']
    require(all(entry.count(marker) == 1 for marker in markers)
        and [entry.index(marker) for marker in markers] ==
            sorted(entry.index(marker) for marker in markers),
        'Joined workers, original unload and live owner/heap teardown order required')
    error = ('vpe_native_owner_error:\n'
        ' ; Keep all VM memory alive for process teardown if a native owner remains.\n'
        ' mov DWORD PTR [boom_vm_entry_report+68],eax\n'
        ' cmp DWORD PTR [boom_vm_entry_report+80],86\n'
        ' je vpe_report\n mov DWORD PTR [boom_vm_entry_report+80],70\n'
        ' jmp vpe_report\n')
    require(entry.count(error) == 1,
        'Existing failure must retain VM memory and the original diagnostic exit')
    imports = 'EXTERN boom_main_jimage_prepare:PROC\n'
    anchor = ('vpe_jimage_modules_unloaded:\n'
        ' ; Source users/workers and original library unload completed above.\n'
        ' ; Release failure branches preserve all VM/common-owner memory.\n')
    edits = [dict(before=imports,
        after=f'EXTERN {DRAIN}:PROC\nEXTERN {POOL}:BYTE\n' + imports),
        dict(before=anchor, after=anchor + f' lea rcx,{POOL}\n call {DRAIN}\n'
            ' test eax,eax\n jnz vpe_native_owner_error\n')]
    original = entry
    for edit in edits:
        require(entry.count(edit['before']) == 1, 'Unique direct-buffer cleanup Source anchor required')
        entry = entry.replace(edit['before'], edit['after'], 1)
    require(restore_cleanup_entry(entry, edits) == original,
        'Whole direct-buffer cleanup Source inverse differs')
    return entry, edits


def restore_cleanup_entry(entry, edits):
    for edit in reversed(edits):
        require(entry.count(edit['after']) == 1, 'Unique direct-buffer cleanup inverse required')
        entry = entry.replace(edit['after'], edit['before'], 1)
    return entry
