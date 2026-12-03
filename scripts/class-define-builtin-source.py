"""Source-only original builtin defineClass1 facade and immutable definition data.

No assembler, linker, native library, JVM or game is executed. All live state
starts zero; Source rows establish identity and policy, never a loaded class.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
ABI = ROOT / 'native-config/class-define-builtin-abi.json'
QUERY = ROOT / 'native/providers/class_loader_find_loaded.asm.inc'
FRAME = ROOT / 'scripts/verify-batch-frames.py'
PARSER = ROOT / 'scripts/verify-translation-ir.py'
POOL = 'boom_class_define_builtin_pool'
SERVICE = 'boom_class_define_builtin'
MARKER = '; @CLASS_DEFINE_QUERY_VALIDATORS@'
DESCRIPTOR = '(Ljava/lang/ClassLoader;Ljava/lang/String;[BIILjava/security/ProtectionDomain;Ljava/lang/String;)Ljava/lang/Class;'
LOADERS = {'bootstrap': 0, 'platform': 1, 'vanilla-application': 2}
DEFAULT_SYMBOLS = dict(pool=POOL, matcher_pool='boom_class_bytes_match_pool',
    matcher_rows='boom_class_bytes_match_rows', matcher_blob='boom_class_bytes_match_bytes',
    state_pool='boom_class_definition_pool', state_rows='boom_class_definition_rows',
    state_control='boom_class_definition_control', core='boom_class_loading_pool',
    JCLS='boom_java_class_pool', CLPD='boom_class_protection_domain_pool',
    find='boom_class_loading_find_pool', rows='boom_class_define_builtin_rows',
    dependencies='boom_class_define_builtin_dependencies', heap_cell='boom_heap_ptr')


def require(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def checked(ref):
    require(artifact(ref['path']) == ref, 'Changed Source input: ' + ref['path'])
    return Path(ref['path'])


def read(ref):
    return json.loads(checked(ref).read_bytes())


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def project(class_row, original_Class, original_methods):
    origin = class_row['origin']
    require(class_row['name'] == 'java/lang/ClassLoader' and origin['loader'] == 'bootstrap'
        and origin['source_id'] == 'jdk:java.base' and not origin.get('generated'),
        'Original bootstrap ClassLoader source required')
    digest = hashlib.sha256(original_Class).hexdigest()
    require(digest == origin['sha256'], 'Original ClassLoader bytes differ')
    name, methods = original_methods(original_Class)
    require(name == class_row['name'] and len(methods) == len(class_row['method_ids']),
        'Complete original ClassLoader method inventory')
    selected = [(uid, method) for uid, method in zip(class_row['method_ids'], methods)
                if (method['name'], method['descriptor']) == ('defineClass1', DESCRIPTOR)]
    require(len(selected) == 1, 'Unique original defineClass1 declaration')
    uid, method = selected[0]
    require(method['access'] == 0x108 and method['code'] is None,
        'Original static native defineClass1 without Java Code')
    return validate_native(dict(method=uid, class_id=class_row['id'], owner=name,
        name=method['name'], descriptor=method['descriptor'], access=method['access'],
        class_sha256=digest, code_sha256=None, operation=0, argv_slots=7))


def validate_native(native):
    require((native['owner'], native['name'], native['descriptor'], native['access'],
        native['code_sha256'], native['operation'], native['argv_slots']) ==
        ('java/lang/ClassLoader', 'defineClass1', DESCRIPTOR, 0x108, None, 0, 7),
        'Exact original seven-slot static native contract')
    require(all(type(native[key]) is int and 0 <= native[key] < 2**32
        for key in ('method', 'class_id')) and re.fullmatch('[0-9a-f]{64}', native['class_sha256']),
        'Source-owned IDs and original Class digest')
    return native


def assembly(native, native_adapter):
    """Keep the complete standard Frame/Trace envelope with full status guards."""
    validate_native(native)
    uid = native['method']
    original = native_adapter(uid, native['class_id'], POOL, SERVICE, 0)
    guard = f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_zero\n'
    pending = f' cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n'
    require(original.count(guard) == 2, 'Exact original native entry/return guards')
    changed = original.replace(guard, guard + pending)
    depth = ' mov rcx,QWORD PTR [rsp+32]\n cmp DWORD PTR [rcx+12],128\n'
    require(changed.count(depth) == 1, 'Exact post-ensure Frame boundary')
    changed = changed.replace(depth, ' mov rcx,QWORD PTR [rsp+32]\n' + guard + pending
        + ' cmp DWORD PTR [rcx+12],128\n')
    entered = f' jnz boom_m{uid}_entered_error\n mov rcx,QWORD PTR [rsp+32]\n mov rdx,QWORD PTR [rsp+40]\n'
    entered_guard = f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_entered_error\n cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_entered_error\n'
    require(changed.count(entered) == 1, 'Exact traced native invocation boundary')
    changed = changed.replace(entered, f' jnz boom_m{uid}_entered_error\n mov rcx,QWORD PTR [rsp+32]\n'
        + entered_guard + ' mov rdx,QWORD PTR [rsp+40]\n')
    inverse = changed.replace(entered_guard, '', 1)
    inverse = inverse.replace(' mov rcx,QWORD PTR [rsp+32]\n' + guard + pending
        + ' cmp DWORD PTR [rcx+12],128\n', depth, 1).replace(pending, '')
    require(inverse == original, 'Complete standard native Frame/Trace inverse')
    procs = {'boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', SERVICE}
    data = {POOL, 'boom_trace_pool', 'boom_class' + str(native['class_id']), 'boom_trace_method' + str(uid)}
    text = 'OPTION CASEMAP:NONE\n' + ''.join('EXTERN ' + name + ':'
        + ('PROC' if name in procs else 'BYTE') + '\n' for name in sorted(procs | data))
    text += f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n' + changed + '\nEND\n'
    return text, dict(native=native, original_frame_sha256=hashlib.sha256(original.encode()).hexdigest(),
        changed_frame_sha256=hashlib.sha256(changed.encode()).hexdigest(), full_Source_inverse=True,
        entry_after_ensure_before_raw_and_return_full_Context_guards=True,
        original_Java_preDefine_and_postDefine_unchanged=True)


def query_validators(kernel):
    """Extract two complete immutable-metadata helpers; no query/ledger access."""
    require(isinstance(kernel, str), 'Exact query kernel Source required')
    fragments, inverses = [], []
    for name in ('clfl_pool_valid', 'clfl_known_loader'):
        pattern = r'(?m)^' + name + r' PROC PRIVATE\n.*?^' + name + r' ENDP(?=\n|$)'
        matches = list(re.finditer(pattern, kernel, re.S | re.M))
        require(len(matches) == 1, 'One complete original helper: ' + name)
        original = matches[0][0]
        changed = re.sub(r'\bclfl_\w*\b', lambda match: 'cdbmeta_' + match[0][5:], original)
        inverse = re.sub(r'\bcdbmeta_\w*\b', lambda match: 'clfl_' + match[0][8:], changed)
        require(inverse == original, 'Complete token-only helper inverse')
        require('boom_class_loading_find' not in changed and 'call ' not in changed,
                'Metadata helpers cannot query or write definition ledger')
        fragments.append(changed)
        inverses.append(dict(name=name, original=original, replacement=changed,
            original_sha256=hashlib.sha256(original.encode()).hexdigest(),
            replacement_sha256=hashlib.sha256(changed.encode()).hexdigest(), exact_inverse=True))
    return '\n\n'.join(fragments) + '\n', inverses


def render_service(kernel, query_kernel):
    require(kernel.count(MARKER) == 1, 'Exactly one Source validator insertion marker')
    helpers, inverses = query_validators(query_kernel)
    rendered = kernel.replace(MARKER, helpers.rstrip(), 1)
    require(rendered.replace(helpers.rstrip(), MARKER, 1) == kernel,
        'Complete definition-kernel insertion inverse')
    return 'OPTION CASEMAP:NONE\n' + rendered.rstrip() + '\nEND\n', dict(
        helper_inverses=inverses, whole_kernel_marker_inverse=True, query_called=False)


def canonical_name(nameid, name_rows, name_units):
    require(type(nameid) is int and 0 <= nameid < len(name_rows) // 16,
        'Current canonical NameID below actual name capacity')
    offset, length, hash_, reserved = struct.unpack_from('<4I', name_rows, nameid * 16)
    require(reserved == 0 and length > 0 and (offset + length) * 2 <= len(name_units),
        'Complete NameRow16 UTF16 bounds')
    raw = name_units[offset * 2:(offset + length) * 2]
    computed = 0
    for unit, in struct.iter_unpack('<H', raw):
        computed = (computed * 31 + unit) & 0xffffffff
    require(computed == hash_, 'Complete canonical internal UTF16 hash')
    return raw.decode('utf-16-le', 'surrogatepass')


def definition_rows(*, matcher_book, matcher_rows, matcher_blob, originals, type_rows,
                    name_rows, name_units, jcls, members, aliases, types, class_names, parser):
    """Project exact original immutable rows, without constructing loaded state."""
    capacity, count = matcher_book['type_capacity'], matcher_book['row_count']
    require(type(capacity) is int and 0 < capacity <= 1048576
        and 0 < count <= 1048576 and len(type_rows) == capacity * 16
        and len(matcher_rows) == count * 40 and len(aliases) == capacity,
        'Exact Source capacities and complete matcher/type/alias tables')
    require(matcher_book['Source_only'] and matcher_book['coverage'] == [0,0,0]
        and not matcher_book['original_classes_defined'] and matcher_book['Source_epoch'] > 0,
        'Original matcher is recognition only')
    require(len(name_rows) % 16 == 0 and len(name_units) % 2 == 0,
        'Complete NameRow16 and UTF16 tables')
    require(len(matcher_book['classes']) == count and len(originals) == count,
        'One original Class source per matcher row')
    deps, result, table = [], [], bytearray()
    seen = set()
    for index, model in enumerate(matcher_book['classes']):
        cid, loader, length, flags, fnv, offset, reserved = struct.unpack_from('<4I3Q', matcher_rows, index * 40)
        require(cid == model['class_id'] and cid not in seen and cid < capacity
            and flags == 1 and reserved == 0 and offset + length <= len(matcher_blob),
            'Exact immutable original matcher Row40')
        seen.add(cid)
        catalogue, raw = originals[cid]
        origin = catalogue['origin']
        require(catalogue['id'] == cid and not origin.get('generated')
            and origin['loader'] in LOADERS and LOADERS[origin['loader']] == loader
            and raw == matcher_blob[offset:offset+length]
            and hashlib.sha256(raw).hexdigest() == origin['sha256'] == model['original_sha256'],
            'Whole exact original Class bytes and defining loader')
        value = 0xcbf29ce484222325
        for byte in raw:
            value = ((value ^ byte) * 0x100000001b3) & ((1 << 64) - 1)
        require(fnv == value == model['FNV64'] and length == model['length'], 'Whole original matcher tuple')
        source = parser.Source(raw)
        require(source.name == catalogue['name'] == model['name'] and source.access == catalogue['access'],
            'Original Classfile name/access exactly match catalogue')
        nameid, definer, typeflags, typereserved = struct.unpack_from('<4I', type_rows, cid * 16)
        require((definer, typeflags, typereserved) == (loader, 1, 0)
            and canonical_name(nameid, name_rows, name_units) == source.name,
            'Actual nonhidden named TypeRow and complete canonical NameID')
        jr, mr, type_ = jcls[cid], members[cid], types[cid]
        require(jr['defining_loader'] == mr['defining_loader'] == loader
            and not jr['hidden'] and jr['parent'] == mr['parent']
            and mr['access'] == source.access and type_['kind'] in (1,2)
            and type_['defining_loader'] == origin['loader']
            and type_['source_sha256'] == origin['sha256'], 'Actual JCLS/MHRM/TYPE original profile')
        parent = jr['parent']
        require(parent == (0xffffffff if type_['parent_component'] is None else type_['parent_component']),
            'Actual TYPE and JCLS direct superclass')
        require((not source.parent and parent == 0xffffffff) or
            (parent < capacity and class_names[parent] == source.parent), 'Original direct superclass name')
        interface_ids = mr['direct_interfaces']
        require(len(interface_ids) == len(source.interfaces)
            and [class_names[ident] for ident in interface_ids] == source.interfaces
            and len(set(interface_ids)) == len(interface_ids), 'Original ordered direct-interface Source join')
        direct = ([] if parent == 0xffffffff else [parent]) + interface_ids
        require(len(set(direct)) == len(direct) and all(0 <= ident < capacity and ident != cid for ident in direct),
            'Finite distinct actual direct dependencies')
        for ident in direct:
            n, d, f, z = struct.unpack_from('<4I', type_rows, ident * 16)
            require(f == 1 and z == 0 and d in (0,1,2)
                and canonical_name(n, name_rows, name_units) == class_names[ident],
                'Each dependency has exact named Source identity, not a defined claim')
        owner = aliases[cid]
        require(0 <= owner < capacity and aliases[owner] == owner, 'Immutable actual Access alias owner')
        policy = 1 if loader in (1,2) else 0
        first = len(deps)
        deps.extend(direct)
        require(len(deps) <= 1048576, 'Bounded actual dependency book')
        result.append(dict(class_id=cid, name=source.name, name_id=nameid, defining_loader=loader,
            module=jr['module'], policy=policy, parent=parent, dependency_first=first,
            dependency_count=len(direct), dependencies=direct, matcher_index=index,
            PD_alias_owner=owner, runtime_package=mr['runtime_package'],
            original_Class_SHA256=origin['sha256'], original_Class_access=source.access,
            original_interface=bool(source.access & 0x200),
            definition_state_initialized=False, bootstrap_dependency_requires_actual_VM_definition=loader == 0))
    result.sort(key=lambda row: row['class_id'])
    require(sorted(row['matcher_index'] for row in result) == list(range(count)),
            'CID directory and original matcher indices form an exact bijection')
    for row in result:
        values = [row[key] for key in ('class_id','name_id','defining_loader','module','policy','parent',
            'dependency_first','dependency_count','matcher_index','PD_alias_owner','runtime_package')]
        table.extend(struct.pack('<12I2Q', *values, 0, 0, 0))
    return result, bytes(table), struct.pack('<' + 'I' * len(deps), *deps)


def data_assembly(model, matcher_rows, matcher_blob, *, add_class_entry, symbols=None):
    symbols = DEFAULT_SYMBOLS | (symbols or {})
    require(all(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name) for name in symbols.values())
        and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', add_class_entry), 'Exact assembler symbols only')
    require(len(set(symbols.values())) == len(symbols), 'Distinct Source-owned data symbols')
    rows, deps = model['rows'], model['dependencies']
    cap, names, epoch = model['type_capacity'], model['name_capacity'], model['Source_epoch']
    require(0 < cap <= 1048576 and 0 < names <= 1048576 and 0 < epoch < 2**64
        and len(rows) * 40 == len(matcher_rows) and len(deps) <= 1048576,
        'Source-bound data extents')
    external = {symbols[k] for k in ('core','JCLS','CLPD','find','heap_cell')}
    text = 'OPTION CASEMAP:NONE\n' + ''.join('EXTERN ' + name + ':BYTE\n' for name in sorted(external))
    text += 'EXTERN ' + add_class_entry + ':PROC\n.data?\nALIGN 8\n'
    text += f"PUBLIC {symbols['state_rows']}\n{symbols['state_rows']} QWORD {names * 3 * 4} DUP(?)\n"
    text += f"PUBLIC {symbols['state_control']}\n{symbols['state_control']} QWORD 4 DUP(?)\n.const\nALIGN 8\n"
    text += f"PUBLIC {symbols['state_pool']}\n{symbols['state_pool']} DWORD 04A434446h,1,64,{names * 3}\n"
    text += f" QWORD OFFSET {symbols['core']},OFFSET {symbols['state_rows']},OFFSET {symbols['state_control']},{epoch},0,0\n"
    text += f"ALIGN 8\nPUBLIC {symbols['matcher_rows']}\n{symbols['matcher_rows']} LABEL BYTE\n"
    for row in struct.iter_unpack('<4I3Q', matcher_rows):
        text += ' DWORD ' + ','.join(map(str, row[:4])) + '\n QWORD ' + ','.join(map(str, row[4:])) + '\n'
    text += f"ALIGN 8\nPUBLIC {symbols['matcher_blob']}\n{symbols['matcher_blob']} LABEL BYTE\n"
    for offset in range(0, len(matcher_blob), 32):
        text += ' BYTE ' + ','.join(map(str, matcher_blob[offset:offset+32])) + '\n'
    text += f"ALIGN 8\nPUBLIC {symbols['matcher_pool']}\n{symbols['matcher_pool']} DWORD 054594243h,1,128,{len(rows)},{cap},3\n"
    text += f" QWORD {epoch},OFFSET {symbols['heap_cell']},OFFSET {symbols['matcher_rows']},OFFSET {symbols['matcher_blob']},{len(matcher_blob)}\n QWORD 0,0,0,0,0,0,0,0\n"
    text += f"ALIGN 8\nPUBLIC {symbols['rows']}\n{symbols['rows']} LABEL BYTE\n"
    for row in rows:
        values = [row[key] for key in ('class_id','name_id','defining_loader','module','policy','parent',
            'dependency_first','dependency_count','matcher_index','PD_alias_owner','runtime_package')]
        text += ' DWORD ' + ','.join(map(str, values + [0])) + '\n QWORD 0,0\n'
    text += f"ALIGN 8\nPUBLIC {symbols['dependencies']}\n{symbols['dependencies']} DWORD "
    text += ','.join(map(str, deps or [0])) + '\n'
    text += f"ALIGN 8\nPUBLIC {symbols['pool']}\n{symbols['pool']} DWORD 044464243h,1,192,{len(rows)},{cap},{len(deps)}\n"
    text += f" QWORD {epoch},OFFSET {symbols['matcher_pool']},OFFSET {symbols['state_pool']},OFFSET {symbols['core']},OFFSET {symbols['JCLS']},OFFSET {symbols['CLPD']},OFFSET {symbols['find']},OFFSET {symbols['rows']},OFFSET {symbols['dependencies']},OFFSET {symbols['heap_cell']},OFFSET {add_class_entry}\n DWORD {model['bootstrap_root_ClassID']},0\n QWORD 0,0,0,0,0,0,0,0,0\nEND\n"
    return text


def source_table(path, label, stride, wanted):
    require(wanted and min(wanted) >= 0, 'Finite original Source row selection')
    selected, active, index, current = {}, False, 0, []
    with Path(path).open(encoding='utf-8') as stream:
        for line in stream:
            if not active:
                if line == label + '\n':
                    active = True
                continue
            cid, part = divmod(index, stride)
            if cid > max(wanted):
                break
            if cid in wanted:
                current.append(line)
                if part == stride - 1:
                    selected[cid], current = ''.join(current), []
            index += 1
    require(set(selected) == set(wanted), 'All selected actual Source rows provided')
    return selected


def source_dwords(path, label, next_label):
    result, active = [], False
    with Path(path).open(encoding='utf-8') as stream:
        for line in stream:
            if not active:
                if line == label + '\n':
                    active = True
                continue
            if line == next_label + '\n':
                break
            match = re.fullmatch(r' DWORD ([0-9]+(?:,[0-9]+)*)\n', line)
            if match:
                result.extend(map(int, match[1].split(',')))
            elif not line.startswith('ALIGN '):
                require(False, 'Unexpected actual immutable DWORD table syntax')
    require(active, 'Actual immutable DWORD table label required')
    return result


def save(path, value):
    raw = value if isinstance(value, bytes) else (value.encode() if isinstance(value, str)
        else (json.dumps(value, indent=2) + '\n').encode())
    with Path(path).open('xb') as stream:
        stream.write(raw)
    return artifact(path)


def prepare(matcher_source, registry_data, target_joins, pd_protocol, output, kernel=None,
            bootstrap_source_proof=None, runtime_source_audit=None):
    output = Path(output).resolve()
    require(not output.exists() and any(output != ROOT / name and output.is_relative_to(ROOT / name)
        for name in ('.boom', 'target', 'dist')), 'Fresh ignored Source output required')
    inputs = {}
    def pin(name, value):
        value = value if isinstance(value, dict) else artifact(value)
        actual = artifact(value['path'])
        require(all(actual['digest'][key] == value['digest'][key] for key in ('size','sha256')),
            'Changed Source cohort: ' + name)
        require(name not in inputs or inputs[name] == actual, 'Conflicting Source pin: ' + name)
        inputs[name] = actual
        return Path(actual['path'])
    def record(name, value):
        return json.loads(pin(name, value).read_bytes())
    matcher = record('matcher_Source', matcher_source)
    registry = record('registry_data', registry_data)
    targets = record('target_joins', target_joins)
    pd = record('PD_identity_protocol', pd_protocol)
    require(matcher['verified'] and matcher['Source_only'] and matcher['inputs_before_after_equal']
        and not matcher['definition_or_loading_executed'], 'Completed original byte matcher Source')
    require(registry['verified'] and registry['Source_only'] and registry['coverage'] == [0,0,0]
        and registry['all_entries_initial_zero'], 'Zero-state current registry Source data')
    require(targets['verified'] and targets['Source_only'] and not targets['coverage_complete']
        and pd['verified'] and pd['Source_only'] and pd['coverage'] == [0,0,0],
        'Source target and PD protocols cannot claim completed loading')
    book = record('matcher_book', matcher['book'])
    provenance = record('registry_provenance', registry['Source_provenance'])
    namespace = record('namespace', provenance['namespace'])
    original_protocol = record('original_defineClass1_protocol', pd['original_protocol'])
    require(targets['actual_parent'] == pd['actual_parent'] == provenance['actual_parent']
        == original_protocol['actual_parent'], 'One actual parent graph for all Source cohorts')
    pin('actual_parent', targets['actual_parent'])
    require(targets['definition_protocol'] == pd['original_protocol'], 'One original Java/PD protocol')
    require(book['Source_epoch'] == registry['Source_epoch'] == provenance['Source_epoch']
        and book['type_capacity'] == namespace['type_capacity'] == provenance['JCLS_Row48_count'],
        'Exact current Source epoch/type capacity')
    require(all(registry['binary_table_witnesses'][name]['digest']
        == provenance['table_binary_layouts'][name] for name in ('type_rows','name_rows','name_units')),
        'Current TypeRow16/NameRow16/UTF16 cohort digests')
    for number, value in enumerate(matcher['inputs']):
        pin('matcher_input/' + str(number), value)
    tables = {name: pin('registry_table/' + name, registry['binary_table_witnesses'][name]).read_bytes()
              for name in ('type_rows','name_rows','name_units')}
    matcher_rows = pin('matcher_rows', book['rows']).read_bytes()
    matcher_blob = pin('matcher_blob', book['blob']).read_bytes()
    catalogue_path = pin('original_Class_catalogue', provenance['original_Class_plan'])
    require(targets['original_Class_plan'] == provenance['original_Class_plan'], 'One original Class catalogue')
    with catalogue_path.open(encoding='utf-8') as stream:
        classes = {row['id']: row for row in map(json.loads, stream)}
    raw_refs = {value['digest']['sha256']: value for value in matcher['inputs']
                if Path(value['path']).suffix == '.class'}
    originals = {row['class_id']: (classes[row['class_id']],
        pin('original_Class/' + str(row['class_id']), raw_refs[row['original_sha256']]).read_bytes())
        for row in book['classes']}
    wanted = set(originals)
    require(wanted == {row['class_id'] for row in targets['rows']}, 'Exact selected actual target Source rows')
    jcls_path = pin('actual_JCLS_Source', targets['actual_JCLS_assembly'])
    member_path = pin('actual_MHRM_Source', targets['actual_MHRM_assembly'])
    pin('actual_JCLS_object', targets['actual_JCLS_object'])
    pin('actual_MHRM_object', targets['actual_MHRM_object'])
    j_source = source_table(jcls_path, 'boom_java_class_records LABEL BYTE', 3, wanted)
    m_source = source_table(member_path, 'mhmm_classes LABEL BYTE', 4, wanted)
    holders = source_dwords(member_path, 'mhmm_interface_holders LABEL DWORD', 'mhmm_class_method_ranges LABEL DWORD')
    access_path = pin('actual_Access_Source', original_protocol['Json_factory']['actual_access_Source'])
    aliases = source_dwords(access_path, 'provider_access_domain_aliases LABEL DWORD', '.code')
    I = module('class_define_original_bytecode', pin('original_Class_parser', PARSER))
    F = module('class_define_original_Frame', pin('original_Frame_parser', FRAME))
    H = module('class_define_original_hierarchy', pin('original_hierarchy_parser', ROOT/'scripts/verify-batch-metadata.py'))
    lookup, ancestry, parents, omitted = H.source_model([classes[cid] for cid in range(len(classes))])
    require(not wanted.intersection(omitted), 'All selected original hierarchies are Source-complete')
    jcls, members, actual_rows = {}, {}, []
    for target in targets['rows']:
        cid = target['class_id']
        require(j_source[cid] == target['JCLS_Row48_Source']
            and m_source[cid] == target['MHRM_ClassRows64_Source'], 'Actual Source row full equality')
        jlines, mlines = j_source[cid].splitlines(), m_source[cid].splitlines()
        jvalues = list(map(int, jlines[1].strip()[6:].split(',')))
        mvalues = list(map(int, mlines[0].strip()[6:].split(',')))
        require(jlines[0] == ' QWORD OFFSET boom_t' + str(cid) and len(jvalues) == len(mvalues) == 8
            and mlines[1] == mlines[3] == ' QWORD 0', 'Actual Source row pointer/reserved shape')
        source = I.Source(originals[cid][1])
        direct = [lookup(classes[cid]['origin']['loader'], name) for name in source.interfaces]
        actual_interfaces = holders[mvalues[6]:mvalues[6]+mvalues[7]]
        require(all(ident is not None and ident in actual_interfaces for ident in direct)
            and parents[cid] == (None if jvalues[1] == 0xffffffff else jvalues[1]),
            'Actual original superclass and interface-holder joins')
        jcls[cid] = dict(parent=jvalues[1], defining_loader=jvalues[2], module=jvalues[3],
                         hidden=bool(jvalues[4] & 2))
        members[cid] = dict(parent=mvalues[0], access=mvalues[1], defining_loader=mvalues[2],
            runtime_package=mvalues[3], direct_interfaces=direct)
        actual_rows.append(dict(class_id=cid, JCLS=j_source[cid], MHRM=m_source[cid],
            original_direct_interfaces=direct, actual_interface_holders=actual_interfaces,
            source_PD_domain_index=target['source_PD_domain_index']))
    require(targets['original_TYPE_index'] == provenance['original_TYPE_index'], 'Original TYPE input identity')
    with zipfile.ZipFile(pin('original_TYPE_index', targets['original_TYPE_index'])) as archive:
        types = {row['id']: row for row in map(json.loads, archive.open('types.jsonl')) if row['id'] in wanted}
    projected, packed_rows, packed_deps = definition_rows(matcher_book=book,
        matcher_rows=matcher_rows, matcher_blob=matcher_blob, originals=originals,
        type_rows=tables['type_rows'], name_rows=tables['name_rows'], name_units=tables['name_units'],
        jcls=jcls, members=members, aliases=aliases, types=types,
        class_names={cid: row['name'] for cid, row in classes.items()}, parser=I)
    summary = record('original_Source_summary', original_protocol['source_summary'])
    old_facts = record('original_Java_protocol_facts', original_protocol['original_Class_protocol_facts'])
    loader_original, = [row for row in old_facts['classes'] if row['name'] == 'java/lang/ClassLoader']
    loader_row = classes[loader_original['class_id']]
    loader_raw = pin('original_ClassLoader', loader_original['raw_Class']).read_bytes()
    native = project(loader_row, loader_raw, F.original_methods)
    add_uid, = [uid for uid, method in zip(loader_row['method_ids'], I.Source(loader_raw).methods)
        if (method['name'], method['descriptor']) == ('addClass','(Ljava/lang/Class;)V')]
    require(add_uid == original_protocol['addClass_retention']['original_UID'], 'Original actual addClass identity')
    add_join, = [row for row in original_protocol['actual_original_Java_Code_joins'] if row['method']['method_uid'] == add_uid]
    for name in ('actual_assembly','actual_object'):
        pin('original_addClass/' + name, add_join[name])
    add_source = pin('original_addClass_body', add_join['body']['Source']).read_text()
    require('call ' in add_source and 'boom_m' + str(add_uid) + '_body PROC FRAME' in add_source,
        'Source-bound original Java retention body, not a success stub')
    metadata = record('actual_metadata', original_protocol['actual_metadata'])
    units = {unit['role']:unit for unit in metadata['units']}
    gtext = pin('actual_G_Source',units['G-builtin-capacity']['assembly']).read_text()
    config = re.search(r'(?m)^boom_class_lookup_loader_config DWORD 0474C434Ah,1\n(?:[^\n]*\n){5}',gtext)
    require(config is not None, 'Actual source-owned builtin loader config')
    getter_uid, = [uid for uid, method in zip(loader_row['method_ids'], I.Source(loader_raw).methods)
        if (method['name'],method['descriptor']) == ('getUnnamedModule','()Ljava/lang/Module;')]
    require('QWORD OFFSET boom_m'+str(getter_uid)+',0,0' in config[0],
        'Actual JCLG original getUnnamedModule callback identity')
    bind_match = re.search(r'(?ms)^jfn_bind_defining_loader PROC PRIVATE FRAME\n.*?^jfn_bind_defining_loader ENDP',gtext)
    require(bind_match is not None and 'call boom_java_class_bind_loader' in bind_match[0]
        and 'call QWORD PTR [r13+104]' in bind_match[0] and 'call boom_java_class_bind_module' in bind_match[0],
        'Actual original G loader/unnamed Module bind protocol')
    original_classloader_assembly = next(row['actual_assembly'] for row in original_protocol['actual_original_Java_Code_joins']
        if row['method']['method_uid']==add_uid)
    getter_asm = pin('original_ClassLoader_Code_Source',original_classloader_assembly).read_text()
    getter_parts=[]
    for suffix in ('','_body'):
        symbol='boom_m'+str(getter_uid)+suffix
        part=re.search(r'(?ms)^'+symbol+r' PROC[^\n]*\n.*?^'+symbol+r' ENDP',getter_asm)
        require(part is not None, 'Actual original getUnnamedModule entry/body')
        getter_parts.append(part[0])
    require(runtime_source_audit is not None, 'Explicit current RuntimeDLL Source audit required')
    runtime_audit = record('actual_Runtime_Source_audit',runtime_source_audit)
    require(runtime_audit['actual_parent'] == targets['actual_parent'], 'Actual RuntimeDLL source parent')
    runtime_manifest = record('actual_Runtime_Source_manifest',runtime_audit['actual_RuntimeDLL_Source_manifest'])
    runtime_class_ref, = [value for value in runtime_audit['actual_RuntimeDLL_selected_formal_inputs_exact']
        if Path(value['path']).name=='java_classes.asm']
    runtime_class = pin('actual_Runtime_java_classes_Source',runtime_class_ref).read_text()
    runtime_parts=[]
    for symbol in ('boom_java_class_bind_loader','boom_java_class_bind_module','java_class_bind'):
        part=re.search(r'(?ms)^'+symbol+r' PROC[^\n]*\n.*?^'+symbol+r' ENDP',runtime_class)
        require(part is not None, 'Actual runtime loader/module binder Source')
        runtime_parts.append(part[0])
    getter_method = next(method for uid,method in zip(loader_row['method_ids'],I.Source(loader_raw).methods) if uid==getter_uid)
    getter_code = I.Source(loader_raw).code(getter_method)
    loader_binding_profile=dict(JCLG_Source=config[0],old_G_bind_protocol=bind_match[0],
        actual_getUnnamedModule_UID=getter_uid,actual_getUnnamedModule_entry='boom_m'+str(getter_uid),
        original_getUnnamedModule_Code=dict(size=len(getter_code['bytes']),sha256=hashlib.sha256(getter_code['bytes']).hexdigest()),
        original_getUnnamedModule_entry_and_body=getter_parts,actual_Runtime_bind_procedures=runtime_parts,
        no_host_loader_or_module_writes=True,before_definition_reservation=True,
        Java_callback_outside_Core_or_Access_locks=True)
    bootstrap = []
    for row in projected:
        c, raw = originals[row['class_id']]
        parsed = I.Source(raw)
        if row['policy'] == 0 and c['name'] == 'java/lang/Object':
            require(c['origin']['source_id'] == 'jdk:java.base' and c['origin']['loader'] == 'bootstrap'
                and row['parent'] == 0xffffffff and row['dependency_count'] == 0
                and not parsed.fields and not parsed.interfaces and row['module'] == 0
                and types[row['class_id']]['kind'] == 1 and types[row['class_id']]['marker_flags'] == 1,
                'Only exact original fieldless Object root is bootstrap VM entry eligible')
            bootstrap.append(row['class_id'])
    require(len(bootstrap) <= 1, 'Unique original bootstrap Object root')
    root_profile = None
    if bootstrap:
        cid = bootstrap[0]
        layouts_path = pin('original_packed_layouts', summary['layouts'])
        with layouts_path.open(encoding='utf-8') as stream:
            layout, = [row for row in map(json.loads, stream) if row['class_id'] == cid]
        require(layout['candidate'] == dict(**{'class':cid}, payload_bytes=0, reference_prefix=0, fields=[]),
            'Original Object has no inherited or declared instance fields')
        jtext = jcls_path.read_text(encoding='utf-8')
        require(f'boom_java_class_pool DWORD 04A434C53h,1,0,{book["type_capacity"]}\n' in jtext
            and f'boom_java_class_roots LABEL QWORD\n QWORD {book["type_capacity"]} DUP(?)\n' in jtext,
            'Actual current JCLS canonical Class root bank')
        root_count = int(re.search(r'^boom_java_class_root_count QWORD (\d+)$', jtext, re.M)[1])
        jindex = pin('original_JCLS_index', provenance['original_JCLS_index'])
        with zipfile.ZipFile(jindex) as archive:
            jfact, = [json.loads(line) for line in archive.open('types.jsonl') if json.loads(line)['type_id'] == cid]
        require((jfact['module'],jfact['loader'],jfact['superclass'],jfact['flags']) == (0,0,None,1),
            'Original java.base Object module/loader/root membership')
        entry_path = pin('actual_root_registration_entry', original_protocol['Json_factory']['existing_entry_gate']['Source'])
        entry = entry_path.read_text()
        require('lea rax,boom_java_class_roots\n mov QWORD PTR [rsp+80],rax\n mov rax,QWORD PTR [boom_java_class_root_count]\n mov QWORD PTR [rsp+88],rax' in entry,
            'Actual full snapshot registers the canonical JCLS root bank')
        root_profile = dict(class_id=cid, name='java/lang/Object', original_origin=classes[cid]['origin'],
            original_Class_SHA256=classes[cid]['origin']['sha256'], original_fields=[],
            original_parent=None, original_interfaces=[], original_packed_layout=layout,
            layout_candidate_is_not_Object_allocation_admission=True, actual_TYPE=types[cid],
            actual_JCLS_index=jfact, actual_JCLS_Row48=j_source[cid],
            canonical_root_symbol='boom_java_class_roots+'+str(cid*8), actual_root_bank_cells=root_count,
            root_registration_entry=inputs['actual_root_registration_entry'],
            metadata_is_not_definition=True, state_seeded=False,
            actual_VM_reservation_mirror_validation_native_null_PD_and_commit_required=True)
        if bootstrap_source_proof is None:
            root_profile['finite_current_AOT_and_module_qualification'] = None
            root_profile['VM_root_entry_Source_qualified'] = False
            bootstrap = []
        else:
            qualification = record('bootstrap_Source_qualification',bootstrap_source_proof)
            require(qualification['schema']=='class_define_builtin_bootstrap_Source_profile_v1'
                and qualification['verified'] and qualification['Source_only']
                and qualification['actual_parent']==targets['actual_parent']
                and qualification['Source_epoch']==book['Source_epoch']
                and qualification['class_id']==cid
                and qualification['original_Class_SHA256']==classes[cid]['origin']['sha256']
                and qualification['all_original_Java_Code_current_linked']
                and not qualification['loaded_state_seeded'] and not qualification['definition_executed']
                and qualification['coverage']==[0,0,0], 'Finite actual AOT/root/module bootstrap Source qualification')
            for key,value in qualification['inputs'].items():
                pin('bootstrap_qualification/'+key,value)
            require(qualification['inputs_before_after_equal'] is True
                and qualification['actual_java_base_module']['canonical_module_root']=='boom_java_class_module_roots+0'
                and qualification['current_PD']==dict(alias_owner=cid,initial_bound=1,initial_root=0,
                    in_nonnull_factory_bindings=False,actual_CLPD_result_if_unchanged='healthy native NULL',PD_state_modified=False),
                'Actual module publication and original native-null bootstrap PD')
            expected_java=[]
            for uid,method in zip(classes[cid]['method_ids'],I.Source(originals[cid][1]).methods):
                code=I.Source(originals[cid][1]).code(method)
                if code is not None:
                    expected_java.append((uid,hashlib.sha256(code['bytes']).hexdigest()))
            require(sorted((value['uid'],value['Code']['sha256']) for value in qualification['Java_Code_methods'])
                == sorted(expected_java), 'Every original bootstrap Java Code joins actual owner')
            root_profile['finite_current_AOT_and_module_qualification'] = inputs['bootstrap_Source_qualification']
            root_profile['VM_root_entry_Source_qualified'] = True
    model = dict(schema='class_define_builtin_Source_model_v1', Source_only=True,
        actual_parent=targets['actual_parent'], Source_epoch=book['Source_epoch'],
        type_capacity=book['type_capacity'], name_capacity=len(tables['name_rows'])//16,
        loader_count=3, rows=projected, dependencies=[value[0] for value in struct.iter_unpack('<I', packed_deps)],
        bootstrap_root_ClassID=bootstrap[0] if bootstrap else 0xffffffff, bootstrap_root_profile=root_profile,
        native=native, original_addClass_UID=add_uid, original_addClass_entry='boom_m'+str(add_uid),
        loader_module_binding_Source=loader_binding_profile,
        actual_row_evidence=actual_rows, Source_profile='exact original builtin Java defineClass1; no transformed/custom/hidden admission',
        StatePool_initial_zero=True, coverage=[0,0,0], new_Java_IDs=0, new_oop_roots=0)
    query_text = pin('original_query_kernel', QUERY).read_text()
    helpers, inverses = query_validators(query_text)
    facade, facade_proof = assembly(native, F.native_adapter)
    data = data_assembly(model, matcher_rows, matcher_blob, add_class_entry=model['original_addClass_entry'])
    pin('Source_API', __file__)
    pin('Source_ABI', ABI)
    pin('DefinitionState_ABI', ROOT/'native-config/class-definition-state-abi.json')
    rendered, service_proof = None, None
    if kernel is not None:
        rendered, service_proof = render_service(pin('definition_kernel', kernel).read_text(), query_text)
    for value in inputs.values():
        checked(value)
    output.mkdir(parents=True)
    outputs = dict(model=save(output/'model.json',model), rows=save(output/'rows.bin',packed_rows),
        dependencies=save(output/'dependencies.bin',packed_deps), data_assembly=save(output/'definition-data.asm',data),
        native_assembly=save(output/'defineClass1-native.asm',facade),
        native_facade_inverse=save(output/'native-facade-inverse.json',facade_proof),
        query_validators=save(output/'query-validators.asm.inc',helpers),
        query_validator_inverses=save(output/'query-validator-inverses.json',inverses))
    if rendered is not None:
        outputs['service_assembly'] = save(output/'definition-service.asm',rendered)
        outputs['service_inverse'] = save(output/'service-inverse.json',service_proof)
    for value in inputs.values():
        checked(value)
    return save(output/'verification.json',dict(schema='class_define_builtin_Source_v1',verified=True,
        Source_only=True, actual_parent=model['actual_parent'],Source_epoch=model['Source_epoch'],
        native=native,outputs=outputs,inputs=inputs,inputs_before_after_equal=True,
        type_capacity=model['type_capacity'],name_capacity=model['name_capacity'],row_count=len(projected),
        dependency_count=len(model['dependencies']),bootstrap_root_ClassID=model['bootstrap_root_ClassID'],
        all_definition_and_Core_state_initial_zero=True,coverage=[0,0,0],
        new_Java_IDs=0,new_oop_roots=0,ML_LINK_Native_JVM_GPU_executed=False,
        definition_or_loaded_event_executed=False,full_game_ready=False))


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--matcher-source', type=Path, required=True)
    ap.add_argument('--registry-data', type=Path, required=True)
    ap.add_argument('--target-joins', type=Path, required=True)
    ap.add_argument('--pd-protocol', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--kernel', type=Path)
    ap.add_argument('--bootstrap-source-proof', type=Path)
    ap.add_argument('--runtime-source-audit', type=Path, required=True)
    print(json.dumps(prepare(**vars(ap.parse_args()))))
