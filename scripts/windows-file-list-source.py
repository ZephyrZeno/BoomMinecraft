"""Bind WinNTFileSystem listing, creation and nonrecursive deletion."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile


ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'native/providers/windows_file_list.asm.inc'
EXCLUSIVE = ROOT / 'native/providers/windows_file_exclusive.asm.inc'
QUERIES = ROOT / 'native/providers/windows_file_queries.asm.inc'
OWNER = 'java/io/WinNTFileSystem'
DESC = '(Ljava/io/File;)[Ljava/lang/String;'
SERVICE = 'boom_windows_file_list'
CREATE_DESC = '(Ljava/io/File;)Z'
CREATE_SERVICE = 'boom_windows_file_create_directory'
EXCLUSIVE_DESC = '(Ljava/lang/String;)Z'
EXCLUSIVE_SERVICE = 'boom_windows_file_create_exclusive'
DELETE_DESC = '(Ljava/io/File;)Z'
DELETE_SERVICE = 'boom_windows_file_delete'
OPERATIONS = {7: ('list', DESC, SERVICE), 8: ('createDirectory', CREATE_DESC, CREATE_SERVICE),
              9: ('createFileExclusively', EXCLUSIVE_DESC, EXCLUSIVE_SERVICE),
              10: ('delete', DELETE_DESC, DELETE_SERVICE)}


def load(name):
    spec = importlib.util.spec_from_file_location(
        'file_list_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


W = load('windows-file-queries-source')
S = load('runtime-provider-source')
D = load('windows-directory-source')
A, I, R, Z, require = D.A, D.I, D.R, D.Z, D.check


def call_site(raw, method, operation=7):
    require(operation in OPERATIONS, 'Unknown Windows directory operation')
    wrapper, descriptor, _ = OPERATIONS[operation]
    code = raw.code(method)
    require(method['access'] == 1 and method['name'] == wrapper and method['descriptor'] == descriptor and code,
            'Original WinNTFileSystem wrapper required')
    ops = list(I.stream(code['bytes']))
    sites = []
    for i, op in enumerate(ops):
        if op['opcode'] != 182:
            continue
        index = op['operand']['Constant']
        if raw.member(index) == dict(owner=OWNER, name=wrapper + '0', descriptor=descriptor, interface=False):
            require(i >= 2 and [x['opcode'] for x in ops[i-2:i]] == [42, 43],
                    'Expected this and the original path argument')
            sites.append(dict(PC=op['pc'], CP=index, opcode=182))
    require(len(sites) == 1, 'Expected one ' + wrapper + '0 invocation')
    return sites[0], hashlib.sha256(code['bytes']).hexdigest()


def qualify(summary, classes, selection, trace, diagnostics, observation, pack, *, operation=7):
    require(operation in OPERATIONS, 'Unknown Windows directory operation')
    wrapper_name, desc, _ = OPERATIONS[operation]
    native_name = wrapper_name + '0'
    provider = json.loads(A.checked(pack).read_bytes())
    require(provider['family'] == 'normal-windows-file-queries-v1', 'Expected installed File query provider')
    metadata = provider['windows_file_queries_metadata']
    meta = json.loads(A.checked(metadata).read_bytes())
    require(W.index(summary, classes, S) == meta, 'Recomputed File path and String layouts differ')
    aliases = W.aliases(meta)
    source = A.checked(provider['assembly']).read_text('utf8')
    require(W.data(meta) in source and QUERIES.read_text('utf8').strip() in source,
            'File query pool or path implementation differs')
    callbacks = meta['original_java'][:3 if operation == 9 else 2]
    if operation == 9:
        error = callbacks[2]
        require((error['owner'], error['name'], error['descriptor']) == W.JAVA[2]
                and any(c['class_id'] == error['class_id'] for c in selection['selected_classes']),
                'Selected IOException class and original constructor required')
    for item in callbacks:
        uid = item['method']
        require(selection['selected_methods'].get(str(uid)) == dict(
            class_id=item['class_id'], name=item['name'], descriptor=item['descriptor'],
            source_sha256=item['class_sha256'], code_sha256=item['code_sha256']),
            'Original Windows path callback must already be selected')
    cls = classes[meta['owner']]
    origin, cid = cls['origin'], cls['id']
    require(cls['name'] == OWNER and origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
            and origin['java_class_major'] == 65 and not origin.get('generated'), 'Original Windows Java 21 class required')
    binary, backing = A.original_class(summary, cls)
    raw = I.Source(binary)
    require(raw.name == OWNER and hashlib.sha256(binary).hexdigest() == origin['sha256'], 'Wrong source class')
    members = [(u, m) for u, m in zip(cls['method_ids'], raw.methods, strict=True) if m['descriptor'] == desc]
    wrappers = [(u, m) for u, m in members if m['name'] == wrapper_name]
    natives = [(u, m) for u, m in members if m['name'] == native_name]
    require(len(wrappers) == len(natives) == 1, 'Unique wrapper and native declaration required')
    caller, wrapper = wrappers[0]
    uid, method = natives[0]
    site, digest = call_site(raw, wrapper, operation)
    require(selection['selected_methods'].get(str(caller)) == dict(class_id=cid, name=wrapper_name, descriptor=desc,
            code_sha256=digest, source_sha256=origin['sha256']), 'Original Java wrapper is missing')
    name = f'boom_m{uid}'
    require(method['access'] == 0x102 and raw.code(method) is None and str(uid) not in selection['selected_methods']
            and str(uid) not in selection['selected_runtime_provider_natives']
            and name in selection['unprovided_diagnostic_symbols'], 'Expected unprovided private instance native')
    matches = [m for m in Z.STUB.finditer(diagnostics) if m[1] == name]
    require(len(matches) == 1, 'Expected one native stop')
    row = int(matches[0][2])
    words = [row, 2, cid, uid, site['CP'], site['opcode']]
    require(diagnostics.count(f'boom_diagnostic_row{row} DWORD ' + ','.join(map(str, words)) + '\n') == 1
            and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                            f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Native frame or diagnostic differs')
    require(observation['verified'] and observation['diagnostic']['DWORDs'] == words
            and observation['diagnostic']['canonical_stop'] == matches[0][0]
            and observation['target']['UID'] == uid and observation['target']['origin'] == origin,
            'Native declaration does not match the observed diagnostic')
    types = summary['runtime_metadata']['index']
    aid = summary['properties']['array_type']
    with zipfile.ZipFile(A.checked(types)) as archive:
        rows = [r for line in archive.open('types.jsonl') if (r := json.loads(line))['id'] == aid]
    require(len(rows) == 1 and rows[0]['kind'] == 3 and rows[0]['name'] == '[Ljava/lang/String;'
            and rows[0]['parent_component'] == meta['source_classes']['java/lang/String']
            and rows[0]['defining_loader'] == 'bootstrap', 'Expected the original String array type')
    native = dict(method=uid, class_id=cid, owner=OWNER, name=native_name, descriptor=desc, access=258,
                  loader='bootstrap', source_id='jdk:java.base', class_sha256=origin['sha256'],
                  operation=operation, diagnostic_row=row)
    return dict(verified=True, native=native, caller=caller, site=site, array=rows[0], aliases=aliases,
                path_field=meta['path_field']['id'], query_object=provider['object'],
                inputs=[pack, metadata, provider['assembly'], provider['object'], types, *backing,
                        *([A.artifact(EXCLUSIVE)] if operation == 9 else []),
                        *meta['native_sources'].values(), *[A.artifact(p) for p in (
                            __file__, KERNEL, QUERIES, W.__file__, S.__file__, D.__file__,
                            A.__file__, I.__file__, R.__file__, Z.__file__)]],
                new_registered_root_cells=0, new_original_Java_Code=0, full_game_ready=False)


def validate_native(proof, operation):
    require(operation in OPERATIONS, 'Unknown Windows directory operation')
    wrapper, desc, _ = OPERATIONS[operation]
    n = proof['native']
    require(proof['verified'] and (n['owner'], n['name'], n['descriptor'], n['access'], n['operation'])
            == (OWNER, wrapper + '0', desc, 258, operation), 'Unexpected native entry')
    return n


def project(proof, *, create=None, exclusive=None, delete=None):
    """Use the same extended-path conversion and source-derived aliases as the query provider."""
    n = validate_native(proof, 7)
    natives = [n]
    for op, binding in ((8, create), (9, exclusive), (10, delete)):
        if binding is None:
            continue
        other = validate_native(binding, op)
        require(all(other['method'] != entry['method'] and other['diagnostic_row'] != entry['diagnostic_row']
                    for entry in natives)
                and all(n[k] == other[k] for k in ('class_id', 'class_sha256', 'loader', 'source_id'))
                and all(proof[k] == binding[k] for k in ('path_field', 'query_object', 'aliases', 'array')),
                'File operations require distinct entries and the same original layouts')
        natives.append(other)
    uid, cid = n['method'], n['class_id']
    names = ('WFQ_FS_LAYOUT', 'WFQ_FILE_LAYOUT', 'WFQ_FILE_CLASS', 'WFQ_PATH_OFFSET',
             'WFQ_PATH_INDEX', 'WFQ_STRING_LAYOUT', 'WFQ_LENGTH', 'WFQ_CHARS')
    aliases = {k: proof['aliases'][k] for k in names}
    aliases.update(WFL_PATH_MAP='boom_field_map' + str(proof['path_field']),
                   WFL_ARRAY_TYPE='boom_t' + str(proof['array']['id']))
    data = [W.POOL, 'boom_heap_ptr', 'boom_trace_pool', f'boom_trace_method{uid}', f'boom_class{cid}',
            aliases['WFQ_FS_LAYOUT'], aliases['WFQ_FILE_LAYOUT'], aliases['WFQ_STRING_LAYOUT'], aliases['WFL_ARRAY_TYPE']]
    procs = ['boom_heap_contains', 'boom_object_check', 'boom_heap_alloc', 'boom_java_property_copy',
             'boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave', aliases['WFL_PATH_MAP'],
             aliases['WFQ_LENGTH'], aliases['WFQ_CHARS'], 'GetProcessHeap', 'HeapAlloc', 'HeapFree',
             'GetFullPathNameW', 'GetDriveTypeW', 'GetCurrentDirectoryW', 'GetFileAttributesW',
             'FindFirstFileW', 'FindNextFileW', 'FindClose', 'GetLastError']
    header = 'option casemap:none\n'
    data.extend(f"boom_trace_method{entry['method']}" for entry in natives[1:])
    if create is not None:
        header += 'WFL_ENABLE_CREATE EQU 1\n'
        procs.append('CreateDirectoryW')
    if exclusive is not None:
        header += 'WFL_ENABLE_EXCLUSIVE EQU 1\n'
        aliases.update({name: proof['aliases'][name] for name in (
            'WFQ_ERROR_CLASS', 'WFQ_ERROR_LAYOUT', 'WFQ_ERROR_CTOR', 'WFQ_THROWABLE_TYPE')})
        data.extend([aliases['WFQ_ERROR_CLASS'], aliases['WFQ_ERROR_LAYOUT'], aliases['WFQ_THROWABLE_TYPE'],
                     'boom_runtime_type_map'])
        procs.extend(['CreateFileW', 'CloseHandle', 'FormatMessageW', 'boom_exception_set32',
                      'boom_object_new', aliases['WFQ_ERROR_CTOR']])
    if delete is not None:
        header += 'WFL_ENABLE_DELETE EQU 1\n'
        procs.extend(['SetFileAttributesW', 'DeleteFileW', 'RemoveDirectoryW'])
    header += ''.join(f'EXTERN {name}:BYTE\n' for name in data)
    header += ''.join(f'EXTERN {name}:PROC\n' for name in procs)
    header += ''.join(f'{name} TEXTEQU <{value}>\n' for name, value in aliases.items())
    text = QUERIES.read_text('utf8')
    start, end = 'wfq_nt_path PROC PRIVATE FRAME\n', 'wfq_nt_path ENDP\n'
    require(text.count(start) == text.count(end) == 1, 'Unique shared Windows path converter required')
    converter = text[text.index(start):text.index(end) + len(end)]
    adapters = []
    for entry in natives:
        method, op = entry['method'], entry['operation']
        adapters.append(f'PUBLIC boom_m{method}\nPUBLIC boom_m{method}_native\n')
        adapters.append(R.native_adapter(method, cid, W.POOL, OPERATIONS[op][2], op))
    extra = EXCLUSIVE.read_text('utf8') if exclusive is not None else ''
    return header + '.code\n' + converter + extra + KERNEL.read_text('utf8') + '\n' + ''.join(adapters) + 'END\n'


def install(selection, diagnostics, proof, reference):
    n = validate_native(proof, proof['native']['operation'])
    uid = str(n['method'])
    symbol = 'boom_m' + uid
    require(proof['verified'] and uid not in selection['selected_runtime_provider_natives']
            and symbol in selection['unprovided_diagnostic_symbols'], 'Original directory stop required')
    updated = copy.deepcopy(selection)
    after, retirement = Z.retire(diagnostics, [symbol], factories=set(), allowed_missing=set())
    require(Z.restore(after, retirement) == diagnostics
            and retirement['retired'][0]['row'] == n['diagnostic_row'], 'Wrong native diagnostic')
    family = 'Windows_File_' + OPERATIONS[n['operation']][0]
    updated['selected_runtime_provider_natives'][uid] = dict(n, family=family, qualified_Source=reference)
    updated['unprovided_diagnostic_symbols'] = sorted(set(selection['unprovided_diagnostic_symbols']) - {symbol})
    delta = A.source_difference(selection, updated)
    require(not delta['new_method_ids'] and not delta['new_Class_states']
            and delta['source_map_added_counts']['selected_runtime_provider_natives'] == 1
            and delta['removed_diagnostic_symbols'] == [symbol], 'Unexpected selection changes')
    return updated, after, retirement, delta
