"""Bind the pinned JNA x64 dispatch ABI to the normal assembly library service."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import zipfile


ROOT = Path(__file__).resolve().parents[1]
PROVIDERS = ROOT / 'native/providers'
KERNELS = [PROVIDERS / ('jna_' + name + '.asm.inc') for name in ('payload', 'dispatch', 'abi')]
OWNER = 'com/sun/jna/Native'
JAR = 'server/libraries/net/java/dev/jna/jna/5.14.0/jna-5.14.0.jar'
JAR_SHA = '34ed1e1f27fa896bca50dbc4e99cf3732967cec387a7a0d5e3486c09673fe8c6'
PAYLOAD = 'com/sun/jna/win32-x86-64/jnidispatch.dll'
DLL_SHA = '69c45175ecfd25af023f96ac0bb2c45e6a95e3ba8a5a50ee7969ccab14825c44'
SOURCES = {
    'dispatch.c': '7257cae4597b67c633b5bda02eedb322c194943957d9b4c9409843d95ec033d3',
    'callback.c': 'c93c162e02b5eb7694cd6f45930d28b187f4fafdbee86dda63d0b8a73abfab77',
    'dispatch.h': 'a5b1fe67f1bd6ab411e31a5e0c109c8079cfc299fee38735d59b1b52ed6e773a',
    'Native.java': 'bb06bb7a9b765a2ba8a61d40b10fb8208fd14413b25d852b32e51f58e69e6334',
}
BOX = dict(Void='V', Boolean='Z', Byte='B', Character='C', Short='S', Integer='I', Long='J', Float='F', Double='D')
ABI = [('getNativeVersion', '()Ljava/lang/String;'), ('sizeof', '(I)I')]
SIZES = [('POINTER_SIZE', 8), ('LONG_SIZE', 4), ('WCHAR_SIZE', 2), ('SIZE_T_SIZE', 8),
         ('BOOL_SIZE', 1), ('LONG_DOUBLE_SIZE', 8)]
MODULE = 'boom_jna_dispatch_module'
SERVICE = 'boom_jna_abi_service'
ROUTER = 'boom_jna_library_service'


def load(name):
    spec = importlib.util.spec_from_file_location(
        'jna_dispatch_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = load('native-library-jimage-source')
S = load('runtime-provider-source')
D = load('windows-directory-source')
A, I, R, Z, require = D.A, D.I, D.R, D.Z, D.check


def core_requests(dispatch, callback):
    """Extract the actual on-load requests before Native.initIDs runs."""
    require(dispatch.count('JNA_init(JNIEnv* env) {') == 1 and callback.count('JNA_callback_init(JNIEnv* env) {') == 1,
            'Unique core and callback initializers required')
    body = dispatch.split('JNA_init(JNIEnv* env) {', 1)[1].split('return NULL;', 1)[0]
    body2 = callback.split('JNA_callback_init(JNIEnv* env) {', 1)[1].split('return NULL;', 1)[0]
    classes = re.findall(r'LOAD_(P?)CREF\(env, (\w+), "([^"]+)"\)', body)
    requests = re.findall(r'LOAD_([MF])ID\(env, \w+, class(\w+),\s+"([^"]+)", "([^"]+)"\)', body)
    require(len(classes) == len({k for _, k, _ in classes}) == 21
            and {k for p, k, _ in classes if p} == BOX.keys()
            and classes[0] == ('', 'Object', 'java/lang/Object')
            and 'LOAD_CREF(env, Object, "java/lang/Object")' in body2
            and 'get_system_property(env, "file.encoding")' in body, 'Unexpected JNA class or callback dependencies')
    require(len(requests) == len(set(requests)) == 40 and sum(r[0] == 'F' for r in requests) == 8,
            'Core method and field inventory changed')
    return classes, requests


def verify_release(archive, reference):
    require(archive['digest']['sha256'] == JAR_SHA and reference['verified'] and reference['reference_only']
            and not reference['game_executed'] and reference['library'] == archive
            and reference['reported'] == reference['abi'] == '7.0.0'
            and reference['sizes'] == [size for _, size in SIZES], 'Expected the measured Windows x64 JNA release')
    with zipfile.ZipFile(A.checked(archive)) as jar:
        require(jar.namelist().count(PAYLOAD) == 1, 'Expected one JNA Windows x64 resource')
        content = jar.read(PAYLOAD)
    require(hashlib.sha256(content).hexdigest() == DLL_SHA, 'Unexpected JNA Windows x64 native payload')
    return dict(member=PAYLOAD, size=len(content), sha256=DLL_SHA, version=reference['reported'], sizes=reference['sizes'])


def abi_sites(raw, bytecode, version):
    ops = list(I.stream(bytecode))
    calls = {name: [] for name, _ in ABI}
    for i, op in enumerate(ops):
        if op['opcode'] != 184:
            continue
        index = op['operand']['Constant']
        callee = raw.member(index)
        if callee['owner'] != OWNER or callee['name'] not in calls:
            continue
        name = callee['name']
        require(callee['descriptor'] == dict(ABI)[name] and not callee['interface'], 'JNA ABI call signature changed')
        if name == 'sizeof':
            selector = len(calls[name])
            require(0 < i < len(ops)-1 and selector < len(SIZES) and ops[i-1]['opcode'] == selector + 3
                    and ops[i+1]['opcode'] == 179, 'Unexpected native sizeof input')
            target = raw.member(ops[i+1]['operand']['Constant'])
            require(target == dict(owner=OWNER, name=SIZES[selector][0], descriptor='I'),
                    'Native size flows into the wrong Java field')
        elif not calls[name]:
            require(i > 0 and ops[i-1]['opcode'] in (18, 19)
                    and raw.symbol(ops[i-1]['operand']['Constant']) == {'StringUtf16': list(map(ord, version))},
                    'Original Java ABI expectation differs from the measured library')
        calls[name].append(dict(PC=op['pc'], CP=index, opcode=184))
    require(len(calls['getNativeVersion']) >= 1 and len(calls['sizeof']) == 6, 'Incomplete ABI query sites')
    return calls


def qualify(summary, classes, selection, trace, diagnostics, carrier, observation, pinned, reference):
    package = json.loads(A.checked(carrier).read_bytes())
    meta = package['metadata']['source']
    require(L.index(summary, classes, S) == meta, 'Installed native library contract changed')
    original = A.checked(package['assembly']).read_text('utf8')
    require(all(text in original for text in (L.data(meta), L.extension(meta),
            L.ORIGINAL_KERNEL.read_text('utf8').strip(), A.checked(package['kernel']).read_text('utf8').strip())),
            'Expected the unchanged net, nio and jimage provider')
    for m in meta['methods']:
        require(selection['selected_runtime_provider_natives'][str(m['method'])] == m, 'Original library method changed')
    load_native = meta['methods'][1]
    require(observation['verified'] and observation['diagnostic_only'] and observation['library_native'] == load_native
            and len(observation['observations']) >= 2
            and all(o['kind'] == 20 and o['external_load'] for o in observation['observations']),
            'Original external load must have been observed')
    files = {name: A.artifact(Path(pinned) / name) for name in SOURCES}
    require(all(files[k]['digest']['sha256'] == v for k, v in SOURCES.items()), 'JNA upstream source hash changed')
    core, requests = core_requests(*(A.checked(files[k]).read_text('utf8') for k in ('dispatch.c', 'callback.c')))
    names = {k: n for _, k, n in core}
    names.update(Native=OWNER, Library=L.N.IMPL, System='java/lang/System', Error='java/lang/IllegalArgumentException')
    selected = {v['class_id']: v for v in selection['selected_classes']}
    owners, raw, backing = {}, {}, []
    for k, name in names.items():
        source = JAR if k == 'Native' else 'jdk:java.base'
        loader = 'vanilla-application' if k == 'Native' else 'bootstrap'
        found = [cls for cls in classes if cls['name'] == name and cls['origin']['loader'] == loader]
        require(len(found) == 1, 'Expected a unique original class ' + name)
        cls = owners[k] = found[0]
        origin = cls['origin']
        require(origin['source_id'] == source and not origin.get('generated')
                and selected[cls['id']]['source_sha256'] == origin['sha256'], 'Unexpected class identity ' + name)
        data, refs = A.original_class(summary, cls)
        raw[k] = I.Source(data)
        require(raw[k].name == name and hashlib.sha256(data).hexdigest() == origin['sha256'], 'Source bytes differ')
        backing.extend(refs)
        if k == 'Native':
            archive, = refs
    release = verify_release(archive, json.loads(A.checked(reference).read_bytes()))
    layout_ids = {row['id'] for row in owners.values()}
    with A.checked(summary['layouts']).open(encoding='utf8') as stream:
        layouts = {r['class_id']: r for line in stream if (r := json.loads(line))['class_id'] in layout_ids}
    type_ref = summary['runtime_metadata']['index']
    with zipfile.ZipFile(A.checked(type_ref)) as types:
        primitives = {v['name']: v['id'] for line in types.open('types.jsonl')
                      if (v := json.loads(line))['kind'] == 0 and v['defining_loader'] == 'bootstrap'}
    require(primitives.keys() == set(BOX.values()), 'Missing primitive mirror type')

    def field(k, name, descriptor):
        cls = owners[k]
        layout = layouts[cls['id']]
        require(layout['source_sha256'] == cls['origin']['sha256'], 'Layout source differs')
        row, = [r for r in layout['candidate']['fields'] if r['member']['owner'] == cls['id']
                and (r['member']['name'], r['member']['descriptor']) == (name, descriptor)]
        index = row['member']['index']
        f = raw[k].fields[index]
        require((f['name'], f['descriptor'], f['access']) == (name, descriptor, row['member']['access'])
                and not f['access'] & 8 and row['offset'] + row['storage_bytes'] <= layout['candidate']['payload_bytes'],
                'Original instance field required')
        return dict(class_id=cls['id'], index=index, offset=row['offset'], width=row['storage_bytes'], name=name)

    def method(k, name, descriptor, native=False):
        cls = owners[k]
        uid, m = next((u, v) for u, v in zip(cls['method_ids'], raw[k].methods, strict=True)
                      if (v['name'], v['descriptor']) == (name, descriptor))
        code = raw[k].code(m)
        info = dict(method=uid, class_id=cls['id'], name=name, descriptor=descriptor)
        if native:
            require(m['access'] == 266 and code is None and str(uid) not in selection['selected_methods']
                    and str(uid) not in selection['selected_runtime_provider_natives'], 'Expected private static native')
            return dict(info, access=m['access'], owner=names[k], class_sha256=cls['origin']['sha256'],
                        loader=cls['origin']['loader'], source_id=cls['origin']['source_id'])
        require(code and selection['selected_methods'].get(str(uid)) == dict(class_id=cls['id'], name=name,
                descriptor=descriptor, source_sha256=cls['origin']['sha256'],
                code_sha256=hashlib.sha256(code['bytes']).hexdigest()), 'Missing original method ' + k + '.' + name)
        return info

    mirrors, methods, fields = [], [], []
    for _, k, name in core:
        cls = owners[k]
        row = dict(name=name, class_id=cls['id'], primitive=None, static_field=None)
        if k in BOX:
            idx, = [i for i, f in enumerate(raw[k].fields) if (f['name'], f['descriptor'], f['access']) ==
                    ('TYPE', 'Ljava/lang/Class;', 25)]
            row.update(primitive=primitives[BOX[k]], static_field=idx)
        mirrors.append(row)
    for category, key, name, desc in requests:
        if category == 'M':
            methods.append(method(key, name, desc))
        else:
            fields.append(field(key, name, desc))
    impl = {name: field('Library', name, desc) for name, desc in (
        ('name', 'Ljava/lang/String;'), ('fromClass', 'Ljava/lang/Class;'), ('isBuiltin', 'Z'),
        ('handle', 'J'), ('jniVersion', 'I'))}
    native = owners['Native']
    initializer = method('Native', '<clinit>', '()V')
    load_site = method('Native', 'loadNativeDispatchLibraryFromClasspath', '()V')
    require(observation['original_classpath_call']['UID'] == load_site['method'], 'Original caller changed')
    body = raw['Native'].code(raw['Native'].methods[native['method_ids'].index(initializer['method'])])
    sites = abi_sites(raw['Native'], body['bytes'], release['version'])
    entries = []
    for op, (name, desc) in enumerate(ABI):
        item = method('Native', name, desc, native=True)
        uid, cid = item['method'], item['class_id']
        symbol = f'boom_m{uid}'
        stops = [int(m[2]) for m in Z.STUB.finditer(diagnostics) if m[1] == symbol]
        require(len(stops) == 1 and symbol in selection['unprovided_diagnostic_symbols'], 'Canonical ABI stop missing')
        words = [stops[0], 2, cid, uid, sites[name][0]['CP'], 184]
        require(diagnostics.count(f'boom_diagnostic_row{stops[0]} DWORD ' + ','.join(map(str, words)) + '\n') == 1
                and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                                f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'ABI native frame or source call differs')
        entries.append(dict(item, diagnostic_row=stops[0], operation=op))
    return dict(verified=True, library=load_native, entries=entries, initializer=initializer, sites=sites,
                caller=native['id'], layouts=impl, mirrors=mirrors, methods=methods, fields=fields, release=release,
                get_property=method('System', 'getProperty', '(Ljava/lang/String;)Ljava/lang/String;'),
                error=method('Error', '<init>', '(Ljava/lang/String;)V'), previous_object=package['object'],
                inputs=[carrier, package['object'], package['assembly'], package['kernel'], type_ref, summary['layouts'],
                        reference, *files.values(), *backing, *[A.artifact(p) for p in (
                            __file__, *KERNELS, L.__file__, L.N.__file__, L.ORIGINAL_KERNEL, S.__file__, D.__file__,
                            A.__file__, I.__file__, R.__file__, Z.__file__)]],
                new_registered_root_cells=0, new_original_Java_Code=0, full_game_ready=False)


def validate(proof):
    rows = proof['entries']
    require(proof['verified'] and len(rows) == 2 and len({r['method'] for r in rows}) == 2
            and len({r['diagnostic_row'] for r in rows}) == 2, 'Separate native entry points required')
    for op, row in enumerate(rows):
        require((row['owner'], row['name'], row['descriptor'], row['access'], row['operation']) ==
                (OWNER, *ABI[op], 266, op) and row['class_id'] == proof['caller']
                and row['loader'] == 'vanilla-application' and row['source_id'] == JAR,
                'Unexpected native ABI method')
    release = proof['release']
    require(release['sha256'] == DLL_SHA and release['size'] == 254464 and release['member'] == PAYLOAD
            and release['version'] == '7.0.0' and release['sizes'] == [v for _, v in SIZES],
            'Expected the locked dispatch ABI')
    require([len(proof[k]) for k in ('mirrors', 'methods', 'fields')] == [21, 32, 8]
            and sum(row['primitive'] is not None for row in proof['mirrors']) == 9, 'Missing core bindings')
    return rows


def tables(proof):
    release = proof['release']
    data = {'boom_java_class_pool', 'boom_java_class_roots', f"boom_class{proof['caller']}"}
    procs = {'boom_java_class_load', 'GetTempPathW', 'GetFileInformationByHandle', 'GetFileType',
             'CreateFileW', 'CloseHandle', 'GetProcessHeap', 'HeapAlloc', 'HeapFree', 'ReadFile', 'BCryptHash'}
    lines = ['.const', 'ALIGN 8', 'PUBLIC jna_core_classes', 'jna_core_classes LABEL BYTE']
    for row in proof['mirrors']:
        cid, primitive, index = row['class_id'], row['primitive'], row['static_field']
        data.add(f'boom_class{cid}')
        slot = '0'
        if primitive is not None:
            data.add(f'boom_s{cid}_{index}')
            slot = f'OFFSET boom_s{cid}_{index}'
        lines.extend([f'DWORD {cid},{primitive if primitive is not None else -1}',
                      f'QWORD OFFSET boom_class{cid},OFFSET boom_java_class_roots+{cid*8},{slot}'])
    lines.extend(['PUBLIC jna_core_methods', 'jna_core_methods LABEL BYTE'])
    for row in proof['methods']:
        uid = row['method']
        procs.add(f'boom_m{uid}')
        lines.extend([f"DWORD {uid},{row['class_id']}", f'QWORD OFFSET boom_m{uid}'])
    lines.extend(['PUBLIC jna_core_fields', 'jna_core_fields LABEL BYTE'])
    for row in proof['fields']:
        cid = row['class_id']
        data.add(f'boom_layout{cid}')
        lines.append(f"DWORD {cid},{row['offset']},{row['width']},{row['index']}")
        lines.append(f'QWORD OFFSET boom_layout{cid}')
    lines.extend(['PUBLIC jna_file_digest,jna_abi_sizes,jna_abi_version_text',
                  'jna_file_digest BYTE ' + ','.join(map(str, bytes.fromhex(release['sha256']))),
                  'jna_abi_sizes BYTE ' + ','.join(map(str, release['sizes'])),
                  'jna_abi_version_text WORD ' + ','.join(str(ord(c)) for c in release['version'])])
    err, prop = proof['error'], proof['get_property']
    aliases = dict(JNA_GET_PROPERTY=f"boom_m{prop['method']}", JNA_IAE_CTOR=f"boom_m{err['method']}",
                   JNA_IAE_CLASS=f"boom_class{err['class_id']}", JNA_IAE_LAYOUT=f"boom_layout{err['class_id']}")
    data.update([aliases['JNA_IAE_CLASS'], aliases['JNA_IAE_LAYOUT']])
    procs.update([aliases['JNA_IAE_CTOR'], aliases['JNA_GET_PROPERTY']])
    lines.extend(f'{k} TEXTEQU <{v}>' for k, v in aliases.items())
    fields = proof['layouts']
    values = dict(JNA_FROM_CLASS=fields['fromClass']['offset'], JNA_IMPL_NAME=fields['name']['offset'],
                  JNA_BUILTIN=fields['isBuiltin']['offset'], JNA_CALLER_ROOT=proof['caller']*8,
                  JNA_FILE_BYTES=release['size'], JNA_VERSION_UNITS=len(release['version']),
                  JNA_CLASS_COUNT=len(proof['mirrors']), JNA_METHOD_COUNT=len(proof['methods']),
                  JNA_FIELD_COUNT=len(proof['fields']))
    lines.extend(f'{k} EQU {v}' for k, v in values.items())
    return data, procs, '\n'.join(lines) + '\n'


def project(previous, proof):
    entries = validate(proof)
    data, procs, block = tables(proof)
    for name, field in [('HANDLE', 'handle'), ('VERSION', 'jniVersion')]:
        require(f"NLL_{name}_OFFSET EQU {proof['layouts'][field]['offset']}\n" in previous,
                'Native library field mismatch')
    functions = []
    for entry in entries:
        uid = entry['method']
        data.add(f'boom_trace_method{uid}')
        functions.append(f'PUBLIC boom_m{uid},boom_m{uid}_native\n')
        functions.append(R.native_adapter(uid, entry['class_id'], MODULE, SERVICE, entry['operation']))
    imports = ''
    for names, kind in ((data, 'BYTE'), (procs, 'PROC')):
        for name in sorted(names):
            if f'EXTERN {name}:' in previous:
                require(f'EXTERN {name}:{kind}\n' in previous, 'Conflicting provider import')
            else:
                imports += f'EXTERN {name}:{kind}\n'
    extra = block + '\n'.join(k.read_text('utf8') for k in KERNELS) + '\n' + ''.join(functions)
    require(previous.startswith('option casemap:none\n') and previous.endswith('\nEND\n')
            and MODULE not in previous, 'Original library service required')
    original = previous[len('option casemap:none\n'):-4]
    body = original
    edits = []
    for op in (1, 2):
        before = f' mov r9d,{op}\n jmp {L.SERVICE}\n'
        after = f' mov r9d,{op}\n jmp {ROUTER}\n'
        require(body.count(before) == 1 and after not in body, 'Expected one load and one unload tail')
        body = body.replace(before, after, 1)
        edits.append((before, after))
    result = 'option casemap:none\n' + imports + body + extra + 'END\n'
    restored = result.replace(imports, '', 1).replace(extra, '', 1)
    for before, after in edits:
        restored = restored.replace(after, before, 1)
    require(restored == previous, 'Complete original library projection not reversible')
    return result


def install(selection, diagnostics, proof, reference):
    entries = validate(proof)
    symbols = [f"boom_m{row['method']}" for row in entries]
    require(set(symbols) <= set(selection['unprovided_diagnostic_symbols']), 'ABI stops must be unprovided')
    updated = copy.deepcopy(selection)
    after, retirement = Z.retire(diagnostics, symbols, factories=set(), allowed_missing=set())
    require(Z.restore(after, retirement) == diagnostics and [r['row'] for r in retirement['retired']] ==
            [r['diagnostic_row'] for r in entries], 'Wrong diagnostic retired')
    for row in entries:
        key = str(row['method'])
        require(key not in selection['selected_runtime_provider_natives'], 'Existing native must be preserved')
        updated['selected_runtime_provider_natives'][key] = dict(row, family='jna_dispatch_abi', qualified_Source=reference)
    updated['unprovided_diagnostic_symbols'] = sorted(set(selection['unprovided_diagnostic_symbols']) - set(symbols))
    delta = A.source_difference(selection, updated)
    require(not delta['new_method_ids'] and not delta['new_Class_states']
            and delta['source_map_added_counts']['selected_runtime_provider_natives'] == 2
            and delta['removed_diagnostic_symbols'] == sorted(symbols), 'Unexpected class, method or native changes')
    return updated, after, retirement, delta
