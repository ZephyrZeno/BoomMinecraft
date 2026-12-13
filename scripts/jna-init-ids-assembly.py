"""Resolve the Windows x64 Native.initIDs ABI against the selected original JNA classes."""
import hashlib
import importlib.util
import json
from pathlib import Path


spec = importlib.util.spec_from_file_location('jna_ids', Path(__file__).with_name('jna-init-ids-source.py'))
I = importlib.util.module_from_spec(spec)
spec.loader.exec_module(I)
J, require = I.J, I.require
KERNEL = J.PROVIDERS / 'jna_init_ids.asm.inc'
SERVICE = 'boom_jna_init_ids_service'
# Windows x64 libffi uses the same ffi_type for double and long double.
# Name, descriptor storage index, size, alignment, type tag.
FFI = (
    ('void', 0, 1, 1, 0), ('float', 1, 4, 4, 2), ('double', 2, 8, 8, 3),
    ('longdouble', 2, 8, 8, 3), ('uint8', 3, 1, 1, 5), ('sint8', 4, 1, 1, 6),
    ('uint16', 5, 2, 2, 7), ('sint16', 6, 2, 2, 8), ('uint32', 7, 4, 4, 9),
    ('sint32', 8, 4, 4, 10), ('uint64', 9, 8, 8, 11), ('sint64', 10, 8, 8, 12),
    ('pointer', 11, 8, 8, 14),
)
LABELS = ('size_fields', 'classes', 'methods', 'fields', 'ffi_types', 'pointer_fields')


def ffi_types():
    return [dict(name=n, storage=index, size=size, alignment=align, kind=kind, null_elements=True)
            for n, index, size, align, kind in FFI]


def static_field(state, index, name, descriptor, reference):
    matches = [f for f in state['fields'] if f['index'] == index or f['name'] == name]
    require(len(matches) == 1, 'Missing or ambiguous static field')
    row = matches[0]
    require((row['index'], row['name'], row['descriptor'], row['reference'], row['declared_storage_bytes'])
            == (index, name, descriptor, reference, 8 if reference else 4)
            and row['access'] & 8 and row['initial_bits'] == 0, 'Wrong static cell')
    return dict(name=name, class_id=state['class_id'], index=index)


def qualify(summary, sources, selection, stop, dispatch, prior, oracle, trace, diagnostics):
    """Require all concrete bodies and their class states before offering the native adapter."""
    require(J.verify_release(oracle['library'], oracle) == prior['release']
            and oracle['types'] == ffi_types(), 'Native ffi_type reference differs')
    fresh = I.discover(sources, selection, stop, dispatch, prior)
    require(fresh['verified'] and not fresh['missing_class_ids'] and not fresh['required_root_UIDs']
            and not fresh['original_method_roots'], 'Missing original JNA dependencies')
    native = fresh['native']
    uid, cid = native['UID'], native['ClassID']
    diag = stop['diagnostic']
    symbol = f'boom_m{uid}'
    require([int(m[2]) for m in J.Z.STUB.finditer(diagnostics) if m[1] == symbol] == [diag['row']]
            and diagnostics.count(f"boom_diagnostic_row{diag['row']} DWORD " + ','.join(map(str, diag['DWORDs']))
                                  + '\n') == 1
            and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                            f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong native diagnostic or trace frame')
    entry = dict(method=uid, class_id=cid, owner=native['Class'], name=native['name'],
                 descriptor=native['descriptor'], access=native['access'], class_sha256=native['origin']['sha256'],
                 loader=native['origin']['loader'], source_id=native['origin']['source_id'],
                 diagnostic_row=diag['row'], operation=2)
    states = {s['class_id']: s for s in selection['selected_classes']}
    owners, classes = fresh['classes'], []
    # dispatch.c acquires the caller's weak class reference immediately after Pointer.
    order = list(owners)
    order.remove('Native')
    order.insert(1, 'Native')
    for key in order:
        row = owners[key]
        cls = sources.classes[row['class_id']]
        state = states[cls['id']]
        raw, refs = J.A.original_class(summary, cls)
        require(refs == [oracle['library']] and hashlib.sha256(raw).hexdigest() == state['source_sha256']
                and state['name'] == cls['name'] == row['name'], 'Wrong original JNA class bytes')
        init = row['initializer']
        require((init is None and state['initializer'] is None) or
                (init and init['already_selected_Code'] and state['initializer']['method'] == init['UID']),
                'Original class initialization missing')
        classes.append(dict(key=key, class_id=cls['id'], name=cls['name'], sha256=state['source_sha256']))
    size_fields = []
    for name, _ in J.SIZES:
        idx = I.field(sources.raw(sources.classes[cid]), name, 'I', True)
        size_fields.append(static_field(states[cid], idx, name, 'I', False))
    pointers = fresh['pointer_fields']
    require(owners['FFITypes']['initializer'] is None, 'FFITypes initialization contract changed')
    for ref in pointers:
        static_field(states[ref['class_id']], ref['index'], 'ffi_type_' + ref['name'], I.POINTER, True)
    wanted = {r['class_id'] for r in fresh['fields']}
    with J.A.checked(summary['layouts']).open(encoding='utf8') as stream:
        layouts = {r['class_id']: r for line in stream if (r := json.loads(line))['class_id'] in wanted}
    fields = []
    for row in fresh['fields']:
        owner = row['class_id']
        layout = layouts[owner]
        candidate = layout['candidate']
        f, = [f for f in candidate['fields'] if (f['member']['owner'], f['member']['index']) == (owner, row['index'])]
        m = f['member']
        require(layout['source_sha256'] == states[owner]['source_sha256'] and not m['access'] & 8
                and (m['name'], m['descriptor']) == (row['name'], row['descriptor']) and f['storage_bytes'] == 8
                and 0 <= f['offset'] <= candidate['payload_bytes'] - 8, 'Wrong original JNA field layout')
        fields.append(dict(row, offset=f['offset'], width=f['storage_bytes']))
    methods = []
    for ref in fresh['methods']:
        m = ref['method']
        require(m['already_selected_Code'] == (not ref['abstract']), 'Expected concrete Code or abstract declaration')
        methods.append(dict(owner=ref['owner'], method=m['UID'], class_id=m['ClassID'], name=m['name'],
                            descriptor=m['descriptor'], access=m['access'], code_sha256=m['Code_SHA256'],
                            abstract=ref['abstract'], static=ref['static']))
    proof = dict(verified=True, entry=entry, site=fresh['site'], classes=classes, methods=methods,
                 fields=fields, sizes=size_fields, pointers=pointers, types=oracle['types'],
                 native_executed=False, full_game_ready=False)
    validate(proof)
    return proof


def validate(proof):
    entry = proof['entry']
    require(proof['verified'] and (entry['owner'], entry['name'], entry['descriptor'], entry['access'],
            entry['loader'], entry['source_id'], entry['operation'])
            == (J.OWNER, 'initIDs', '()V', 266, 'vanilla-application', J.JAR, 2), 'Wrong native declaration')
    types = proof['types']
    pointers = proof['pointers']
    classes = proof['classes']
    owners = {r['key']: r['class_id'] for r in classes}
    require(len(classes) == len(owners) == len(set(owners.values())) == 15
            and list(owners)[:2] == ['Pointer', 'Native'] and list(owners)[-1] == 'FFITypes'
            and owners['Native'] == entry['class_id'], 'Wrong JNA owner order')
    require(types == ffi_types() and [p['name'] for p in pointers] == [t['name'] for t in types]
            and all(p['class_id'] == owners['FFITypes'] for p in pointers)
            and len({p['index'] for p in pointers}) == len(types), 'Wrong ffi_type mapping')
    require([s['name'] for s in proof['sizes']] == [n for n, _ in J.SIZES]
            and len({s['index'] for s in proof['sizes']}) == len(J.SIZES)
            and all(s['class_id'] == entry['class_id'] for s in proof['sizes']), 'Wrong ABI size fields')
    methods, fields = proof['methods'], proof['fields']
    require(len(methods) == len({m['method'] for m in methods}) == 19
            and sum(m['abstract'] for m in methods) == 3 and sum(m['static'] for m in methods) == 11,
            'Incomplete JNA method IDs')
    for m in methods:
        require(owners[m['owner']] == m['class_id'] and m['abstract'] == bool(m['access'] & 0x400)
                and m['static'] == bool(m['access'] & 8) and not (m['abstract'] and m['static'])
                and m['abstract'] == (m['code_sha256'] is None), 'Inconsistent JNA method ID')
    require(len(fields) == len({(f['class_id'], f['index']) for f in fields}) == 5 and
            all(f['width'] == 8 and f['offset'] >= 0 and f['class_id'] == owners[f['owner']] for f in fields),
            'Incomplete JNA field IDs')
    ctor, = [m for m in methods if (m['owner'], m['name'], m['descriptor']) == ('Pointer', '<init>', '(J)V')]
    peer, = [f for f in fields if (f['owner'], f['name'], f['descriptor']) == ('Pointer', 'peer', 'J')]
    require(not ctor['abstract'] and not ctor['static'], 'Pointer(long) must be concrete')
    return ctor, peer


def tables(proof):
    ctor, peer = validate(proof)
    entry = proof['entry']
    data = {'boom_java_class_roots', 'boom_java_class_pool', 'boom_heap_ptr', f"boom_trace_method{entry['method']}"}
    procs = {'boom_class_ensure32', 'boom_java_class_load', 'boom_object_new'}
    lines = ['.const']

    def label(key):
        lines.extend(['ALIGN 8', f'PUBLIC jna_id_{key}', f'jna_id_{key} LABEL BYTE'])

    def cell(r):
        name = f"boom_s{r['class_id']}_{r['index']}"
        data.add(name)
        return name

    label('size_fields')
    for row in proof['sizes']:
        lines.append(f'QWORD OFFSET {cell(row)}')
    label('classes')
    for row in proof['classes']:
        cid = row['class_id']
        data.add(f'boom_class{cid}')
        lines.extend([f'DWORD {cid},0', f'QWORD OFFSET boom_class{cid},OFFSET boom_java_class_roots+{cid*8}'])
    label('methods')
    for row in proof['methods']:
        uid = row['method']
        lines.append(f"DWORD {uid},{row['class_id']},{row['access']},0")
        if row['abstract']:
            lines.append('QWORD 0')
        else:
            procs.add(f'boom_m{uid}')
            lines.append(f'QWORD OFFSET boom_m{uid}')
    label('fields')
    for row in proof['fields']:
        cid = row['class_id']
        data.add(f'boom_layout{cid}')
        lines.extend([f"DWORD {cid},{row['offset']},{row['width']},{row['index']}",
                      f'QWORD OFFSET boom_layout{cid}'])
    label('ffi_types')
    for row in {r['storage']: r for r in proof['types']}.values():
        lines.extend([f"QWORD {row['size']}", f"WORD {row['alignment']},{row['kind']}", 'DWORD 0', 'QWORD 0'])
    label('pointer_fields')
    for row, desc in zip(proof['pointers'], proof['types'], strict=True):
        lines.append(f"QWORD OFFSET {cell(row)},OFFSET jna_id_ffi_types+{24 * desc['storage']}")
    lines.extend([f"JID_POINTER_CTOR TEXTEQU <boom_m{ctor['method']}>",
                  f"JID_POINTER_LAYOUT TEXTEQU <boom_layout{peer['class_id']}>",
                  f"JID_PEER_OFFSET EQU {peer['offset']}"])
    for kind, key in zip(('CLASS', 'METHOD', 'FIELD', 'POINTER'), ('classes', 'methods', 'fields', 'pointers')):
        lines.append(f'JID_{kind}_COUNT EQU {len(proof[key])}')
    return data, procs, '\n'.join(lines) + '\n'


def project(previous, proof):
    data, procs, block = tables(proof)
    header = 'option casemap:none\n'
    require(previous.startswith(header) and previous.endswith('\nEND\n') and SERVICE not in previous
            and all(k.read_text('utf8') in previous for k in J.KERNELS), 'Expected the complete JNA library')
    imports = []
    for names, kind in ((data, 'BYTE'), (procs, 'PROC')):
        for name in sorted(names):
            line = f'EXTERN {name}:{kind}\n'
            if f'EXTERN {name}:' in previous:
                require(previous.count(line) == 1, 'Conflicting ID import')
            else:
                imports.append(line)
    entry = proof['entry']
    uid = entry['method']
    adapter = J.R.native_adapter(uid, entry['class_id'], J.MODULE, SERVICE, entry['operation'])
    extra = block + KERNEL.read_text('utf8') + f'\nPUBLIC boom_m{uid},boom_m{uid}_native\n' + adapter
    result = header + ''.join(imports) + previous[len(header):-4] + extra + 'END\n'
    require(result.replace(header + ''.join(imports), header, 1).replace(extra, '', 1) == previous,
            'Original library projection must be reversible')
    return result


def install(selection, proof, reference, retirement):
    """Replace only the observed call after its canonical diagnostic has been retired."""
    validate(proof)
    entry = proof['entry']
    uid = str(entry['method'])
    symbol = 'boom_m' + uid
    natives = selection['selected_runtime_provider_natives']
    stops = set(selection['unprovided_diagnostic_symbols'])
    require(uid not in natives and uid not in selection['selected_methods'] and symbol in stops
            and [(r['symbol'], r['row']) for r in retirement['retired']] == [(symbol, entry['diagnostic_row'])],
            'Wrong native retirement')
    updated = dict(natives)
    updated[uid] = dict(entry, family='jna_init_ids', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=updated,
                unprovided_diagnostic_symbols=sorted(stops - {symbol}))
