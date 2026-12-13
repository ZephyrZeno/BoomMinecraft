"""Prepare original Java bodies and field identities required by JNA Native.initIDs."""
from collections import Counter
import hashlib
import importlib.util
from pathlib import Path
import re


spec = importlib.util.spec_from_file_location('init_jna', Path(__file__).with_name('jna-dispatch-source.py'))
J = importlib.util.module_from_spec(spec)
spec.loader.exec_module(J)
B = J.load('original-entry-call-batch')
require = J.require
POINTER = 'Lcom/sun/jna/Pointer;'


def inventory(dispatch):
    """Read the pinned native declarations, keeping static, instance and abstract IDs separate."""
    require(hashlib.sha256(dispatch).hexdigest() == J.SOURCES['dispatch.c'], 'Unexpected JNA dispatch source')
    start = 'Java_com_sun_jna_Native_initIDs(JNIEnv *env, jclass cls) {'
    source = dispatch.decode('utf8')
    require(source.count(start) == 1, 'Expected one native initializer')
    body = source.split(start, 1)[1].split('\n}', 1)[0]
    names = dict(re.findall(r'LOAD_CREF\(env, (\w+), "([^"]+)"\)', body))
    names.update(Native=J.OWNER, FFITypes=re.search(r'#define CFFITYPE "([^"]+)"', body)[1])
    requests = re.findall(r'LOAD_([MF])ID\(env, \w+, class(\w+),\s+"([^"]+)", "([^"]+)"\)', body)
    static = re.findall(r'GetStaticMethodID\(env, class(\w+),\s+"([^"]+)", "([^"]+)"\)', body)
    requests += [('S', *item) for item in static]
    fields = re.findall(r'"([a-z0-9]+)"', body.split('const char* fields[] = {', 1)[1].split('};', 1)[0])
    types = re.findall(r'&ffi_type_([a-z0-9]+)', body.split('ffi_type* types[] = {', 1)[1].split('};', 1)[0])
    require(len(names) == len(set(names.values())) == 15 and len(set(requests)) == 24
            and Counter(r[0] for r in requests) == dict(M=8, S=11, F=5)
            and len(set(fields)) == len(fields) == 13 and types == fields, 'JNA initIDs inventory differs')
    return names, requests, fields


def field(raw, name, descriptor, static):
    rows = [i for i, f in enumerate(raw.fields) if (f['name'], f['descriptor']) == (name, descriptor)]
    require(len(rows) == 1 and bool(raw.fields[rows[0]]['access'] & 8) == static, 'JNA field identity differs')
    return rows[0]


def call_site(raw, initializer, version):
    code = raw.code(initializer)
    require(initializer['name'] == '<clinit>' and initializer['descriptor'] == '()V'
            and initializer['access'] & 8 and code, 'Original Native initializer required')
    sites = J.abi_sites(raw, code['bytes'], version)
    ops = list(J.I.stream(code['bytes']))
    hits = [(i, op) for i, op in enumerate(ops) if op['opcode'] == 184 and
            raw.member(op['operand']['Constant']) == dict(owner=J.OWNER, name='initIDs',
                                                           descriptor='()V', interface=False)]
    require(len(hits) == 1 and hits[0][0] >= 2, 'Expected one Native.initIDs call')
    pos, call = hits[0]
    require(ops[pos-2]['pc'] == sites['sizeof'][-1]['PC'] and ops[pos-1]['opcode'] == 179,
            'Native.initIDs must follow the final ABI field store')
    return dict(PC=call['pc'], CP=call['operand']['Constant'], opcode=184)


def discover(sources, selection, stop, dispatch, binding, *, max_methods=None):
    """Resolve the pinned Java dependencies without synthesizing entry stops for callback bodies."""
    names, requests, ffi = inventory(dispatch)
    J.validate(binding)
    require(stop['verified'] and not stop['next_is_original_Java_Code_gap'] and stop['target']['Class'] == J.OWNER,
            'Original Native.initIDs observation required')
    selected = selection['selected_methods']
    classes = {row['class_id']: row for row in selection['selected_classes']}
    owners, raw, states, roots = {}, {}, {}, []
    for key, name in names.items():
        cls = sources.lookup('vanilla-application', name)
        require(cls and cls['name'] == name and cls['origin']['loader'] == 'vanilla-application'
                and cls['origin']['source_id'] == J.JAR and not cls['origin'].get('generated'),
                'Pinned JNA application class required')
        owners[key] = cls
        src = raw[key] = sources.raw(cls)
        cid = cls['id']
        require(src.name == name and src.access == cls['access'] and len(src.methods) == len(cls['method_ids'])
                and (cid not in classes or classes[cid]['source_sha256'] == cls['origin']['sha256']),
                'JNA class identity differs')
        init = [i for i, method in enumerate(src.methods) if method['name'] == '<clinit>']
        require(len(init) <= 1, 'Ambiguous class initializer')
        item = None
        if init:
            item, _, code = B._method(sources, cls, init[0], selected)
            require(code and item['descriptor'] == '()V' and item['access'] & 8, 'Invalid class initializer')
            if not item['already_selected_Code']:
                roots.append(item)
        states[key] = dict(class_id=cid, name=name, selected=cid in classes, initializer=item)

    cls = owners['Native']
    init = states['Native']['initializer']
    require(init and init['already_selected_Code'] and cls['id'] == binding['caller']
            and init['UID'] == binding['initializer']['method'], 'Wrong Native caller')
    initializer = raw['Native'].methods[cls['method_ids'].index(init['UID'])]
    site = call_site(raw['Native'], initializer, binding['release']['version'])
    target = stop['target']
    require(cls['method_ids'].count(target['UID']) == 1, 'Wrong native method ID')
    actual, _, code = B._method(sources, cls, cls['method_ids'].index(target['UID']), selected)
    diag = stop['diagnostic']
    symbol = 'boom_m' + str(actual['UID'])
    require(actual == target and code is None and (actual['name'], actual['descriptor'], actual['access'])
            == ('initIDs', '()V', 266) and diag['canonical_symbol'] == symbol
            and diag['DWORDs'] == [diag['row'], 2, cls['id'], actual['UID'], site['CP'], site['opcode']]
            and symbol in selection['unprovided_diagnostic_symbols']
            and str(actual['UID']) not in selection['selected_runtime_provider_natives'],
            'Native diagnostic or source declaration differs')
    for entry in binding['entries']:
        ref = selection['selected_runtime_provider_natives'][str(entry['method'])]
        require(all(ref[k] == v for k, v in entry.items()), 'ABI adapter selection differs')

    methods, fields, pointers = [], [], []
    for kind, key, name, desc in requests:
        cls, src = owners[key], raw[key]
        if kind == 'F':
            index = field(src, name, desc, False)
            fields.append(dict(owner=key, class_id=cls['id'], index=index, name=name, descriptor=desc))
            continue
        matches = [i for i, m in enumerate(src.methods) if (m['name'], m['descriptor']) == (name, desc)]
        require(len(matches) == 1, 'Missing or ambiguous JNA method')
        item, _, body = B._method(sources, cls, matches[0], selected)
        require(bool(item['access'] & 8) == (kind == 'S') and (body or item['access'] & 0x400),
                'JNA static, instance or abstract method mismatch')
        methods.append(dict(owner=key, method=item, abstract=body is None, static=kind == 'S'))
        if body and not item['already_selected_Code']:
            roots.append(item)
    for name in ffi:
        index = field(raw['FFITypes'], 'ffi_type_' + name, POINTER, True)
        pointers.append(dict(name=name, class_id=owners['FFITypes']['id'], index=index))
    plan = B.discover_roots(sources, selection, roots, max_methods=max_methods) if roots else dict(
        verified=True, original_method_roots=[], deferred_UIDs=[], calls=[],
        source_only=True, compiled=False, linked=False, executed=False, full_game_ready=False)
    return dict(plan, native=actual, site=site, classes=states, methods=methods, fields=fields,
                pointer_fields=pointers, required_root_UIDs=[row['UID'] for row in roots],
                missing_class_ids=[v['class_id'] for v in states.values() if not v['selected']],
                native_implemented=False)
