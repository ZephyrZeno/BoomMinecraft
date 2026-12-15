"""Check both sides of a JNA primitive ByReference setter in the linked Win64 image."""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('setter_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = load('original-call-path-linked')
ENTRIES = load('original-dispatch-entries-linked')
DIRECTORY = load('original-method-group-linked')
require = CALLS.require
BASE = 'com/sun/jna/'
POINTER = BASE + 'Pointer'
MEMORY = BASE + 'Memory'
SCALARS = {'Int': ('I', 27), 'Byte': ('B', 27), 'Short': ('S', 27), 'Long': ('J', 31),
           'Float': ('F', 35), 'Double': ('D', 39)}


def shape(owner, setter, calls):
    """Only admit getPointer().setX(0L, value) on the original primitive wrapper."""
    scalar = next((k for k in SCALARS if owner == BASE + 'ptr/' + k + 'ByReference'), None)
    require(scalar is not None, 'Unsupported scalar wrapper')
    field, load_value = SCALARS[scalar]
    require(setter['name'] == 'setValue' and setter['descriptor'] == f'({field})V'
            and not setter['access'] & 0x508 and setter['emitted_PCs'] == [0, 1, 4, 5, 6, 9]
            and [c['PC'] for c in calls] == [1, 6], 'Setter signature or instruction boundaries differ')
    expected = [(owner, 'getPointer', '()L' + POINTER + ';'), (POINTER, 'set' + scalar, '(J' + field + ')V')]
    for call, (symbolic, name, desc) in zip(calls, expected, strict=True):
        require(call['caller'] == setter['UID'] and call['opcode'] == 182 and 0 < call['constant'] <= 65535
                and call['member'] == dict(owner=symbolic, name=name, descriptor=desc, interface=False),
                'Different pointer accessor or store')
    code = (b'\x2a\xb6' + calls[0]['constant'].to_bytes(2, 'big') + bytes([9, load_value, 182])
            + calls[1]['constant'].to_bytes(2, 'big') + b'\xb1')
    require(bytes.fromhex(setter['Code_hex']) == code, 'Changed offset, receiver or value')
    return scalar


def target(table, receiver):
    hits = [r for r in table['rows'] if r['receiver'] == receiver]
    require(len(hits) == 1 and hits[0]['error'] == 0 and hits[0]['target'] is not None,
            'Expected a unique executable receiver')
    return hits[0]['target']


def plan(previous, selection, inputs, replay, request, dispatch):
    """Collect the original constructor call and both new virtual sites without trimming tables."""
    require(inputs['verified'] and dispatch['verified'] and dispatch['projection']['verified']
            and not dispatch['projection']['receiver_pruning'] and len(replay['original_methods']) == 1
            and len(request['original_method_roots']) == 1, 'Expected one original setter')
    setter = replay['original_methods'][0]
    root = request['original_method_roots'][0]
    uid, owner = setter['UID'], root['Class']
    scalar = shape(owner, setter, request['calls'])
    require(root['UID'] == uid and root['Code_SHA256'] == setter['Code_SHA256']
            and str(uid) not in previous['selected_methods'] and str(uid) in selection['selected_methods']
            and 'boom_m' + str(uid) in previous['unprovided_diagnostic_symbols']
            and 'boom_m' + str(uid) not in selection['unprovided_diagnostic_symbols'],
            'Setter must replace an original diagnostic')
    classes = inputs['classes']

    def selected(class_name, method, descriptor, ident):
        cls = classes[class_name]['cls']
        row = selection['selected_methods'][str(ident)]
        require(cls['name'] == class_name and cls['origin']['loader'] == 'vanilla-application'
                and row['class_id'] == cls['id'] and row['source_sha256'] == cls['origin']['sha256']
                and row['name'] == method and row['descriptor'] == descriptor,
                'Dispatch destination differs from the selected original')
        return row

    current = selected(owner, 'setValue', setter['descriptor'], uid)
    require(current['code_sha256'] == setter['Code_SHA256'], 'Different selected setter body')
    site = dispatch['incoming_site']
    label, key = site['label'], str(site['table'])
    table = selection['selected_dispatch_tables'][key]
    require(site == previous['selected_dispatch_sites'][label] and site['resolved_method'] == uid
            and table == previous['selected_dispatch_tables'][key] and target(table, setter['Class']) == uid,
            'Incoming constructor site or table changed')
    incoming = dict(tables={key: table}, sites={label: site}, selected_calls=[],
                    unselected_calls=[], execution_inferred=False)
    for caller in site['caller_methods']:
        rows = [m for m in classes[owner]['rows'] if m['UID'] == caller]
        require(len(rows) == 1 and rows[0]['name'] == '<init>', 'Unexpected constructor caller')
        code = selected(owner, '<init>', rows[0]['descriptor'], caller)
        positions = [e['pc'] for e in rows[0]['calls'] if e['cp'] == site['constant'] and e['opcode'] == 182
                     and e['member'] == dict(owner=owner, name='setValue', descriptor=setter['descriptor'],
                                             interface=False)]
        require(positions, 'Missing original constructor call')
        incoming['selected_calls'].append(dict(UID=caller, PCs=positions, label=label, Code_SHA256=code['code_sha256']))
    outgoing = dispatch['qualified']
    path = CALLS.project(selection, incoming, outgoing, retained_tables=dispatch['projection']['retained_tables'])
    require([(s['caller'], s['PC']) for s in outgoing] == [(uid, 1), (uid, 6)],
            'Incomplete original setter calls')
    getter, write = [path['tables'][str(s['table'])] for s in outgoing]
    resolve = target(getter, setter['Class'])
    inherited = outgoing[0]['inherited']
    require(inherited['method'] == resolve and inherited['selected'], 'Missing inherited getPointer')
    selected(BASE + 'PointerType', 'getPointer', '()L' + POINTER + ';', resolve)
    targets = {}
    for name in [POINTER, MEMORY]:
        ident = target(write, classes[name]['cls']['id'])
        selected(name, 'set' + scalar, request['calls'][1]['member']['descriptor'], ident)
        targets[name] = ident
    require(len(set(targets.values())) == 2, 'Missing Memory override')
    return dict(uid=uid, access=setter['access'], path=path, inherited=resolve, stores=targets,
                symbols=sorted(set(path['symbols']) | {'boom_mhn_call_target_pool', 'boom_m' + str(uid)}))


def verify(image, symbols, materialized, directory, selection, proof):
    uid = proof['uid']
    entry, = DIRECTORY.verify(image, symbols, directory, [uid], selection['selected_methods'])
    frames = {row[0] for row in materialized['runtime_functions']}
    kind = ENTRIES.instance_entry(image, symbols, uid, proof['access'], frames)
    route = CALLS.verify(image, symbols, proof['path'], materialized)
    return dict(verified=True, uid=uid, entry=entry, kind=kind, routes=route, inherited=proof['inherited'],
                stores=proof['stores'], execution_inferred=False)
