"""Discover pending ThreadLocal bridges with allocation-based initializers.

Only consider the same package and defining loader as the observed class.
A peer is a compiler candidate, never evidence of execution.
"""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'thread_local_calls', Path(__file__).with_name('original-direct-virtual-batch.py'))
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)
B, require = Q.B, Q.require
BASE = 'java/lang/ThreadLocal'
ERASED = '()Ljava/lang/Object;'


def factory(raw, code):
    """Recognize a returned allocation, including the optional long argument and virtual call."""
    if not code or code['handlers']:
        return None
    data = code['bytes']
    if len(data) == 8 and data[4] == 183:
        pc, desc, tail = 4, '()V', None
    elif (len(data) == 17 and data[4] == 20 and data[7] == 183
          and data[10:13] == b'\x4c\x2b\xb6' and data[15] == 43):
        pc, desc, tail = 7, '(J)V', 12
        index = int.from_bytes(data[5:7], 'big')
        if not (0 < index < len(raw.cp) and raw.cp[index] and raw.cp[index][0] == 5):
            return None
    else:
        return None
    if data[0] != 187 or data[3] != 89 or data[-1] != 176:
        return None
    name = raw.class_name(int.from_bytes(data[1:3], 'big'))
    constructor = raw.member(int.from_bytes(data[pc+1:pc+3], 'big'))
    if constructor != dict(owner=name, name='<init>', descriptor=desc, interface=False):
        return None
    if tail is not None:
        ref = raw.member(int.from_bytes(data[tail+1:tail+3], 'big'))
        if ref['owner'] != name or ref['descriptor'] != '()V' or ref['interface'] or ref['name'].startswith('<'):
            return None
    return dict(allocation=name, constructor_PC=pc, virtual_PC=tail)


def pair(sources, cls, uid, selected):
    """Check that a synthetic bridge invokes its own covariant overload directly."""
    if cls['method_ids'].count(uid) != 1:
        return None
    bridge, raw, code = B._method(sources, cls, cls['method_ids'].index(uid), selected)
    if (raw.parent != BASE or bridge['name'] != 'initialValue' or bridge['descriptor'] != ERASED
            or bridge['access'] & 0x1048 != 0x1040 or bridge['already_selected_Code']
            or not code or code['handlers']):
        return None
    data = code['bytes']
    if len(data) != 5 or data[:2] != b'\x2a\xb6' or data[-1] != 176:
        return None
    op = list(B.IR.stream(data))[1]
    edge, target = B._resolve(sources, selected, bridge, raw, op)
    if (edge['kind'] != 'original-code' or target is None or target[0] != cls
            or edge['member']['name'] != 'initialValue' or edge['member']['interface']):
        return None
    method, _, body = B._method(sources, cls, target[1], selected)
    desc = method['descriptor']
    if desc == ERASED or not desc.startswith('()L') or not desc.endswith(';') or method['access'] & 0x48:
        return None
    shape = factory(raw, body)
    if not shape:
        return None
    call = next(op for op in B.IR.stream(body['bytes']) if op['pc'] == shape['constructor_PC'])
    ctor, _ = B._resolve(sources, selected, method, raw, call)
    if ctor['kind'] != 'selected':
        return None
    return dict(shape, bridge=bridge, implementation=method, constructor=ctor['target'])


def discover(sources, selection, stop):
    """Use the actual ThreadLocal.setInitialValue instruction and its full receiver table."""
    selected, target = selection['selected_methods'], stop['target']
    require(stop['verified'] and stop['next_is_original_Java_Code_gap']
            and not selection['dispatch_rows_pruned'] and not target['already_selected_Code'],
            'Expected original unselected Code and full dispatch')
    location = stop['context_location']
    caller, op = location['original'], location['operation']
    require(caller['Class'] == BASE and caller['name'] == 'setInitialValue' and caller['already_selected_Code']
            and op['opcode'] == 182 and location['member'] == dict(
                owner=BASE, name='initialValue', descriptor=ERASED, interface=False),
            'Expected a virtual ThreadLocal.initialValue call')
    host = sources.classes[caller['ClassID']]
    item, raw, code = B._method(sources, host, host['method_ids'].index(caller['UID']), selected)
    cp = op['operand']['Constant']
    require(item == caller and op in B.IR.stream(code['bytes']) and raw.member(cp) == location['member'],
            'Stale ThreadLocal caller')
    label = f"boom_batch_call_{caller['ClassID']}_{cp}_182"
    site = selection['selected_dispatch_sites'][label]
    table = selection['selected_dispatch_tables'][str(site['table'])]
    require(site['label'] == label and site['opcode'] == 182 and site['constant'] == cp
            and site['caller_class'] == caller['ClassID'] and site['class_sha256'] == caller['origin']['sha256']
            and site['caller_methods'].count(caller['UID']) == 1 and site['descriptor'] == ERASED
            and table['id'] == site['table'] and table['resolved_method'] == site['resolved_method']
            and not table['interface'] and not site['diagnostic'] and not table['diagnostic'],
            'Wrong ThreadLocal dispatch entry')
    package = target['Class'].rpartition('/')[0]
    loader = target['origin']['loader']
    pairs, seen = [], set()
    for row in table['rows']:
        cid, uid = row['receiver'], row['target']
        require(cid not in seen, 'Duplicate ThreadLocal receiver')
        seen.add(cid)
        if uid is None or str(uid) in selected:
            continue
        cls = sources.classes[cid]
        if (cls['origin']['loader'] != loader or cls['name'].rpartition('/')[0] != package
                or cls['origin'].get('generated') or uid not in cls['method_ids']):
            continue
        require(not row['error'], 'Conflicting ThreadLocal receiver result')
        candidate = pair(sources, cls, uid, selected)
        if candidate:
            pairs.append(candidate)
    pairs.sort(key=lambda p: p['bridge']['UID'] != target['UID'])
    require(pairs and pairs[0]['bridge'] == target, 'Observed initializer is outside the supported family')
    batch = B.discover_roots(sources, selection, [p['bridge'] for p in pairs], max_methods=512)
    roots = batch['original_method_roots']
    expected = {p[key]['UID'] for p in pairs for key in ('bridge', 'implementation')}
    require(len(expected) == len(roots) == len(pairs) * 2 and {r['UID'] for r in roots} == expected
            and not batch['deferred_UIDs'], 'Incomplete or expanded initializer group')
    sites, _ = Q._dispatch_layer(sources, selection, Q.V.I._cache(sources), roots, False, True)
    require([(s['caller'], s['PC']) for s in sites] ==
            [(p['implementation']['UID'], p['virtual_PC']) for p in pairs if p['virtual_PC'] is not None]
            and all(s['table_selected'] for s in sites), 'Unverified initializer side effects')
    return dict(batch, pairs=pairs, virtual_sites=sites, incoming_site=site,
                incoming_call=dict(caller=caller['UID'], PC=op['pc'], end_PC=op['next'], label=label),
                dispatch_rows_pruned=False, execution_inferred=False)
