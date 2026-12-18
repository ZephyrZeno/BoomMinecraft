"""Build a complete linked-call check for a replay with direct and late-bound invokes."""
import hashlib
import importlib.util
from pathlib import Path


_spec = importlib.util.spec_from_file_location('linked_call_source', Path(__file__).with_name('original-entry-call-batch.py'))
SOURCE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SOURCE)
IR = SOURCE.IR


def require(ok, message):
    if not ok:
        raise ValueError(message)


def plan(method, calls, sites, selected):
    """Keep each PC even when multiple invocations use the same constant-pool entry."""
    return _plan(method, calls, sites, selected, {})


def batch(methods, calls, sites, previous, added):
    """Resolve calls between replayed methods without treating them as older entries."""
    return _batch(methods, calls, sites, previous, added, frozenset())


def expanded(sources, request, methods, sites, previous, added):
    """Rebuild calls from original Code, including initializers added during selection.

    Only fresh member resolution can establish a direct invokevirtual. A label
    or a target ID supplied by an earlier call plan is insufficient.
    """
    roots = request['original_method_roots']
    require(request['verified'] and roots and not request['deferred_UIDs']
            and request['dispatch_rows_pruned'] is False, 'Incomplete entry request')
    by_uid = {m['UID']: m for m in methods}
    ids = [row['UID'] for row in roots]
    require(len(by_uid) == len(methods) and len(ids) == len(set(ids)) and set(ids) <= by_uid.keys(),
            'Duplicate or missing original method')
    targets = []
    for uid in ids + sorted(by_uid.keys() - set(ids)):
        method = by_uid[uid]
        cid = method['Class']
        require(type(cid) is int and 0 <= cid < len(sources.classes), 'Invalid original class ID')
        cls = sources.classes[cid]
        require(cls['id'] == cid and cls['method_ids'].count(uid) == 1, 'Different original caller')
        item, _, body = SOURCE._method(sources, cls, cls['method_ids'].index(uid), previous)
        require(body and body['bytes'] == bytes.fromhex(method['Code_hex'])
                and item['origin']['sha256'] == method['Class_SHA256']
                and all(item[k] == method[k] for k in ('access', 'name', 'descriptor', 'Code_SHA256')),
                'Replayed caller differs from original Code')
        targets.append(item)
    walk = SOURCE.discover_roots(sources, dict(selected_methods=previous), targets, max_methods=len(methods))
    require(not walk['deferred_UIDs'] and walk['original_method_roots'][:len(roots)] == roots,
            'Incomplete expanded method selection')
    original = set(ids)
    calls = walk['calls']
    require([c for c in calls if c['caller'] in original] == request['calls'],
            'Original entry calls changed during selection')
    direct = {(c['caller'], c['PC']) for c in calls
              if c['opcode'] == 182 and c['kind'] in ('original-code', 'selected')}
    return _batch(methods, calls, sites, previous, added, direct)


def _batch(methods, calls, sites, previous, added, direct):
    peers = {m['UID']: m for m in methods}
    require(peers and len(peers) == len(methods) and set(added) == {str(k) for k in peers},
            'Incomplete or duplicate method set')
    by_caller = {uid: [] for uid in peers}
    for uid, method in peers.items():
        row = added[str(uid)]
        require(str(uid) not in previous and row['class_id'] == method['Class']
                and row['name'] == method['name'] and row['descriptor'] == method['descriptor']
                and row['source_sha256'] == method['Class_SHA256']
                and row['code_sha256'] == method['Code_SHA256'], 'Different replayed method')
    for call in calls:
        require(call['caller'] in peers, 'Unknown caller')
        by_caller[call['caller']].append(call)
    plans, used = {}, set()
    for uid, method in peers.items():
        local = {b['label']: sites[b['label']] for b in method['bindings']
                 if b['kind'] == 'virtual_dispatch' and b['label'] in sites}
        used.update(local)
        plans[uid] = _plan(method, by_caller[uid], local, previous, peers, direct)
    require(used == sites.keys(), 'Unused batch dispatch site')
    return plans


def _plan(method, calls, sites, selected, peers, direct=frozenset()):
    uid, cid = method['UID'], method['Class']
    code = bytes.fromhex(method['Code_hex'])
    require(hashlib.sha256(code).hexdigest() == method['Code_SHA256'], 'Changed original method bytes')
    ops = list(IR.stream(code))
    require([i['pc'] for i in ops] == method['emitted_PCs'], 'Incomplete method trace')
    invokes = [i for i in ops if 182 <= i['opcode'] <= 186]
    require(len(invokes) == len(calls) and (calls or peers), 'Expected one record per original call')
    bindings = {}
    for binding in method['bindings']:
        if binding['kind'] == 'virtual_dispatch':
            label = binding['label']
            require(bindings.setdefault(label, binding) == binding, 'Conflicting dispatch binding')
    used, result = set(), []
    for op, call in zip(invokes, calls, strict=True):
        pc, opcode = op['pc'], op['opcode']
        cp = int.from_bytes(code[pc + 1:pc + 3], 'big')
        member = call['member']
        require((call['caller'], call['PC'], call['opcode'], call['constant']) == (uid, pc, opcode, cp),
                'Different caller, PC or constant')
        direct_virtual = opcode == 182 and (uid, pc) in direct
        if opcode in (182, 185) and not direct_virtual:
            kind = 'interface-dispatch' if opcode == 185 else 'virtual-dispatch'
            label = f'boom_batch_call_{cid}_{cp}_{opcode}'
            require(call['kind'] == kind and label in bindings and label in sites, 'Missing dispatch site')
            site, binding = sites[label], bindings[label]
            require(uid in site['caller_methods'] and site['class_sha256'] == method['Class_SHA256']
                    and binding['caller_method'] == uid and binding['caller_class'] == cid
                    and binding['constant'] == cp and binding['opcode'] == opcode
                    and site['descriptor'] == member['descriptor'] and site['diagnostic'] is None
                    and site['dispatch']['interface'] == member['interface'] == (opcode == 185)
                    and all(binding[k] == site[k] for k in ('label', 'caller_class', 'constant', 'opcode',
                                                            'descriptor', 'dispatch', 'resolved_method')),
                    'Wrong dispatch descriptor or receiver constraint')
            if 'target' in call:
                require(call['target'] == site['resolved_method'], 'Wrong resolved declaration')
            used.add(label)
        elif (opcode in (183, 184) or direct_virtual) and call['kind'] == 'original-code':
            target = peers.get(call['target'])
            require(target and target['Class'] == call['defining_class'] and target['name'] == member['name']
                    and target['descriptor'] == member['descriptor']
                    and bool(target['access'] & 8) == (opcode == 184)
                    and target['name'] != '<clinit>' and (target['name'] != '<init>' or opcode == 183),
                    'Incompatible replayed callee')
            label = 'boom_m' + str(call['target'])
        else:
            require((opcode in (183, 184) or direct_virtual) and call['kind'] == 'selected',
                    'Unsupported direct call')
            row = selected.get(str(call['target']))
            require(row and row['class_id'] == call['defining_class'] and row['name'] == member['name']
                    and row['descriptor'] == member['descriptor'], 'Different direct target')
            label = 'boom_m' + str(call['target'])
        result.append(dict(call, label=label, end_PC=pc + (5 if opcode == 185 else 3)))
    require(used == bindings.keys() == sites.keys(), 'Unexpected or unused dispatch site')
    return result
