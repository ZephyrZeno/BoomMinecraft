"""Build a complete linked-call check for a replay with direct and late-bound invokes."""
import hashlib
import importlib.util
from pathlib import Path


_spec = importlib.util.spec_from_file_location('linked_call_ir', Path(__file__).with_name('verify-translation-ir.py'))
IR = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(IR)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def plan(method, calls, sites, selected):
    """Keep each PC even when multiple invocations use the same constant-pool entry."""
    return _plan(method, calls, sites, selected, {})


def batch(methods, calls, sites, previous, added):
    """Resolve calls between replayed methods without treating them as older entries."""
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
        plans[uid] = _plan(method, by_caller[uid], local, previous, peers)
    require(used == sites.keys(), 'Unused batch dispatch site')
    return plans


def _plan(method, calls, sites, selected, peers):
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
        if opcode in (182, 185):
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
        elif opcode in (183, 184) and call['kind'] == 'original-code':
            target = peers.get(call['target'])
            require(target and target['Class'] == call['defining_class'] and target['name'] == member['name']
                    and target['descriptor'] == member['descriptor']
                    and bool(target['access'] & 8) == (opcode == 184)
                    and target['name'] != '<clinit>' and (target['name'] != '<init>' or opcode == 183),
                    'Incompatible replayed callee')
            label = 'boom_m' + str(call['target'])
        else:
            require(opcode in (183, 184) and call['kind'] == 'selected', 'Unsupported direct call')
            row = selected.get(str(call['target']))
            require(row and row['class_id'] == call['defining_class'] and row['name'] == member['name']
                    and row['descriptor'] == member['descriptor'], 'Different direct target')
            label = 'boom_m' + str(call['target'])
        result.append(dict(call, label=label, end_PC=pc + (5 if opcode == 185 else 3)))
    require(used == bindings.keys() == sites.keys(), 'Unexpected or unused dispatch site')
    return result
