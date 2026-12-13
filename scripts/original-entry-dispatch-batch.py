"""Expand a verified virtual call into related original methods on the same provider.

The observed target identifies a declaring class, not a unique run-time type.
Use the receiver rows of the original tables only to discover additional Code
requests. Never change the tables or resolve a future call to a single target.
"""
from collections import deque
import importlib.util
from pathlib import Path


def _reader():
    path = Path(__file__).with_name('original-entry-call-batch.py')
    spec = importlib.util.spec_from_file_location('dispatch_entry_calls', path)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    return reader


CALLS = _reader()
require = CALLS.require


def _original(sources, item, selected):
    cls = sources.lookup(item['origin']['loader'], item['Class'])
    require(cls and cls['id'] == item['ClassID'] and cls['method_ids'].count(item['UID']) == 1,
            'Original method owner mismatch')
    slot = cls['method_ids'].index(item['UID'])
    actual, raw, code = CALLS._method(sources, cls, slot, selected)
    require(code is not None and item == actual, 'Expected exact original Class and Code')
    return cls, slot, raw, code


def _receivers(table):
    result = {}
    for row in table['rows']:
        receiver, target = row['receiver'], row['target']
        require(type(receiver) is int and receiver >= 0 and receiver not in result,
                'Invalid or duplicate receiver')
        if target is not None:
            require(type(target) is int and target >= 0 and row['error'] == 0,
                    'Invalid receiver target')
        result[receiver] = target
    return result


def _sites(sources, selection, caller, raw, names, owner):
    """Check candidate virtual sites against the original caller and declaration."""
    for label, site in selection['selected_dispatch_sites'].items():
        if site['caller_class'] != caller['ClassID'] or site['opcode'] != 182:
            continue
        constant = site['constant']
        member = raw.member(constant)
        if member['owner'] != owner or member['name'] not in names:
            continue
        require(label == site['label'] == f"boom_batch_call_{caller['ClassID']}_{constant}_182"
                and site['class_sha256'] == caller['origin']['sha256']
                and member['descriptor'] == site['descriptor'] and not member['interface'],
                'Call site differs from the locked constant pool')
        callers = site['caller_methods']
        require(callers and len(callers) == len(set(callers)), 'Missing or duplicate caller')
        cls = sources.lookup(caller['origin']['loader'], caller['Class'])
        for uid in callers:
            require(uid in cls['method_ids'], 'Virtual site has an unrelated caller')
            item, _, body = CALLS._method(sources, cls, cls['method_ids'].index(uid),
                                         selection['selected_methods'])
            require(item['already_selected_Code'] and body and any(
                    op['opcode'] == 182 and op['operand']['Constant'] == constant
                    for op in CALLS.IR.stream(body['bytes'])), 'No matching invocation in selected Code')
        dispatch = site['dispatch']
        declared = sources.lookup(caller['origin']['loader'], owner)
        require(declared and declared['id'] == dispatch['symbolic_owner'] == dispatch['resolved_owner']
                and not dispatch['interface'], 'Direct virtual declaration required')
        slot = dispatch['resolved_index']
        require(type(slot) is int and 0 <= slot < len(declared['method_ids'])
                and declared['method_ids'][slot] == site['resolved_method'], 'Invalid declaration slot')
        method = sources.raw(declared).methods[slot]
        require((method['name'], method['descriptor']) == (member['name'], member['descriptor'])
                and not method['access'] & 0xA, 'Expected an instance method')
        table = selection['selected_dispatch_tables'][str(site['table'])]
        require(table['id'] == site['table'] and table['resolved_method'] == site['resolved_method']
                and not table['interface'], 'Wrong dispatch table')
        yield site, member, _receivers(table)


def _seeds(sources, selection, stop, related_names):
    require(stop.get('verified') is True and stop.get('next_is_original_Java_Code_gap') is True
            and selection['dispatch_rows_pruned'] is False, 'Original stop and unpruned tables required')
    selected = selection['selected_methods']
    target, context = stop['target'], stop['original_Context']
    u = target['UID']
    require(type(u) is int and u >= 0 and stop['diagnostic']['canonical_symbol'] == f'boom_m{u}'
            and not target['already_selected_Code'], 'Wrong dispatch stop or already selected target')
    provider, slot, _, _ = _original(sources, target, selected)
    caller = stop['caller']['original']
    _, _, raw, code = _original(sources, caller, selected)
    require(caller['already_selected_Code'] and caller['UID'] == context['UID'], 'Wrong selected caller')
    op = next((op for op in CALLS.IR.stream(code['bytes']) if op['pc'] == context['PC']), None)
    require(op and op == stop['caller']['operation'] and op['opcode'] == 182, 'Virtual invocation required')
    constant = op['operand']['Constant']
    member = raw.member(constant)
    require(member == stop['caller']['member'] and member['name'] == target['name']
            and member['descriptor'] == target['descriptor'], 'Observed target signature mismatch')
    names = {member['name'], *related_names}
    sites = list(_sites(sources, selection, caller, raw, names, member['owner']))
    anchor = [rows for site, _, rows in sites if site['constant'] == constant
              and caller['UID'] in site['caller_methods']]
    require(len(anchor) == 1, 'Original call site not found')
    receivers = {r for r, uid in anchor[0].items() if uid == u}
    require(receivers, 'Observed target absent from original receiver rows')
    slots = {uid: i for i, uid in enumerate(provider['method_ids'])}
    require(len(slots) == len(provider['method_ids']), 'Duplicate provider method UID')
    seeds = {u: slot}
    evidence = []
    for site, ref, rows in sites:
        for uid in sorted({rows.get(r) for r in receivers} & slots.keys()):
            item, _, body = CALLS._method(sources, provider, slots[uid], selected)
            require((item['name'], item['descriptor']) == (ref['name'], ref['descriptor'])
                    and not item['access'] & 0xA, 'Receiver points at another signature')
            if body is None or item['already_selected_Code']:
                continue
            seeds[uid] = slots[uid]
            evidence.append(dict(site=site['label'], table=site['table'], UID=uid,
                                 receivers=sorted(r for r in receivers if rows.get(r) == uid)))
    ordered = [u, *sorted(set(seeds) - {u})]
    return [(provider, seeds[uid]) for uid in ordered], evidence


def discover(sources, selection, stop, *, related_names=(), max_methods=None):
    """Batch sibling entry points, then follow only statically known direct calls."""
    require(max_methods is None or type(max_methods) is int and max_methods > 0,
            'Positive batch size required')
    require(not isinstance(related_names, str), 'Pass method names as a collection')
    seeds, evidence = _seeds(sources, selection, stop, related_names)
    selected = selection['selected_methods']
    queue = deque(seeds)
    seen = {cls['method_ids'][slot]: (cls['id'], slot) for cls, slot in seeds}
    roots, calls = [], []
    while queue and (max_methods is None or len(roots) < max_methods):
        cls, slot = queue.popleft()
        item, raw, code = CALLS._method(sources, cls, slot, selected)
        require(code is not None and not item['already_selected_Code'], 'Expected unselected original Code')
        roots.append(dict(item, loader=item['origin']['loader'], owner=item['Class']))
        for op in CALLS.IR.stream(code['bytes']):
            if op['opcode'] not in (182, 183, 184, 185, 186):
                continue
            edge, child = CALLS._resolve(sources, selected, item, raw, op)
            calls.append(dict(edge, caller=item['UID']))
            if child is None:
                continue
            owner, index = child
            key = (owner['id'], index)
            if edge['target'] in seen:
                require(seen[edge['target']] == key, 'Ambiguous original method UID')
            else:
                seen[edge['target']] = key
                queue.append(child)
    return dict(verified=True, original_method_roots=roots, calls=calls, dispatch_sources=evidence,
                deferred_UIDs=[cls['method_ids'][slot] for cls, slot in queue],
                source_only=True, compiled=False, linked=False, executed=False, full_game_ready=False)
