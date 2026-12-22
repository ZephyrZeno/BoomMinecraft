"""Schedule the interface query after a view factory without narrowing receiver tables."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'view_entry', Path(__file__).with_name('original-entry-auto-batch.py'))
AUTO = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AUTO)
D = AUTO.ENTRY.DIAG
B = D.BATCH
J, C, require = B.Q.J, B.Q.B, D.require


def _method(sources, selected, cls, uid):
    require(cls and cls['method_ids'].count(uid) == 1, 'Unknown view method')
    return C._method(sources, cls, cls['method_ids'].index(uid), selected)


def _location(stop):
    """Failure rows are ordered by class ID. Only use a unique deepest frame."""
    failures = stop.get('failures', ())
    if not failures:
        return None
    depth = max(row['depth'] for row in failures)
    deepest = [row for row in failures if row['depth'] == depth]
    if len(deepest) != 1:
        return None
    failure, = deepest
    cid = failure['class_id']
    locations = stop['class_failure_locations']
    matches = [locations[k] for k in (cid, str(cid)) if k in locations]
    require(len(matches) == 1, 'Missing or ambiguous class failure location')
    return failure, matches[0]


def _consumer(sources, selection, stop, cache):
    """The adjacent instructions are scheduling evidence only, even for a reported class failure."""
    record = _location(stop)
    if record is None:
        return None
    failure, loc = record
    op = loc.get('operation') or {}
    member = loc.get('member') or {}
    target = stop['target']
    if (op.get('opcode') != 182 or op.get('pc') != 1 or member.get('name') != target['name']
            or member.get('descriptor') != target['descriptor'] or member.get('interface') is not False):
        return None
    host = loc['original']
    cls = sources.lookup(host['origin']['loader'], host['Class'])
    item, raw, body = _method(sources, selection['selected_methods'], cls, host['UID'])
    require(item == host and item['already_selected_Code'] and (failure['UID'], failure['PC']) ==
            (host['UID'], op['pc']), 'Different query caller or failure PC')
    if not body or body['handlers'] or host['descriptor'] != '()I' or host['access'] & 8:
        return None
    ops = list(C.IR.stream(body['bytes']))
    if [r['opcode'] for r in ops] != [42, 182, 185, 172]:
        return None
    require(ops[1] == op and member == raw.member(op['operand']['Constant']), 'Changed view instruction')
    edge, _ = C._resolve(sources, selection['selected_methods'], item, raw, op)
    if edge['kind'] != 'virtual-dispatch':
        return None
    incoming = J.V._site(sources, selection, cache, host, raw, op)
    query = J._interface_site(sources, selection, cache, host, raw, ops[2])
    if (not all(s['site_selected'] and s['table_selected'] for s in (incoming, query))
            or target['UID'] not in incoming['groups'] or query['member']['descriptor'] != '()I'
            or target['descriptor'] != '()L' + query['member']['owner'] + ';'):
        return None
    return incoming, query


def _receiver(sources, selected, root):
    """Accept a freshly constructed view capturing its enclosing object."""
    loader = root['origin']['loader']
    owner = sources.lookup(loader, root['Class'])
    method, raw, body = _method(sources, selected, owner, root['UID'])
    require(dict(method, owner=method['Class'], loader=loader) == root, 'Different factory source')
    if not body or body['handlers'] or method['access'] & 8:
        return None
    ops = list(C.IR.stream(body['bytes']))
    if [o['opcode'] for o in ops] != [187, 89, 42, 183, 176]:
        return None
    cls = sources.lookup(loader, raw.class_name(ops[0]['operand']['Constant']))
    if not cls or cls['access'] & 0x600 or cls['origin'].get('generated'):
        return None
    member = raw.member(ops[3]['operand']['Constant'])
    if member != dict(owner=cls['name'], name='<init>', interface=False,
                      descriptor='(L' + method['Class'] + ';)V'):
        return None
    edge, _ = C._resolve(sources, selected, method, raw, ops[3])
    require(edge['defining_class'] == cls['id'] and edge['kind'] in ('selected', 'original-code'),
            'Unknown view constructor')
    return cls, edge['target']


def _field_query(method, raw, body, member):
    if (not body or body['handlers'] or method['already_selected_Code'] or method['access'] & 0x52a
            or not method['access'] & 1 or method['name'] != member['name']
            or method['descriptor'] != member['descriptor'] or member['descriptor'] != '()I'):
        return None
    ops = list(C.IR.stream(body['bytes']))
    if (len(ops) < 4 or ops[0]['opcode'] != 42 or [o['opcode'] for o in ops[-2:]] != [185, 172]
            or any(o['opcode'] != 180 for o in ops[1:-2])):
        return None
    receiver = method['Class']
    for op in ops[1:-2]:
        field = raw.member(op['operand']['Constant'])
        desc = field['descriptor']
        if field['owner'] != receiver or not desc.startswith('L') or not desc.endswith(';'):
            return None
        receiver = desc[1:-1]
    call = ops[-2]
    forwarded = raw.member(call['operand']['Interface']['constant'])
    if forwarded == dict(member, owner=receiver):
        return call
    return None


def _companions(sources, selection, seed, incoming, query, cache):
    roots = {m['UID']: m for m in seed['original_method_roots']}
    source = seed['virtual_sites'][0]
    selected = selection['selected_methods']
    pending = set(selection['unprovided_diagnostic_symbols'])
    found, witnesses = {}, []
    for edge in seed['dispatch_sources']:
        if edge['site'] != source['site'] or edge['status'] != 'request':
            continue
        factory = roots[edge['UID']]
        if factory['descriptor'] != source['member']['descriptor']:
            continue
        allocation = _receiver(sources, selected, factory)
        if allocation is None:
            continue
        cls, constructor = allocation
        cid = cls['id']
        matches = [uid for uid, receivers in query['groups'].items() if cid in receivers]
        require(len(matches) <= 1, 'Ambiguous view receiver')
        if not matches or matches[0] not in cls['method_ids']:
            continue
        uid, = matches
        if uid in roots or f'boom_m{uid}' not in pending:
            continue
        method, raw, body = _method(sources, selected, cls, uid)
        call = _field_query(method, raw, body, query['member'])
        if not call:
            continue
        outgoing = J._interface_site(sources, selection, cache, method, raw, call)
        if not outgoing['table_selected']:
            continue
        require(found.setdefault(uid, method) == method, 'Inconsistent view query identity')
        witnesses.append(dict(caller=incoming['caller'], incoming=incoming['site'], factory=factory['UID'],
                              constructor=constructor, receiver=cid, query=query['site'], table=query['table'],
                              target=uid, outgoing=outgoing['site'], outgoing_table=outgoing['table']))
    return [found[k] for k in sorted(found)], witnesses


def expand(sources, selection, stop, seed, *, max_methods=512):
    """Retain every original request first. Add only independently selected interface bodies."""
    require(type(max_methods) is int and max_methods > 0, 'Expected positive method budget')
    target = stop['target']
    if (not seed.get('additional_virtual_ids') or seed['direct_method_ids'] != [target['UID']]
            or len(seed['virtual_sites']) != 1 or len(seed['original_method_roots']) >= max_methods
            or seed['pending_interface_targets'] or seed['required_interface_tables']):
        return None
    site, = seed['virtual_sites']
    if (site['caller'] != target['UID'] or not target['descriptor'].startswith('()L')
            or site['member']['descriptor'] != target['descriptor']):
        return None
    require(D.REPLAY.requests(stop, seed) == seed['compiler_requests'], 'Different initial requests')
    cache = J.V.I._cache(sources)
    pair = _consumer(sources, selection, stop, cache)
    if not pair:
        return None
    extra, witnesses = _companions(sources, selection, seed, *pair, cache)
    if not extra or len(extra) + len(seed['original_method_roots']) > max_methods:
        return None
    plan = B.partition(sources, selection, stop, max_methods=max_methods, reuse_virtual_tables=True,
                       extra_roots=extra, follow_final_calls=True)
    ids = [m['UID'] for m in extra]
    original = [m for m in plan['original_method_roots'] if m['UID'] not in ids]
    calls = [c for c in plan['calls'] if c['caller'] not in ids]
    require(original == seed['original_method_roots'] and calls == seed['calls']
            and plan['direct_method_ids'] == [target['UID'], *ids]
            and all(plan[k] == seed[k] for k in ('additional_virtual_ids', 'virtual_sites', 'dispatch_sources'))
            and not plan['pending_interface_targets'] and not plan['required_interface_tables'],
            'View query changed the initial method or receiver set')
    # Keep the original compilation order even though partition walks direct roots first.
    for k, label in (('original_method_roots', 'UID'), ('calls', 'caller'), ('verified_interface_calls', 'caller')):
        rows = plan[k]
        plan[k] = [r for r in rows if r[label] not in ids] + [r for r in rows if r[label] in ids]
    require([r['caller'] for r in plan['verified_interface_calls'] if r['caller'] in ids] == ids
            and all(r['table_selected'] for r in plan['verified_interface_calls']),
            'Every extra query must reuse a complete interface table')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                view_queries=dict(methods=ids, witnesses=witnesses, execution_inferred=False))
    plan['compiler_requests'] = D.REPLAY.requests(stop, plan)
    require(plan['compiler_requests'] == seed['compiler_requests'] + plan['compiler_requests'][-len(ids):]
            and [r['method_id'] for r in plan['compiler_requests'][-len(ids):]] == ids,
            'Original request order changed')
    return plan


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1, max_methods=512, namespace=None):
    result = AUTO.prepare(sources, selection, runs, owner, assembly, read_class,
                          argc=argc, max_methods=max_methods, namespace=namespace)
    if result['kind'] != 'bytecode' or 'expansion' in result:
        return result
    batch = expand(sources, selection, result['stop'], result['request'], max_methods=max_methods)
    return result if batch is None else AUTO._expanded(result, batch, 'view-queries', max_methods)
