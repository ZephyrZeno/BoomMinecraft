"""Plan companion interface methods found through a linked virtual call.

An observed interface stop can be followed by another operation on the same
implementation. A linked path supplies candidate roots only. Dispatch always
keeps the complete original receiver tables and the observation stays intact.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('interface_companions_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = _load('original-retained-interface-batch')
REPLAY = _load('original-entry-replay')
Q = BATCH.Q
C = Q.B
require = Q.require


def _table(selection, call):
    site = selection['selected_dispatch_sites'][call['label']]
    table = selection['selected_dispatch_tables'][str(call['table'])]
    require(call['label'] == site['label'] and site['table'] == call['table'] == table['id']
            and call['caller'] in site['caller_methods'] and site['diagnostic'] is None
            and table['diagnostic'] is None and site['resolved_method'] == table['resolved_method']
            and site['dispatch']['interface'] == table['interface'] == (site['opcode'] == 185),
            'Dispatch call and receiver table differ')
    receivers = {}
    for row in table['rows']:
        cid = row['receiver']
        require(type(cid) is int and cid >= 0 and cid not in receivers
                and (row['target'] is None or not row['error']), 'Ambiguous or invalid receiver')
        receivers[cid] = row['target']
    return site, receivers


def paths(selection, stop, binding, linked):
    """Follow a later virtual dispatch to a selected method calling the same interface."""
    require(stop['verified'] and stop['next_is_original_Java_Code_gap'] and binding['verified']
            and stop['actual_build'] == binding['actual_build'] and stop['actual_PE'] == binding['actual_PE']
            and selection['dispatch_rows_pruned'] is False and not binding['execution_inferred']
            and not linked['execution_inferred'], 'Expected a bound original Java stop')
    invoke = binding['linked_invoke']
    calls = [r for r in linked['calls'] if r['outgoing']]
    require(len({(c['caller'], c['PC']) for c in calls}) == len(calls)
            and len({c['call_RVA'] for c in calls}) == len(calls), 'Repeated linked call')
    incoming = [r for r in calls if all(r[k] == invoke[k] for k in
                ('caller', 'PC', 'end_PC', 'label', 'call_RVA', 'adapter_RVA'))]
    require(len(incoming) == 1 and invoke['opcode'] == 185, 'Missing observed interface call')
    first = incoming[0]
    anchor, receivers = _table(selection, first)
    target = stop['target']
    receiver = target['ClassID']
    require(anchor == binding['site'] and anchor['opcode'] == 185 and receivers.get(receiver) == target['UID']
            and selection['selected_dispatch_tables'][str(first['table'])] == binding['original_table']
            and stop['diagnostic']['canonical_symbol'] == f"boom_m{target['UID']}",
            'Wrong initial receiver or method')
    pending = set(selection['unprovided_diagnostic_symbols'])
    peers = {}
    for via in calls:
        if via['caller'] != first['caller'] or via['PC'] < first['end_PC']:
            continue
        outer, routes = _table(selection, via)
        if outer['opcode'] != 182 or outer['caller_class'] != anchor['caller_class']:
            continue
        destinations = set(routes.values())
        for call in calls:
            if call['caller'] not in destinations:
                continue
            peer, receivers = _table(selection, call)
            if (peer['opcode'] != 185 or peer['caller_class'] != anchor['caller_class']
                    or peer['dispatch']['symbolic_owner'] != anchor['dispatch']['symbolic_owner']):
                continue
            uid = receivers.get(receiver)
            if uid is None or uid == target['UID'] or f'boom_m{uid}' not in pending:
                continue
            require(str(uid) not in selection['selected_methods'], 'Selected peer still marked pending')
            peers.setdefault(uid, dict(receiver=receiver, method=uid, incoming=first, via=via, call=call))
    return [peers[uid] for uid in sorted(peers)]


def _validate_call(sources, selection, call, cache):
    selected = selection['selected_methods']
    site, _ = _table(selection, call)
    host = sources.classes[site['caller_class']]
    uid = call['caller']
    require(host['method_ids'].count(uid) == 1 and site == cache.site(site['label'])
            and cache.table(site['table']) == selection['selected_dispatch_tables'][str(site['table'])],
            'Linked site or table differs from original source')
    method, raw, body = C._method(sources, host, host['method_ids'].index(uid), selected)
    require(method['already_selected_Code'] and body, 'Unselected companion caller')
    op = next((r for r in C.IR.stream(body['bytes']) if r['pc'] == call['PC']), None)
    require(op and op['opcode'] == site['opcode'] and op['next'] == call['end_PC'], 'Changed caller instruction')
    cp = op['operand']['Interface']['constant'] if site['opcode'] == 185 else op['operand']['Constant']
    member = raw.member(cp)
    require(cp == site['constant'] and member['descriptor'] == site['descriptor']
            and host['origin']['sha256'] == site['class_sha256']
            and sources.lookup(host['origin']['loader'], member['owner'])['id'] == site['dispatch']['symbolic_owner'],
            'Wrong constant or declaring class')
    return member


def _roots(sources, selection, stop, peers):
    selected = selection['selected_methods']
    cache = Q.V.I._cache(sources)
    result = [stop['target']]
    for witness in peers:
        _validate_call(sources, selection, witness['incoming'], cache)
        _validate_call(sources, selection, witness['via'], cache)
        member = _validate_call(sources, selection, witness['call'], cache)
        cls = sources.classes[witness['receiver']]
        uid = witness['method']
        require(cls['method_ids'].count(uid) == 1, 'Companion declaration is not on the original receiver')
        item, _, body = C._method(sources, cls, cls['method_ids'].index(uid), selected)
        require(body and not item['already_selected_Code'] and item['access'] & 1 and not item['access'] & 0x50a
                and item['name'] == member['name'] and item['descriptor'] == member['descriptor'],
                'Wrong companion implementation')
        result.append(item)
    return result


def prepare(sources, selection, stop, initial, binding, linked, *, max_methods=512):
    """Expand a direct batch when its companion dependencies need only interface dispatch."""
    require(initial['compiler_requests'] == REPLAY.requests(stop, initial)
            and not initial['virtual_sites'] and not initial['verified_interface_calls'],
            'Expected a verified direct entry batch')
    peers = paths(selection, stop, binding, linked)
    if not peers:
        return initial
    roots = _roots(sources, selection, stop, peers)
    direct = C.discover_roots(sources, selection, roots, max_methods=max_methods)
    if direct['deferred_UIDs']:
        raise Q.BatchLimitExceeded('Companion dependencies exceed the limit')
    original = direct['original_method_roots']
    layer, methods = Q._dispatch_layer(sources, selection, Q.V.I._cache(sources), original, True, True)
    require(all(site['member']['interface'] for site in layer), 'Unexpected virtual dispatch dependency')
    requested, evidence = {}, []
    known = {m['UID'] for m in original}
    for site in layer:
        for uid, receivers in site.pop('groups').items():
            method, body = methods[uid]
            require(method['name'] == site['member']['name'] and method['descriptor'] == site['member']['descriptor']
                    and method['access'] & 1 and not method['access'] & 0x40a, 'Wrong interface implementation')
            if method['already_selected_Code']:
                status = 'selected'
            elif uid in known:
                status = 'direct'
            elif site['table_selected']:
                status = 'retained'
            else:
                require(body, 'Interface method requires a native provider')
                requested[uid] = method
                status = 'request'
            evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'], table=site['table'],
                                 UID=uid, receivers=receivers, status=status))
    work = C.discover_roots(sources, selection, [*roots, *requested.values()], max_methods=max_methods)
    if work['deferred_UIDs']:
        raise Q.BatchLimitExceeded('Interface targets exceed the limit')
    require(all(c['kind'] in ('selected', 'original-code', 'interface-dispatch') for c in work['calls']),
            'Unexpected indirect dependency in companion batch')
    plan = dict(work, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                direct_method_ids=[m['UID'] for m in original], additional_virtual_ids=list(requested),
                virtual_sites=layer, dispatch_sources=evidence, dispatch_rows_pruned=False,
                actual_graph_installed=False, execution_inferred=False, companion_paths=peers)
    interfaces = BATCH.interface_calls(sources, selection, plan)
    require({(s['caller'], s['PC']) for s in interfaces} == {(s['caller'], s['PC']) for s in layer},
            'Additional interface dependency in companion batch')
    plan.update(verified_interface_calls=interfaces, link_ready=False, pending_interface_targets=[],
                required_interface_sites=sorted({s['site'] for s in interfaces if not s['site_selected']}),
                required_interface_tables=sorted({s['table'] for s in interfaces if not s['table_selected']}))
    plan['compiler_requests'] = REPLAY.requests(stop, plan)
    require(all(r in plan['compiler_requests'] for r in initial['compiler_requests'])
            and all(c in plan['calls'] for c in initial['calls']), 'Original request changed')
    return plan
