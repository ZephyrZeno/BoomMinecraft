"""Select pending leaf methods from later interface calls in the same original caller."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('leaf_peers', Path(__file__).with_name('original-interface-companions.py'))
PEERS = module_from_spec(spec)
spec.loader.exec_module(PEERS)
C, Q, REPLAY, require = PEERS.C, PEERS.Q, PEERS.REPLAY, PEERS.require


def candidates(selection, binding, linked, target):
    """Return shared declarations and the precise receiver rows that support each one."""
    require(binding['verified'] and not binding['execution_inferred'] and not linked['execution_inferred']
            and selection['dispatch_rows_pruned'] is False, 'Expected complete linked interface tables')
    invoke = binding['linked_invoke']
    calls = [r for r in linked['calls'] if r['caller'] == invoke['caller'] and r['outgoing']]
    require(len({c['PC'] for c in calls}) == len(calls) == len({c['call_RVA'] for c in calls}),
            'Duplicate interface call')
    starts = [r for r in calls if r['PC'] == invoke['PC']]
    require(len(starts) == 1 and all(starts[0][k] == invoke[k] for k in
            ('end_PC', 'label', 'call_RVA', 'adapter_RVA')), 'Changed observed call')
    first, receivers = PEERS._table(selection, starts[0])
    owner, uid = target['ClassID'], target['UID']
    require(first == binding['site'] and first['opcode'] == invoke['opcode'] == 185
            and binding['original_table'] == selection['selected_dispatch_tables'][str(first['table'])]
            and receivers.get(owner) == uid, 'Unexpected declaring class or observed call')
    family = {cid for cid, method in receivers.items() if method == uid}
    pending = set(selection['unprovided_diagnostic_symbols'])
    require(f'boom_m{uid}' in pending and str(uid) not in selection['selected_methods'],
            'Expected a pending original declaration')
    result = {}
    for call in sorted(calls, key=lambda c: c['PC']):
        if call['PC'] < invoke['end_PC']:
            continue
        site, rows = PEERS._table(selection, call)
        if (site['opcode'] != 185 or site['caller_class'] != first['caller_class']
                or site['dispatch']['symbolic_owner'] != first['dispatch']['symbolic_owner']):
            continue
        other = rows.get(owner)
        if other is None or other == uid or f'boom_m{other}' not in pending:
            continue
        require(str(other) not in selection['selected_methods'], 'Selected declaration still pending')
        shared = sorted(cid for cid in family if rows.get(cid) == other)
        result.setdefault(other, dict(call=call, method=other, receivers=shared))
    return list(result.values())


def _root(item):
    return dict(item, loader=item['origin']['loader'], owner=item['Class'])


def prepare(sources, selection, stop, initial, binding, linked, *, max_methods=512):
    """Recheck original Code for each candidate and keep overridden receiver rows intact."""
    require(stop['verified'] and stop['next_is_original_Java_Code_gap']
            and stop['actual_build'] == binding['actual_build'] and stop['actual_PE'] == binding['actual_PE']
            and initial['compiler_requests'] == REPLAY.requests(stop, initial)
            and not initial['calls'] and not initial['deferred_UIDs']
            and initial['original_method_roots'] == [_root(stop['target'])], 'Expected one original leaf request')
    target = stop['target']
    peers = candidates(selection, binding, linked, target)
    cache = Q.V.I._cache(sources)
    cls = sources.classes[target['ClassID']]
    PEERS._validate_call(sources, selection, dict(binding['linked_invoke'], table=binding['site']['table']), cache)
    methods, evidence = [target], []
    for peer in peers:
        member = PEERS._validate_call(sources, selection, peer['call'], cache)
        uid = peer['method']
        if uid not in cls['method_ids']:
            continue
        item, _, body = C._method(sources, cls, cls['method_ids'].index(uid), selection['selected_methods'])
        require(not item['already_selected_Code'] and item['name'] == member['name']
                and item['descriptor'] == member['descriptor'], 'Changed leaf implementation')
        if (not body or not item['access'] & 1 or item['access'] & 0x50a
                or any(182 <= op['opcode'] <= 186 for op in C.IR.stream(body['bytes']))):
            continue
        methods.append(item)
        evidence.append(peer)
    if not evidence:
        return initial
    if len(methods) > max_methods:
        raise Q.BatchLimitExceeded('Too many leaf implementations')
    work = C.discover_roots(sources, selection, methods, max_methods=max_methods)
    require(not work['calls'] and not work['deferred_UIDs'] and work['original_method_roots'] == list(map(_root, methods)),
            'Unexpected leaf dependency')
    plan = dict(work, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                direct_method_ids=[m['UID'] for m in methods], additional_virtual_ids=[], virtual_sites=[],
                dispatch_sources=[], dispatch_rows_pruned=False, actual_graph_installed=False, execution_inferred=False,
                leaf_paths=evidence, verified_interface_calls=[], link_ready=False, pending_interface_targets=[],
                required_interface_sites=[], required_interface_tables=[])
    plan['compiler_requests'] = REPLAY.requests(stop, plan)
    require(plan['compiler_requests'][:1] == initial['compiler_requests'], 'Changed initial request')
    return plan
