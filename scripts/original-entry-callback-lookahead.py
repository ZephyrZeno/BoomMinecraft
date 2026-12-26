"""Precompile direct Java bodies referenced beyond verified initialization stops.

A future factory instruction is a source dependency, not an observed call.
Only exact declarations in the caller's own class can enter this queue.
No class, bootstrap adapter, dispatch choice or diagnostic is installed here.
"""


def _target(diag, constants, sources, selected, host, raw, cp):
    symbol = raw.symbol(cp)['InvokeDynamic']
    expected = dict(reference_kind=6, owner=constants.BOOTSTRAP, name='metafactory',
                    descriptor=constants.DESCRIPTOR, interface=False)
    if symbol['bootstrap'] != expected:
        return None
    args = symbol['arguments']
    if (len(args) != 3 or not all(type(i) is int and 0 < i < len(raw.cp) and raw.cp[i] for i in args)
            or tuple(raw.cp[i][0] for i in args) != (16, 15, 16)):
        return None
    impl = constants.handle(raw, args[1])
    kind = impl['reference_kind']
    interface = bool(host['access'] & 0x200)
    if (impl['owner'] != host['name'] or impl['interface'] != interface
            or kind not in (5, 6, 8, 9) or (kind == 8) != (impl['name'] == '<init>')
            or impl['name'] == '<clinit>'):
        return None
    slots = [i for i, m in enumerate(raw.methods)
             if (m['name'], m['descriptor']) == (impl['name'], impl['descriptor'])]
    if len(slots) != 1:
        return None
    target, _, code = diag.CODE._method(sources, host, slots[0], selected)
    flags = target['access']
    if not code or bool(flags & 8) != (kind == 6):
        return None
    if kind == 5 and (interface or not (host['access'] & 16 or flags & (2 | 16))):
        return None
    if kind == 9 and not (interface and flags & 2):
        return None
    if kind == 8 and interface:
        return None
    return target


def _sites(diag, constants, sources, selection, stop):
    pending = set(selection.get('unprovided_diagnostic_symbols', ()))
    selected = selection['selected_methods']
    sites = {}
    for failure in stop.get('failures', ()):
        location = stop['class_failure_locations'][failure['class_id']]
        if 'generated' in location:
            continue
        root = location['original']
        uid, at = failure['UID'], failure['PC']
        host = sources.classes[root['ClassID']]
        diag.require(uid == root['UID'] and host['method_ids'].count(uid) == 1,
                     'Different failed initializer caller')
        caller, raw, body = diag.CODE._method(sources, host, host['method_ids'].index(uid), selected)
        diag.require(caller == root and caller['already_selected_Code'] and body,
                     'Unverified initializer caller')
        code = body['bytes']
        ops = iter(diag.CODE.IR.stream(code))
        observed = next((op for op in ops if op['pc'] == at), None)
        diag.require(observed is not None and observed == location['operation'],
                     'Changed initialization failure location')
        for op in ops:
            if op['opcode'] != 186:
                continue
            cp = op['operand']['Constant']
            label = f"boom_batch_call_{host['id']}_{cp}_186"
            if label not in pending:
                continue
            pc = op['pc']
            diag.require(label not in selection['selected_function_sha256']
                         and code[pc:op['next']] == bytes((186,)) + cp.to_bytes(2, 'big') + bytes(2),
                         'Changed pending bootstrap or instruction')
            if label not in sites:
                target = _target(diag, constants, sources, selected, host, raw, cp)
                sites[label] = dict(label=label, target=target, occurrences=[], observed=False)
            sites[label]['occurrences'].append(dict(caller=uid, PC=pc, after_PC=at))
    return list(sites.values())


def expand(diag, constants, sources, selection, stop, request, limit):
    """Keep the demand batch unchanged and bound the extra work by the same limit."""
    direct = diag.REPLAY.requests(stop, request)
    diag.require(direct == request['compiler_requests'] and len(direct) <= limit,
                 'Changed demand batch or invalid method budget')
    sites = _sites(diag, constants, sources, selection, stop)
    scheduled = {row['method_id'] for row in direct}
    extra = {}
    for site in sites:
        target = site['target']
        if target is None or target['already_selected_Code'] or target['UID'] in scheduled:
            continue
        diag.require(extra.setdefault(target['UID'], target) == target, 'Conflicting callback declarations')

    # Prefer the observed request when a speculative dependency tree cannot fit.
    candidates = list(extra.values())[:limit - len(direct)]
    roots = [{k: v for k, v in item.items() if k not in ('owner', 'loader')}
             for item in request['original_method_roots'][1:]]
    while candidates:
        try:
            combined = diag.BATCH.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                                             follow_final_calls=True, extra_roots=[*roots, *candidates])
        except diag.BATCH.Q.BatchLimitExceeded:
            candidates = candidates[:len(candidates) // 2]
            continue
        combined.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'])
        rows = diag.REPLAY.requests(stop, combined)
        diag.require(rows[:len(direct)] == direct and combined['calls'][:len(request['calls'])] == request['calls']
                     and {m['UID'] for m in candidates} <= {r['method_id'] for r in rows[len(direct):]},
                     'Lookahead changed demand order or lost a method')
        if len(diag.REPLAY._partitions(rows)) != 1:
            candidates = candidates[:len(candidates) // 2]
            continue
        return dict(combined, compiler_requests=rows, lookahead_sites=sites, demand_count=len(direct),
                    prefetched_method_ids=[r['method_id'] for r in rows[len(direct):]],
                    factories_installed=False)
    return dict(request, lookahead_sites=sites, demand_count=len(direct), prefetched_method_ids=[])
