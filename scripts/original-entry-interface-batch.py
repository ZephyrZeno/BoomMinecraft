"""Collect original implementations at a verified invokeinterface stop.

Keep the complete receiver table, including failures and inherited
implementations. Candidate methods are compilation requests only. The
runtime must continue to dispatch on the actual receiver.
"""
import importlib.util
from pathlib import Path


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('interface_entry_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


V = _load('original-entry-dispatch-batch')
D = _load('original-dispatch-data-source')
require = V.require


def _cache(sources):
    contract = sources.summary['dispatch']
    D.A.checked(contract['index'])
    return D.D.Dispatch(contract, D.B.Sources())


def discover(sources, selection, stop):
    """Check the exact caller and cache before enumerating distinct Code bodies."""
    require(stop.get('verified') is True and stop.get('next_is_original_Java_Code_gap') is True
            and selection['dispatch_rows_pruned'] is False, 'Unpruned original stop required')
    selected = selection['selected_methods']
    target, context = stop['target'], stop['original_Context']
    uid = target['UID']
    require(type(uid) is int and uid >= 0 and stop['diagnostic']['canonical_symbol'] == f'boom_m{uid}'
            and not target['already_selected_Code'], 'Unexpected interface diagnostic')
    caller = stop['caller']['original']
    host, _, raw, body = V._original(sources, caller, selected)
    require(caller['UID'] == context['UID'] and caller['already_selected_Code'], 'Wrong original caller')
    op = next((row for row in V.CALLS.IR.stream(body['bytes']) if row['pc'] == context['PC']), None)
    require(op and op == stop['caller']['operation'] and op['opcode'] == 185, 'Expected invokeinterface')
    cp = op['operand']['Interface']['constant']
    member = raw.member(cp)
    signature = member['name'], member['descriptor']
    require(member == stop['caller']['member'] and member['interface']
            and signature == (target['name'], target['descriptor']), 'Interface signature differs')
    return _implementations(sources, selection, host, caller, cp, member, target)


def _implementations(sources, selection, host, caller, cp, member, target, *, cache=None):
    selected = selection['selected_methods']
    uid = target['UID'] if target is not None else None
    signature = member['name'], member['descriptor']
    label = f"boom_batch_call_{host['id']}_{cp}_185"
    if cache is None:
        cache = _cache(sources)
    site = selection['selected_dispatch_sites'][label]
    require(site == cache.site(label) and site['label'] == label and site['caller_class'] == host['id']
            and site['class_sha256'] == host['origin']['sha256'] and site['opcode'] == 185
            and site['constant'] == cp and site['caller_methods'].count(caller['UID']) == 1
            and site['descriptor'] == signature[1] and site['diagnostic'] is None, 'Interface site differs')
    owner = sources.lookup(host['origin']['loader'], member['owner'])
    dispatch = site['dispatch']
    require(owner and owner['id'] == dispatch['symbolic_owner'] and owner['access'] & 0x200
            and dispatch['interface'], 'Wrong interface owner')
    table = selection['selected_dispatch_tables'][str(site['table'])]
    require(table == cache.table(site['table']) and table['id'] == site['table'] and table['interface']
            and table['resolved_method'] == site['resolved_method'] and table['diagnostic'] is None
            and table['array_target'] is None, 'Incomplete or unexpected interface table')
    receivers = V._receivers(table)
    grouped = {}
    for cid, method in receivers.items():
        if method is not None:
            grouped.setdefault(method, []).append(cid)
    order = list(grouped)
    if target is not None:
        require(uid in grouped, 'Observed method is absent from the interface table')
        order.remove(uid)
        order.insert(0, uid)
    owners = {}
    for cls in sources.classes:
        for slot, method in enumerate(cls['method_ids']):
            if method in grouped:
                require(method not in owners, 'Ambiguous implementation identity')
                owners[method] = cls, slot
    require(owners.keys() == grouped.keys(), 'Missing original implementation')
    roots, evidence = [], []
    for method in order:
        cls, slot = owners[method]
        item, _, code = V.CALLS._method(sources, cls, slot, selected)
        require((item['name'], item['descriptor']) == signature and item['access'] & 1
                and not item['access'] & 0x40a, 'Expected public instance implementation')
        if method == uid:
            require(item == target and code is not None, 'Wrong observed implementation')
        status = 'request'
        if item['already_selected_Code']:
            status = 'selected'
        elif code is None:
            status = 'native'
        else:
            roots.append(dict(item, loader=item['origin']['loader'], owner=item['Class']))
        evidence.append(dict(site=label, table=site['table'], UID=method,
                             receivers=grouped[method], status=status))
    return dict(verified=True, original_method_roots=roots, dispatch_sources=evidence,
                error_rows=[r for r in table['rows'] if r['target'] is None],
                source_only=True, compiled=False, linked=False, executed=False, full_game_ready=False)


def following_leaves(sources, selection, location, *, max_methods=64, max_rows=128):
    """Find pending leaf implementations at later interface sites in the same Code.

    Bytecode order is only a compilation hint. Keep all receiver and error rows
    intact and never assign an observed receiver to a speculative call.
    """
    require(type(max_methods) is int and 1 <= max_methods <= 4096
            and type(max_rows) is int and max_rows > 0
            and selection['dispatch_rows_pruned'] is False, 'Expected bounded, unpruned dispatch')
    caller, anchor = location['original'], location['operation']
    selected = selection['selected_methods']
    host, _, raw, body = V._original(sources, caller, selected)
    ops = list(V.CALLS.IR.stream(body['bytes']))
    require(caller['already_selected_Code'] and anchor in ops and anchor['opcode'] in (182, 185),
            'Original virtual or interface instruction required')
    cp = (anchor['operand']['Interface']['constant'] if anchor['opcode'] == 185
          else anchor['operand']['Constant'])
    require(location['member'] == raw.member(cp), 'Wrong starting member')
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    pending = set(selection['unprovided_diagnostic_symbols'])
    roots, evidence, seen = {}, [], set()
    cache = None
    for op in ops:
        if op['pc'] <= anchor['pc'] or op['opcode'] != 185:
            continue
        cp = op['operand']['Interface']['constant']
        label = f"boom_batch_call_{host['id']}_{cp}_185"
        site = selection['selected_dispatch_sites'].get(label)
        if not site or site['diagnostic'] or label in seen:
            continue
        seen.add(label)
        table = selection['selected_dispatch_tables'][str(site['table'])]
        if table['diagnostic'] or table['array_target'] is not None or len(table['rows']) > max_rows:
            continue
        if not any(r['target'] is not None and f"boom_m{r['target']}" in pending for r in table['rows']):
            continue
        member = raw.member(cp)
        require(member['interface'], 'Expected an interface member')
        if cache is None:
            cache = _cache(sources)
        plan = _implementations(sources, selection, host, caller, cp, member, None, cache=cache)
        eligible = []
        for root in plan['original_method_roots']:
            uid = root['UID']
            if (states.get(root['ClassID']) != root['origin']['sha256']
                    or f'boom_m{uid}' not in pending):
                continue
            item = {k: v for k, v in root.items() if k not in ('owner', 'loader')}
            _, _, _, code = V._original(sources, item, selected)
            if any(182 <= i['opcode'] <= 186 for i in V.CALLS.IR.stream(code['bytes'])):
                continue
            require(roots.setdefault(uid, root) == root, 'Conflicting original method identities')
            eligible.append(uid)
            if len(roots) == max_methods:
                break
        if eligible:
            evidence.append(dict(PC=op['pc'], site=site, table=table, eligible=eligible,
                                 implementations=plan['dispatch_sources'], errors=plan['error_rows']))
        if len(roots) == max_methods:
            break
    return dict(verified=True, source_only=True, caller=caller['UID'], after_PC=anchor['pc'],
                original_method_roots=list(roots.values()), sites=evidence, calls=[],
                receiver_pruning=False, direct_call_substitution=False, execution_inferred=False,
                compiled=False, linked=False, executed=False, full_game_ready=False)


def discover_retained(sources, selection, stop, route):
    """Compile all pending implementations at a separately verified interface site.

    Exception propagation can leave an outer caller in the final Context.
    Keep that observation intact. Use a selected caller's original Code and
    the previous image's linked table to establish a possible incoming route.
    """
    target = stop['target']
    uid = target['UID']
    require(stop['verified'] and stop['next_is_original_Java_Code_gap']
            and type(uid) is int and uid >= 0 and not target['already_selected_Code']
            and route['verified'] and route['actual_build'] == stop['actual_build']
            and route['actual_PE'] == stop['actual_PE'] and not route['linked_new_body']
            and route['pending_diagnostic'] == stop['diagnostic']['canonical_symbol'] == f'boom_m{uid}'
            and selection['dispatch_rows_pruned'] is False, 'Wrong retained interface diagnostic')
    call = route['incoming']
    selected = selection['selected_methods']
    old = selected.get(str(call['UID']))
    require(old and old['code_sha256'] == call['Code_SHA256'], 'Missing original caller')
    host = sources.classes[old['class_id']]
    require(host['method_ids'].count(call['UID']) == 1 and host['name'] == call['Class'],
            'Different original caller owner')
    slot = host['method_ids'].index(call['UID'])
    caller, raw, code = V.CALLS._method(sources, host, slot, selected)
    require(code and caller['name'] == call['name'] and caller['already_selected_Code'],
            'Expected selected caller with Code')
    cp = call['CP']
    pcs = [op['pc'] for op in V.CALLS.IR.stream(code['bytes'])
           if op['opcode'] == 185 and op['operand']['Interface']['constant'] == cp]
    require(pcs and pcs == call['PCs'] and call['label'] == f"boom_batch_call_{host['id']}_{cp}_185",
            'Incomplete original invokeinterface evidence')
    member = raw.member(cp)
    require(member == call['member'] and member['interface']
            and (member['name'], member['descriptor']) == (target['name'], target['descriptor']),
            'Wrong retained interface member')
    plan = _implementations(sources, selection, host, caller, cp, member, target)
    rows = plan['dispatch_sources']
    require(rows[0]['receivers'] == call['receivers'] and rows[0]['table'] == call['table']
            and route['dispatch'] == dict(tables=1, sites=1, rows=len(plan['error_rows'])
                                         + sum(len(r['receivers']) for r in rows)),
            'Previous linked route and original receivers differ')
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    pending = set(selection['unprovided_diagnostic_symbols'])
    roots = []
    for root in plan['original_method_roots']:
        require(states.get(root['ClassID']) == root['origin']['sha256']
                and f"boom_m{root['UID']}" in pending, 'Missing Class state or diagnostic')
        roots.append({k: v for k, v in root.items() if k not in ('owner', 'loader')})
    deps = V.CALLS.discover_roots(sources, selection, roots, max_methods=len(roots))
    require(not deps['deferred_UIDs'] and deps['original_method_roots'] == plan['original_method_roots'],
            'Additional original dependencies require separate preparation')
    witnesses = [dict(UID=r['UID'], label=r['site'], table=r['table'], receivers=r['receivers'],
                      caller=caller['UID'], PC=pcs[0]) for r in rows if r['status'] == 'request']
    return dict(plan, observed_uid=uid, invocation_opcode=185, witnesses=witnesses,
                calls=deps['calls'], deferred_UIDs=[], incoming_invocations=[call],
                receiver_pruning=False, direct_call_substitution=False, execution_inferred=False)
