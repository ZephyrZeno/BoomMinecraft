"""Batch pending Java implementations from linked sites on the same interface."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('implementation_sites', Path(__file__).with_name('original-interface-companions.py'))
P = module_from_spec(spec)
spec.loader.exec_module(P)
Q, C, require = P.Q, P.C, P.require


def collect(selection, binding, paths, target):
    """Collect unselected targets once, retaining all rows and the original invoke as evidence."""
    require(binding['verified'] and not binding['execution_inferred'] and not selection['dispatch_rows_pruned'],
            'Verified binding and complete tables required')
    anchor = binding['site']
    require(anchor['opcode'] == 185 and anchor == selection['selected_dispatch_sites'][anchor['label']]
            and binding['original_table'] == selection['selected_dispatch_tables'][str(anchor['table'])],
            'Different bound interface')
    owner, observed = anchor['dispatch']['symbolic_owner'], binding['linked_invoke']
    pending = set(selection['unprovided_diagnostic_symbols'])
    sites, groups, positions = {}, {}, {}
    matched = False
    for path in paths:
        require(not path['execution_inferred'], 'Inferred dispatch path')
        for call in path['calls']:
            if not call['outgoing']:
                continue
            label = call['label']
            source = selection['selected_dispatch_sites'][label]
            if source['opcode'] != 185 or source['dispatch']['symbolic_owner'] != owner:
                continue
            key = call['caller'], call['PC']
            identity = tuple(call[k] for k in ('end_PC', 'label', 'table', 'call_RVA', 'adapter_RVA'))
            require(positions.setdefault(key, identity) == identity, 'Inconsistent linked caller')
            site, receivers = P._table(selection, call)
            if key == (observed['caller'], observed['PC']):
                require(site == anchor and all(call[k] == observed[k] for k in
                        ('label', 'end_PC', 'call_RVA', 'adapter_RVA')) and target in receivers.values(),
                        'Different observed implementation')
                matched = True
            if label in sites:
                continue
            sites[label] = call
            for receiver, uid in receivers.items():
                if uid is None or str(uid) in selection['selected_methods']:
                    continue
                if f'boom_m{uid}' in pending:
                    groups.setdefault(uid, {}).setdefault(label, []).append(receiver)
    require(matched and target in groups, 'Missing pending diagnostic target')
    evidence = [dict(UID=uid, sites=groups[uid]) for uid in [target, *sorted(groups.keys() - {target})]]
    return dict(sites=sites, candidates=evidence, dispatch_rows_pruned=False, execution_inferred=False)


def prepare(sources, selection, stop, initial, binding, paths, *, max_methods=512):
    """Validate declaring classes, then include direct calls and their dynamic targets."""
    require(stop['verified'] and stop['actual_build'] == binding['actual_build']
            and stop['actual_PE'] == binding['actual_PE']
            and P.REPLAY.requests(stop, initial) == initial['compiler_requests'], 'Unrelated entry batch')
    target = stop['target']['UID']
    group = collect(selection, binding, paths, target)
    candidates = {r['UID']: r for r in group['candidates']}
    cache = Q.V.I._cache(sources)
    members = {k: P._validate_call(sources, selection, call, cache) for k, call in group['sites'].items()}
    roots = {}
    for cls in sources.classes:
        for index, uid in enumerate(cls['method_ids']):
            if uid not in candidates:
                continue
            item, _, code = C._method(sources, cls, index, selection['selected_methods'])
            require(uid not in roots and code and item['access'] & 1 and not item['access'] & 0x50a
                    and not item['already_selected_Code'], 'Expected one public Java implementation')
            for label in candidates[uid]['sites']:
                member = members[label]
                require(member['interface'] and (item['name'], item['descriptor']) ==
                        (member['name'], member['descriptor']), 'Interface implementation differs')
            roots[uid] = item
    require(roots.keys() == candidates.keys() and roots[target] == stop['target'], 'Missing original implementation')
    direct = [roots[k] for k in candidates]
    requested, seen, evidence, sites, finals = {}, set(), [], [], {}
    while True:
        work = C.discover_roots(sources, selection, [*direct, *requested.values()], max_methods=max_methods)
        if work['deferred_UIDs']:
            raise Q.BatchLimitExceeded('Interface implementation batch exceeds the limit')
        rows = work['original_method_roots']
        if not seen:
            direct_ids = [m['UID'] for m in rows]
        callers = [m for m in rows if m['UID'] not in seen]
        seen.update(m['UID'] for m in callers)
        layer, methods = Q._dispatch_layer(sources, selection, cache, callers, True, True, final_calls=finals)
        sites.extend(layer)
        for site in layer:
            member = site['member']
            for uid, receivers in site.pop('groups').items():
                item, body = methods[uid]
                require((item['name'], item['descriptor']) == (member['name'], member['descriptor'])
                        and not item['access'] & 0x40a and (not member['interface'] or item['access'] & 1),
                        'Incompatible target of additional dispatch')
                if item['already_selected_Code']:
                    status = 'selected'
                elif uid in seen:
                    status = 'request' if uid in requested else 'direct'
                elif site['table_selected'] and not body:
                    status = 'retained'
                else:
                    require(body, 'New dispatch requires a native provider')
                    requested[uid] = item
                    status = 'request'
                evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'], table=site['table'],
                                     UID=uid, receivers=receivers, status=status))
        if requested.keys() <= seen:
            break
    if finals:
        work['inherited_final_calls'] = Q.bind_inherited_finals(work['calls'], finals)
    plan = dict(work, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                direct_method_ids=direct_ids, additional_virtual_ids=list(requested), virtual_sites=sites,
                dispatch_sources=evidence, dispatch_rows_pruned=False, actual_graph_installed=False,
                execution_inferred=False, interface_implementations=group, link_ready=False)
    calls = P.BATCH.interface_calls(sources, selection, plan)
    plan.update(verified_interface_calls=calls,
                required_interface_sites=sorted({r['site'] for r in calls if not r['site_selected']}),
                required_interface_tables=sorted({r['table'] for r in calls if not r['table_selected']}),
                pending_interface_targets=sorted({uid for r in calls if not r['table_selected'] for uid in r['groups']
                                                  if uid not in seen and str(uid) not in selection['selected_methods']}))
    plan['compiler_requests'] = P.REPLAY.requests(stop, plan)
    require(all(r in plan['compiler_requests'] for r in initial['compiler_requests'])
            and all(c in plan['calls'] for c in initial['calls']), 'Initial method or call missing')
    return plan
