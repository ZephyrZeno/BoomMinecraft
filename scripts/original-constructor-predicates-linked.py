"""Verify constructor queries and their shared virtual calls in one Win64 image."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-method-call-plan')
VIRTUAL = _load('original-virtual-receiver-batch')
STEPS = _load('original-method-steps-linked')
LINK = _load('original-initializer-dispatch')
require = CALLS.require


def _canonical(site):
    """JSON stores numeric method IDs as strings when they are object keys."""
    groups = {}
    for key, receivers in site['groups'].items():
        require(type(key) in (int, str) and str(key).isascii() and str(key).isdecimal()
                and str(int(key)) == str(key) and int(key) not in groups,
                'Invalid or duplicate receiver group')
        groups[int(key)] = receivers
    return dict(site, groups=groups)


def constructor_calls(sources, selection, request, host):
    """Rebuild all qualifying call positions, preserving repeated constants."""
    incoming = request['constructor_sites']
    require(incoming and host['name'] == '<init>' and host['already_selected_Code']
            and not selection['dispatch_rows_pruned'], 'Expected an installed original constructor')
    selected = selection['selected_methods']
    cls, _, raw, code = VIRTUAL.V._original(sources, host, selected)
    cache = VIRTUAL.I._cache(sources)
    rows, steps, plan, pending = [], [], [], []
    for op in CALLS.IR.stream(code['bytes']):
        steps.append(op['pc'])
        if op['opcode'] != 182:
            continue
        cp = op['operand']['Constant']
        member = raw.member(cp)
        if member['owner'] != raw.name or member['descriptor'] != '()Z':
            continue
        label = f"boom_batch_call_{cls['id']}_{cp}_182"
        if label not in selection['selected_dispatch_sites']:
            continue
        edge, _ = CALLS.SOURCE._resolve(sources, selected, host, raw, op)
        if edge['kind'] != 'virtual-dispatch':
            continue
        site = VIRTUAL._site(sources, selection, cache, host, raw, op)
        require(site['site_selected'] and site['table_selected'], 'Uninstalled predicate call')
        rows.append(site)
        plan.append(dict(caller=host['UID'], PC=op['pc'], end_PC=op['next'], label=label,
                         constant=cp, member=member, opcode=182))
        uid = edge['target']
        if uid in site['groups'] and str(uid) not in selected and uid not in pending:
            pending.append(uid)
    require(rows == [_canonical(site) for site in incoming], 'Constructor dispatch sites changed')
    roots = [row['UID'] for row in request['original_method_roots']]
    peers = request['constructor_peer_ids']
    require(roots and peers and len(peers) == len(set(peers)) and roots[0] not in peers
            and set(peers) <= set(roots) and [uid for uid in pending if uid in peers] == peers
            and any(roots[0] in site['groups'] for site in rows), 'Missing constructor predicate')
    return dict(UID=host['UID'], emitted_PCs=steps), plan


def verify(image, symbols, material, assembly, methods, calls, current, host, host_assembly, incoming):
    """Follow both the old constructor and newly linked Java bodies to each exact adapter."""
    frames = {lo: hi for lo, hi, _ in material['runtime_functions']}
    require(material['verified'] and len(frames) == len(material['runtime_functions'])
            and not current['dispatch_rows_pruned'], 'Incomplete predicate bodies')
    require(incoming and set(calls) == {m['UID'] for m in methods} and len(calls) == len(methods)
            and host['UID'] not in calls, 'Missing or repeated predicate method')
    linked = STEPS.verify(image, symbols, dict(runtime_functions=image.frames), host, host_assembly, incoming)
    for method in methods:
        uid = method['UID']
        LINK.ENTRIES.instance_entry(image, symbols, uid, method['access'], frames)
        if calls[uid]:
            linked.extend(STEPS.verify(image, symbols, material, method, assembly, calls[uid]))
    sites = {row['label']: current['selected_dispatch_sites'][row['label']] for row in linked}
    tables = {str(s['table']): current['selected_dispatch_tables'][str(s['table'])] for s in sites.values()}
    adapters = LINK.ADAPTERS.verify(image, symbols, linked, sites)
    dispatch = LINK.ENTRIES.TABLES.verify_linked(image, symbols, tables, sites)
    return dict(verified=True, linked=linked, adapters=adapters, dispatch=dispatch, execution_inferred=False)
