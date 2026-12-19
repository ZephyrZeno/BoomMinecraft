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


def _check_selectors(sources, selection, request, roots, peers):
    """Reconstruct the selector family and its common virtual call from the original classes."""
    if roots[0]['descriptor'] != '()I':
        return
    indexed = {r['UID']: r for r in roots}
    require(len(indexed) == len(roots), 'Repeated constructor query target')
    selected = selection['selected_methods']
    owner = sources.lookup(roots[0]['loader'], roots[0]['Class'])
    require(owner and owner['id'] == roots[0]['ClassID'], 'Different selector declaration')
    cache = VIRTUAL.I._cache(sources)
    common = None
    for uid in [roots[0]['UID'], *peers]:
        require(uid in indexed and owner['method_ids'].count(uid) == 1
                and f'boom_m{uid}' in selection['unprovided_diagnostic_symbols'], 'Unknown pending selector')
        actual, raw, body = CALLS.SOURCE._method(sources, owner, owner['method_ids'].index(uid), selected)
        require(body and not actual['already_selected_Code'] and not actual['access'] & 0x528
                and actual['descriptor'] == '()I'
                and indexed[uid] == dict(actual, owner=raw.name, loader=owner['origin']['loader']),
                'Wrong selector class or bytecode')
        ops = list(CALLS.IR.stream(body['bytes']))
        require([op['opcode'] for op in ops] == [42, 178, 182, 172], 'Unexpected selector bytecode')
        field = raw.member(ops[1]['operand']['Constant'])
        op = ops[2]
        member = raw.member(op['operand']['Constant'])
        require('interface' not in field and field['descriptor'] == f"L{field['owner']};"
                and member.get('interface') is False and member['owner'] == raw.name
                and member['descriptor'] == f"({field['descriptor']})I", 'Wrong static selector argument')
        site = VIRTUAL._site(sources, selection, cache, actual, raw, op)
        site.pop('groups')
        require([s for s in request['virtual_sites'] if s['caller'] == uid] == [site],
                'Missing or changed selector call site')
        edge, _ = CALLS.SOURCE._resolve(sources, selected, actual, raw, op)
        require(edge['kind'] == 'virtual-dispatch' and
                [c for c in request['calls'] if c['caller'] == uid] == [dict(edge, caller=uid)],
                'Changed selector invocation')
        key = member, edge['target'], site['table']
        require(common is None or key == common, 'Selectors have different virtual targets')
        common = key


def constructor_calls(sources, selection, request, host):
    """Rebuild all qualifying call positions, preserving repeated constants."""
    incoming = request['constructor_sites']
    require(incoming and host['name'] == '<init>' and host['already_selected_Code']
            and not selection['dispatch_rows_pruned'], 'Expected an installed original constructor')
    roots = request['original_method_roots']
    require(roots and roots[0]['descriptor'] in ('()Z', '()I'), 'Expected a constructor query')
    first = roots[0]
    require(first['descriptor'] == '()I' or first['ClassID'] == host['ClassID'],
            'Boolean predicate and constructor must have the same owner')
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
        if member['owner'] != first['Class'] or member['descriptor'] != first['descriptor']:
            continue
        label = f"boom_batch_call_{cls['id']}_{cp}_182"
        if label not in selection['selected_dispatch_sites']:
            continue
        edge, _ = CALLS.SOURCE._resolve(sources, selected, host, raw, op)
        if edge['kind'] != 'virtual-dispatch' or edge['defining_class'] != first['ClassID']:
            continue
        site = VIRTUAL._site(sources, selection, cache, host, raw, op)
        require(site['site_selected'] and site['table_selected'], 'Uninstalled constructor query')
        rows.append(site)
        plan.append(dict(caller=host['UID'], PC=op['pc'], end_PC=op['next'], label=label,
                         constant=cp, member=member, opcode=182))
        uid = edge['target']
        if uid in site['groups'] and str(uid) not in selected and uid not in pending:
            pending.append(uid)
    require(rows == [_canonical(site) for site in incoming], 'Constructor dispatch sites changed')
    ids = [row['UID'] for row in roots]
    peers = request['constructor_peer_ids']
    require(peers and len(peers) == len(set(peers)) and ids[0] not in peers
            and set(peers) <= set(ids) and [uid for uid in pending if uid in peers] == peers
            and any(ids[0] in site['groups'] for site in rows), 'Missing constructor query')
    _check_selectors(sources, selection, request, roots, peers)
    return dict(UID=host['UID'], emitted_PCs=steps), plan


def verify(image, symbols, material, assembly, methods, calls, current, host, host_assembly, incoming):
    """Follow both the old constructor and newly linked Java bodies to each exact adapter."""
    frames = {lo: hi for lo, hi, _ in material['runtime_functions']}
    require(material['verified'] and len(frames) == len(material['runtime_functions'])
            and not current['dispatch_rows_pruned'], 'Incomplete query bodies')
    require(incoming and set(calls) == {m['UID'] for m in methods} and len(calls) == len(methods)
            and host['UID'] not in calls, 'Missing or repeated query method')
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
