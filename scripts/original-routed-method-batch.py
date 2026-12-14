"""Translate independent main and worker Java stops as one compiler request.

Only inspect one dispatch layer below each direct call graph. Preserve all
receiver and error rows. Selecting more Code never narrows a runtime call.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('routed_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


Q = _load('original-direct-virtual-batch')
I = _load('original-invocation-batch')
R = _load('original-entry-stop-routing')
B, require = Q.B, Q.require


def _unique(rows, fields):
    seen = {}
    for row in rows:
        key = tuple(row[k] for k in fields)
        require(seen.setdefault(key, row) == row, 'Conflicting original records')
    return list(seen.values())


def discover(sources, selection, report, observation, stops, *, max_methods=512):
    """Use independently verified stop rows. Native requests stay outside Code traversal."""
    route = R.plan(report, observation, stops)
    require(type(max_methods) is int and max_methods > 0 and selection['dispatch_rows_pruned'] is False,
            'Positive Code limit and unpruned dispatch required')
    targets, native, virtual, evidence, direct = [], [], [], [], []
    for req in route['requests']:
        if req['kind'] == 'native':
            native.append(req)
            continue
        part = Q.discover(sources, selection, stops[req['rows'][0]], max_methods=max_methods)
        direct.extend(part['direct_method_ids'])
        virtual.extend(part['virtual_sites'])
        evidence.extend(part['dispatch_sources'])
        targets.extend({k: v for k, v in m.items() if k not in ('loader', 'owner')}
                       for m in part['original_method_roots'])
    targets = _unique(targets, ['UID'])
    require(0 < len(targets) <= max_methods, 'Missing or excessive original Java methods')
    selected = selection['selected_methods']
    interfaces, cache = [], None
    direct_ids = dict.fromkeys(direct)
    for method in targets:
        if method['UID'] not in direct_ids:
            continue
        _, _, raw, body = Q.V.V._original(sources, method, selected)
        for op in B.IR.stream(body['bytes']):
            if op['opcode'] != 185:
                continue
            if cache is None:
                cache = I.V.I._cache(sources)
            interfaces.append(I._interface_site(sources, selection, cache, method, raw, op))
    wanted = {uid for site in interfaces for uid in site['groups']}
    owners = {}
    if wanted:
        for cls in sources.classes:
            for slot, uid in enumerate(cls['method_ids']):
                if uid in wanted:
                    require(uid not in owners, 'Ambiguous interface target')
                    owners[uid] = cls, slot
    require(owners.keys() == wanted, 'Missing interface implementation')
    existing = {m['UID'] for m in targets}
    more = []
    for site in interfaces:
        member = site['member']
        for uid, receivers in site.pop('groups').items():
            cls, slot = owners[uid]
            item, _, code = B._method(sources, cls, slot, selected)
            require((item['name'], item['descriptor']) == (member['name'], member['descriptor'])
                    and item['access'] & 1 and not item['access'] & 0x40a,
                    'Incompatible interface implementation')
            if item['already_selected_Code']:
                status = 'selected'
            elif code is None:
                status = 'native'
            elif uid in existing:
                status = 'included'
            else:
                status = 'request'
                more.append(item)
            evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'], table=site['table'],
                                 UID=uid, receivers=receivers, status=status))
    more = _unique(more, ['UID'])
    result = B.discover_roots(sources, selection, targets + more, max_methods=max_methods)
    require(not result['deferred_UIDs'], 'Combined Java batch exceeds the limit')
    return dict(result, route=route, native_requests=native, direct_method_ids=list(direct_ids),
                virtual_sites=_unique(virtual, ['caller', 'PC']), interface_sites=interfaces,
                dispatch_sources=_unique(evidence, ['caller', 'PC', 'UID']),
                additional_interface_ids=[m['UID'] for m in more],
                dispatch_rows_pruned=False, actual_graph_installed=False, execution_inferred=False)
