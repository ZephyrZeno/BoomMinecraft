"""Expand a direct bytecode batch with the original virtual and interface targets."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'batch_virtual_sites', Path(__file__).with_name('original-invocation-batch.py'))
J = importlib.util.module_from_spec(spec)
spec.loader.exec_module(J)
V, B, require = J.V, J.C, J.require


class BatchLimitExceeded(ValueError):
    """The complete dependency walk cannot fit in the requested batch."""


def _dispatch_layer(sources, selection, cache, callers, include_interfaces, follow_inherited, *, final_calls=None):
    selected = selection['selected_methods']
    sites = []
    for caller in callers:
        cls = sources.lookup(caller['loader'], caller['owner'])
        raw = sources.raw(cls)
        body = raw.code(raw.methods[cls['method_ids'].index(caller['UID'])])
        for op in B.IR.stream(body['bytes']):
            if include_interfaces and op['opcode'] == 185:
                edge, _ = B._resolve(sources, selected, caller, raw, op)
                if edge['kind'] == 'object-get-class':
                    continue
                sites.append(J._interface_site(sources, selection, cache, caller, raw, op))
                continue
            if op['opcode'] != 182:
                continue
            edge, _ = B._resolve(sources, selected, caller, raw, op)
            inherited = follow_inherited and edge['kind'] == 'inherited-or-special-resolution'
            if inherited and final_calls is not None:
                direct = V.selected_inherited_final(sources, selected, caller, edge)
                if direct is not None:
                    key = caller['UID'], op['pc']
                    require(key not in final_calls, 'Repeated final call position')
                    final_calls[key] = direct
                    continue
            if edge['kind'] == 'virtual-dispatch' or inherited:
                site = V._site(sources, selection, cache, caller, raw, op,
                               reuse_object_table=True, inherited=inherited)
                if 'retained_object_table' in site:
                    # Reuse the full table. An unselected override still reaches its
                    # original diagnostic when the runtime chooses that receiver.
                    groups = site.pop('groups')
                    site['retained_object_table'].update(
                        target_count=len(groups),
                        unselected_targets=sorted(uid for uid in groups if str(uid) not in selected))
                    site['groups'] = {}
                sites.append(site)

    wanted = {uid for site in sites for uid in site['groups']}
    methods = {}
    for cls in sources.classes:
        for index, uid in enumerate(cls['method_ids']):
            if uid in wanted:
                require(uid not in methods, 'Ambiguous receiver method')
                item, _, code = B._method(sources, cls, index, selected)
                methods[uid] = item, code
    require(wanted == methods.keys(), 'Missing receiver method')
    return sites, methods


def bind_inherited_finals(calls, final_calls):
    """Match inherited final declarations against the last complete direct walk."""
    pending = dict(final_calls)
    finals = []
    for edge in calls:
        direct = pending.pop((edge['caller'], edge['PC']), None)
        if direct is None:
            continue
        require(edge['kind'] == 'inherited-or-special-resolution' and edge['opcode'] == 182
                and edge['constant'] == direct['constant'], 'Final call differs from the original instruction')
        edge.update(kind='selected', target=direct['resolved_method'], defining_class=direct['resolved_owner'],
                    inherited_final=True)
        finals.append(direct)
    require(not pending, 'Missing original final call')
    return finals


def discover(sources, selection, stop, *, max_methods=512, include_interfaces=False,
             follow_new_tables=False, follow_inherited=False, reuse_virtual_tables=False,
             reuse_interface_tables=False, extra_roots=()):
    """Expand original dispatch targets without substituting direct calls.

    Optionally follow calls inside newly discovered bodies until every new
    table has been visited. With reuse_virtual_tables, even the first layer
    can use an identical installed virtual table. Keep its complete receiver
    evidence, including overrides that still lead to diagnostics. Interface
    reuse is separate so forwarding calls may still expand installed tables.
    Carry any additional original roots through every dependency walk.
    """
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int and max_methods > 0,
            'Unpruned dispatch and a positive batch limit required')
    require(type(include_interfaces) is bool, 'Boolean interface discovery setting required')
    require(type(follow_new_tables) is bool, 'Boolean nested dispatch setting required')
    require(type(follow_inherited) is bool, 'Boolean inherited dispatch setting required')
    require(type(reuse_virtual_tables) is bool, 'Boolean virtual table reuse setting required')
    require(type(reuse_interface_tables) is bool, 'Boolean interface table reuse setting required')
    roots = [stop['target'], *extra_roots]
    direct = B.discover(sources, selection, stop, max_methods=max_methods)
    if extra_roots:
        direct = B.discover_roots(sources, selection, roots, max_methods=max_methods)
    if direct['deferred_UIDs']:
        raise BatchLimitExceeded('Direct dependency batch exceeds the limit')
    cache = V.I._cache(sources)
    direct_ids = [m['UID'] for m in direct['original_method_roots']]
    requested, evidence, sites = {}, [], []
    result = direct
    known = set(direct_ids)
    callers = direct['original_method_roots']
    final_calls = {}
    while callers:
        layer, methods = _dispatch_layer(sources, selection, cache, callers, include_interfaces, follow_inherited,
                                         final_calls=final_calls)
        sites.extend(layer)
        previous_count = len(requested)
        for site in layer:
            signature = site['member']
            for uid, receivers in site.pop('groups').items():
                item, code = methods[uid]
                require((item['name'], item['descriptor']) == (signature['name'], signature['descriptor'])
                        and not item['access'] & 0x40a and (not signature['interface'] or item['access'] & 1),
                        'Incompatible virtual or interface implementation')
                if item['already_selected_Code']:
                    status = 'selected'
                elif code is None:
                    status = 'native'
                elif uid in known:
                    status = 'direct' if uid not in requested else 'request'
                elif site['table_selected'] and (result is not direct or
                                                (reuse_interface_tables if signature['interface'] else reuse_virtual_tables)):
                    status = 'retained'
                else:
                    status = 'request'
                    requested[uid] = item
                evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'], table=site['table'],
                                     UID=uid, receivers=receivers, status=status))
        if len(requested) == previous_count:
            break
        # Reuse the direct walker so each newly scheduled implementation also
        # contributes its private, static and constructor calls.
        result = B.discover_roots(sources, selection, [*roots, *requested.values()], max_methods=max_methods)
        if result['deferred_UIDs']:
            raise BatchLimitExceeded('Combined dependency batch exceeds the limit')
        final_ids = {m['UID'] for m in result['original_method_roots']}
        require(known <= final_ids and requested.keys() <= final_ids, 'Partial combined batch')
        if not follow_new_tables:
            break
        callers = [m for m in result['original_method_roots'] if m['UID'] not in known]
        known = final_ids
    if final_calls:
        result['inherited_final_calls'] = bind_inherited_finals(result['calls'], final_calls)
    return dict(result, direct_method_ids=direct_ids, additional_virtual_ids=list(requested),
                virtual_sites=sites, dispatch_sources=evidence, dispatch_rows_pruned=False,
                actual_graph_installed=False, execution_inferred=False)
