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


def _dispatch_layer(sources, selection, cache, callers, include_interfaces, follow_inherited, *,
                    final_calls=None, pending_finals=None, defer_interface=None, replay=None):
    selected = selection['selected_methods']
    sites = []
    for caller in callers:
        cls = sources.lookup(caller['loader'], caller['owner'])
        raw = sources.raw(cls)
        body = raw.code(raw.methods[cls['method_ids'].index(caller['UID'])])
        for op in B.dependency_instructions(caller, body, replay):
            if include_interfaces and op['opcode'] == 185:
                edge, _ = B._resolve(sources, selected, caller, raw, op)
                if edge['kind'] == 'object-get-class' or edge.get('private_interface'):
                    continue
                if defer_interface is not None and defer_interface(caller, raw, op):
                    J._interface_operand(op, body['bytes'], edge['member']['descriptor'])
                    continue
                sites.append(J._interface_site(sources, selection, cache, caller, raw, op))
                continue
            if op['opcode'] != 182:
                continue
            edge, _ = B._resolve(sources, selected, caller, raw, op)
            inherited = follow_inherited and edge['kind'] == 'inherited-or-special-resolution'
            if inherited and final_calls is not None:
                direct = V.selected_inherited_final(sources, selected, caller, edge, pending=pending_finals)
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


def _shared_interface_targets(sources, selection, cache, site, diagnostics):
    """Schedule by the symbolic class constraint while preserving the entire new table.

    A class Methodref can resolve to an abstract interface slot. Its invokevirtual
    table covers *all* implementations of that interface. Only reuse stops from
    an already installed invokeinterface table with the exact same receiver rows.
    """
    inherited = site['inherited']
    table = cache.table(site['table'])
    mirrors = [row for row in selection['selected_dispatch_tables'].values()
               if row['interface'] and row['resolved_method'] == inherited['resolved_method']
               and row['diagnostic'] is None and row['array_target'] is None
               and row['rows'] == table['rows']]
    if not mirrors:
        return set()
    require(len(mirrors) == 1, 'Ambiguous retained interface table')
    mirror, = mirrors
    require(mirror['id'] != table['id'] and mirror == cache.table(mirror['id'])
            and selection['selected_dispatch_tables'].get(str(mirror['id'])) == mirror,
            'Retained interface table differs from original dispatch')
    constraint = inherited['symbolic_owner']
    admitted = []
    targets = set()
    for row in table['rows']:
        cid = row['receiver']
        cls, typ = sources.classes[cid], sources.types[cid]
        require(typ['id'] == cls['id'] == cid and typ['kind'] == 1
                and typ['name'] == cls['name'] and typ['defining_loader'] == cls['origin']['loader']
                and typ['source_sha256'] == cls['origin']['sha256']
                and inherited['resolved_owner'] in typ['ancestors'],
                'Inconsistent original receiver type')
        if cid == constraint or constraint in typ['ancestors']:
            admitted.append(cid)
            if row['target'] is not None:
                targets.add(row['target'])
    # One admissible receiver requires the implementation for its entire group.
    retained = {uid for uid in site['groups'].keys() - targets
                if str(uid) not in selection['selected_methods'] and f'boom_m{uid}' in diagnostics}
    if retained:
        site['shared_interface'] = dict(table=mirror['id'], receiver_constraint=constraint,
                                        compatible_receivers=admitted, retained_targets=sorted(retained))
    return retained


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
        edge.update(kind='original-code' if direct.get('requires_code') else 'selected',
                    target=direct['resolved_method'], defining_class=direct['resolved_owner'],
                    inherited_final=True)
        finals.append(direct)
    require(not pending, 'Missing original final call')
    return finals


def discover(sources, selection, stop, *, max_methods=512, include_interfaces=False,
             follow_new_tables=False, follow_inherited=False, reuse_virtual_tables=False,
             reuse_interface_tables=False, extra_roots=(), follow_final_calls=False,
             follow_retained=()):
    """Expand original dispatch targets without substituting direct calls.

    Optionally follow calls inside newly discovered bodies until every new
    table has been visited. With reuse_virtual_tables, even the first layer
    can use an identical installed virtual table. Keep its complete receiver
    evidence, including overrides that still lead to diagnostics. Interface
    reuse is separate so forwarding calls may still expand installed tables.
    Carry any additional original roots through every dependency walk.
    A retained dependency can be requested at its original caller and PC.
    This preserves the virtual path to that caller, even across new tables.
    """
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int and max_methods > 0,
            'Unpruned dispatch and a positive batch limit required')
    require(type(include_interfaces) is bool, 'Boolean interface discovery setting required')
    require(type(follow_new_tables) is bool, 'Boolean nested dispatch setting required')
    require(type(follow_inherited) is bool, 'Boolean inherited dispatch setting required')
    require(type(follow_final_calls) is bool and (not follow_final_calls or follow_inherited),
            'New final methods require inherited call resolution')
    require(type(reuse_virtual_tables) is bool, 'Boolean virtual table reuse setting required')
    require(type(reuse_interface_tables) is bool, 'Boolean interface table reuse setting required')
    remaining = set(follow_retained)
    require(not remaining or (reuse_virtual_tables and follow_new_tables and not extra_roots),
            'Retained calls require the original nested dispatch walk')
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
    diagnostics = None
    while callers:
        pending_finals = {} if follow_final_calls else None
        layer, methods = _dispatch_layer(sources, selection, cache, callers, include_interfaces, follow_inherited,
                                         final_calls=final_calls, pending_finals=pending_finals)
        sites.extend(layer)
        previous_count = len(requested)
        # A final inherited method is a direct dependency. Include it before
        # the next walk so its own calls and the common method limit apply.
        if pending_finals:
            for uid, item in pending_finals.items():
                if uid not in known:
                    requested[uid] = item
        for site in layer:
            signature = site['member']
            shared = set()
            if reuse_virtual_tables and not site['table_selected'] and site.get('abstract_interface_declaration'):
                if diagnostics is None:
                    diagnostics = set(selection.get('unprovided_diagnostic_symbols', ()))
                shared = _shared_interface_targets(sources, selection, cache, site, diagnostics)
            groups = site.pop('groups')
            for uid, receivers in groups.items():
                item, code = methods[uid]
                require((item['name'], item['descriptor']) == (signature['name'], signature['descriptor'])
                        and not item['access'] & 0x40a and (not signature['interface'] or item['access'] & 1),
                        'Incompatible virtual or interface implementation')
                position = site['caller'], site['PC'], site['table'], uid
                if position in remaining:
                    require(site['table_selected'] and not signature['interface'] and len(groups) == 1
                            and receivers and code and not item['already_selected_Code'] and uid not in known
                            and f'boom_m{uid}' in selection['unprovided_diagnostic_symbols']
                            and selection['selected_dispatch_tables'][str(site['table'])]['array_target'] is None,
                            'Expected one pending implementation at the retained virtual call')
                    remaining.remove(position)
                    status = 'request'
                    requested[uid] = item
                elif item['already_selected_Code']:
                    status = 'selected'
                elif code is None:
                    status = 'native'
                elif uid in known:
                    status = 'direct' if uid not in requested else 'request'
                elif uid in shared:
                    status = 'retained'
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
    require(not remaining, 'Retained dependency missing from the original dispatch walk')
    if final_calls:
        result['inherited_final_calls'] = bind_inherited_finals(result['calls'], final_calls)
    return dict(result, direct_method_ids=direct_ids, additional_virtual_ids=list(requested),
                virtual_sites=sites, dispatch_sources=evidence, dispatch_rows_pruned=False,
                actual_graph_installed=False, execution_inferred=False)
