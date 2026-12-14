"""Expand a direct bytecode batch with the original virtual and interface targets."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'batch_virtual_sites', Path(__file__).with_name('original-invocation-batch.py'))
J = importlib.util.module_from_spec(spec)
spec.loader.exec_module(J)
V, B, require = J.V, J.C, J.require


def discover(sources, selection, stop, *, max_methods=512, include_interfaces=False):
    """Collect one dispatch layer without replacing runtime receiver selection."""
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int and max_methods > 0,
            'Unpruned dispatch and a positive batch limit required')
    require(type(include_interfaces) is bool, 'Boolean interface discovery setting required')
    direct = B.discover(sources, selection, stop, max_methods=max_methods)
    require(not direct['deferred_UIDs'], 'Direct dependency batch exceeds the limit')
    selected = selection['selected_methods']
    cache = V.I._cache(sources)
    sites = []
    for caller in direct['original_method_roots']:
        cls = sources.lookup(caller['loader'], caller['owner'])
        raw = sources.raw(cls)
        body = raw.code(raw.methods[cls['method_ids'].index(caller['UID'])])
        for op in B.IR.stream(body['bytes']):
            if include_interfaces and op['opcode'] == 185:
                sites.append(J._interface_site(sources, selection, cache, caller, raw, op))
                continue
            if op['opcode'] != 182:
                continue
            edge, _ = B._resolve(sources, selected, caller, raw, op)
            if edge['kind'] == 'virtual-dispatch':
                site = V._site(sources, selection, cache, caller, raw, op, reuse_object_table=True)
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
    direct_ids = [m['UID'] for m in direct['original_method_roots']]
    requested, evidence = {}, []
    for site in sites:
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
            elif uid in direct_ids:
                status = 'direct'
            else:
                status = 'request'
                requested[uid] = item
            evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'], table=site['table'],
                                 UID=uid, receivers=receivers, status=status))

    # Run the normal traversal again so direct callees of the new implementations
    # are checked by the same rules as the initially observed method.
    result = B.discover_roots(sources, selection, [stop['target'], *requested.values()], max_methods=max_methods)
    require(not result['deferred_UIDs'], 'Combined dependency batch exceeds the limit')
    final_ids = {m['UID'] for m in result['original_method_roots']}
    require(final_ids.issuperset(direct_ids) and final_ids.issuperset(requested), 'Partial combined batch')
    return dict(result, direct_method_ids=direct_ids, additional_virtual_ids=list(requested),
                virtual_sites=sites, dispatch_sources=evidence, dispatch_rows_pruned=False,
                actual_graph_installed=False, execution_inferred=False)
