"""Batch sibling close() wrappers that share a compiled static release method.

Start from a real entry stop and only expand to concrete virtual calls already
present in the image. Each wrapper keeps its own Code and receiver table.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('release_diag', Path(__file__).with_name('original-entry-diagnostic-batch.py'))
DIAG = module_from_spec(spec)
spec.loader.exec_module(DIAG)
Q = DIAG.BATCH.Q
B = Q.B
require = B.require


def _shape(raw, body):
    """Return the getter signature and exact static destination, independent of pool numbering."""
    if not body or body['handlers'] or body['max_locals'] != 1 or body['max_stack'] != 1:
        return None
    ops = list(B.IR.stream(body['bytes']))
    if [op['opcode'] for op in ops] != [42, 182, 184, 177]:
        return None
    get, release = [raw.member(op['operand']['Constant']) for op in ops[1:3]]
    desc = get['descriptor']
    if (get['interface'] or release['interface'] or get['owner'] != raw.name
            or get['name'].startswith('<') or release['name'].startswith('<')
            or not desc.startswith('()L') or not desc.endswith(';')
            or release['descriptor'] != '(' + desc[2:] + ')V'):
        return None
    return get['name'], desc, release


def _concrete_sites(selection, classes, target):
    """Only take sites with a compiled caller and a row for their own declared receiver."""
    selected = selection['selected_methods']
    package = target['Class'].rpartition('/')[0]
    seen = {}
    for label, site in selection['selected_dispatch_sites'].items():
        uid = site['resolved_method']
        if (site['opcode'] != 182 or site['descriptor'] != '()V' or str(uid) in selected
                or site['diagnostic'] is not None):
            continue
        dispatch = site['dispatch']
        cid = dispatch['symbolic_owner']
        if dispatch['interface'] or dispatch['resolved_owner'] != cid:
            continue
        cls = classes[cid]
        if (cls['origin']['loader'] != target['origin']['loader'] or cls['origin'].get('generated')
                or cls['access'] & 0x600 or cls['name'].rpartition('/')[0] != package):
            continue
        callers = [m for m in site['caller_methods'] if str(m) in selected]
        if not callers:
            continue
        table = selection['selected_dispatch_tables'][str(site['table'])]
        require(label == site['label'] and table['id'] == site['table']
                and table['resolved_method'] == uid and table['diagnostic'] is None and not table['interface']
                and all(selected[str(m)]['class_id'] == site['caller_class']
                        and selected[str(m)]['source_sha256'] == site['class_sha256'] for m in callers),
                'Wrong release call owner or table')
        rows = [r for r in table['rows'] if r['receiver'] == cid]
        if not rows:
            continue
        require(len(rows) == 1 and rows[0]['target'] == uid and rows[0]['error'] == 0,
                'Invalid concrete release target')
        require(seen.setdefault(uid, cid) == cid, 'Ambiguous release declaration')
    return seen


def prepare(sources, selection, stop, *, max_methods=512, limit_peers=False):
    """Recover original methods, then re-resolve the complete combined call inventory."""
    require(stop['verified'] and stop['next_is_original_Java_Code_gap'] and not selection['dispatch_rows_pruned']
            and type(max_methods) is int and max_methods > 0, 'Expected an unpruned Java entry stop')
    target = stop['target']
    first = target['UID']
    require(stop['diagnostic']['canonical_symbol'] == f'boom_m{first}' and target['name'] == 'close'
            and target['descriptor'] == '()V', 'Expected the observed close method')
    selected = selection['selected_methods']
    hosts = _concrete_sites(selection, sources.classes, target)
    require(hosts.get(first) == target['ClassID'], 'No concrete caller for the original release method')
    roots = []
    expected = None
    for uid in [first, *sorted(hosts.keys() - {first})]:
        cls = sources.classes[hosts[uid]]
        require(cls['id'] == hosts[uid] and cls['method_ids'].count(uid) == 1, 'Wrong release class')
        method, raw, body = B._method(sources, cls, cls['method_ids'].index(uid), selected)
        if method['name'] != 'close' or method['descriptor'] != '()V' or method['access'] & 0x52f != 1:
            continue
        shape = _shape(raw, body)
        if uid == first:
            require(method == target and shape, 'Expected the original release wrapper')
            expected = shape
        if shape and shape == expected:
            roots.append(method)
    require(roots and roots[0] == target, 'Missing observed wrapper')
    # Peers are independent roots. Limit these before walking mandatory dependencies.
    if limit_peers:
        roots = roots[:max_methods]
    batch = B.discover_roots(sources, selection, roots, max_methods=max_methods)
    ids = [m['UID'] for m in roots]
    require(not batch['deferred_UIDs'] and [m['UID'] for m in batch['original_method_roots']] == ids,
            'Release group needs additional Code')
    static = [edge for edge in batch['calls'] if edge['opcode'] == 184]
    require(len(static) == len(ids) and all(edge['kind'] == 'selected' for edge in static)
            and len({edge['target'] for edge in static}) == 1, 'Expected one compiled release method')
    sites, methods = Q._dispatch_layer(sources, selection, Q.V.I._cache(sources),
                                       batch['original_method_roots'], False, True)
    require([site['caller'] for site in sites] == ids, 'Missing release getter')
    evidence = []
    for site in sites:
        require(site['table_selected'] and site.get('inherited') and site['groups'],
                'Expected an inherited getter with its complete installed table')
        for uid, receivers in site.pop('groups').items():
            item, body = methods[uid]
            require(item['already_selected_Code'] and body and (item['name'], item['descriptor']) == expected[:2],
                    'Getter needs an additional implementation')
            evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'], table=site['table'],
                                 UID=uid, receivers=receivers, status='selected'))
    batch.update(direct_method_ids=ids, additional_virtual_ids=[], virtual_sites=sites, dispatch_sources=evidence,
                 verified_interface_calls=[], required_interface_sites=[], required_interface_tables=[],
                 pending_interface_targets=[], link_ready=False, dispatch_rows_pruned=False,
                 actual_graph_installed=False, execution_inferred=False, actual_build=stop['actual_build'],
                 actual_PE=stop['actual_PE'], entry=stop['actual_observation'])
    batch['compiler_requests'] = DIAG.REPLAY.requests(stop, batch)
    return batch
