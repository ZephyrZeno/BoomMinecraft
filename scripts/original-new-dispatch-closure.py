"""Extend a replay request with missing implementations from newly selected tables."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'dispatch_closure_routed', Path(__file__).with_name('original-routed-method-batch.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
B, require = R.B, R.require


def targets(changes, selection, initial, cache):
    sites = changes['selected_dispatch_sites']
    tables = changes['selected_dispatch_tables']
    present = set(selection['selected_methods']) | set(selection.get('selected_runtime_provider_natives', {}))
    current = {m['UID'] for m in initial}
    require(len(current) == len(initial) and all(str(uid) not in present for uid in current),
            'Distinct unselected roots required')
    require(selection['dispatch_rows_pruned'] is False and
            tables.keys().isdisjoint(selection['selected_dispatch_tables']), 'Unexpected retained table')
    wanted = {}
    for key, table in tables.items():
        require(str(table['id']) == key and cache.table(table['id']) == table
                and table['diagnostic'] is None and table['array_target'] is None,
                'Expected the original receiver table')
        linked = [(label, s) for label, s in sites.items() if s['table'] == table['id']]
        require(linked, 'Orphan receiver table')
        for label, site in linked:
            require(label == site['label'] and cache.site(label) == site and site['diagnostic'] is None
                    and site['opcode'] == (185 if table['interface'] else 182)
                    and site['resolved_method'] == table['resolved_method']
                    and current.intersection(site['caller_methods']), 'Missing original caller or resolution')
        for receiver, uid in R.Q.V.V._receivers(table).items():
            if uid is not None and uid not in current and str(uid) not in present:
                wanted.setdefault(uid, []).append(dict(table=table['id'], receiver=receiver))
    return wanted


def expand(sources, selection, initial, delta, lazy, *, max_methods=512):
    """Re-read direct dependencies once per UID and keep complete receiver evidence."""
    require(initial['verified'] and not initial['deferred_UIDs']
            and delta['verified_unchanged_prefix_and_explicit_additions'], 'Incomplete original selection')
    roots = initial['original_method_roots']
    require({r['UID'] for r in roots} == set(delta['new_method_ids']), 'Wrong original root set')
    cache = R.Q.V.I._cache(sources)
    changes = delta['source_map_additions']
    wanted = targets(changes, selection, roots, cache)
    require(sorted(lazy) == sorted(f'boom_m{uid}' for uid in wanted), 'Unexplained dispatch target')
    implementations = {}
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid not in wanted:
                continue
            require(uid not in implementations, 'Ambiguous receiver implementation')
            method, _, body = B._method(sources, cls, slot, selection['selected_methods'])
            require(body is not None and not method['access'] & 0x40a and not method['already_selected_Code'],
                    'Expected an unselected instance method with Code')
            for hit in wanted[uid]:
                sites = [s for s in changes['selected_dispatch_sites'].values() if s['table'] == hit['table']]
                for site in sites:
                    host = sources.classes[site['caller_class']]
                    member = sources.raw(host).member(site['constant'])
                    require((member['name'], member['descriptor']) == (method['name'], method['descriptor'])
                            and member['interface'] == (site['opcode'] == 185),
                            'Wrong receiver method signature')
            implementations[uid] = method
    require(implementations.keys() == wanted.keys(), 'Missing dispatch implementations')
    originals = [{k: v for k, v in r.items() if k not in ('loader', 'owner')} for r in roots]
    plan = B.discover_roots(sources, selection, originals + [implementations[k] for k in sorted(wanted)],
                            max_methods=max_methods)
    require(not plan['deferred_UIDs'] and plan['original_method_roots'][:len(roots)] == roots,
            'Combined dispatch replay is incomplete')
    return dict(plan, additional_targets=[dict(UID=k, rows=wanted[k]) for k in sorted(wanted)],
                dispatch_rows_pruned=False, actual_graph_installed=False, execution_inferred=False)
