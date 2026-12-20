"""Reconstruct generated receiver rows on all sides of a newly linked Java batch.

The emitter only owns newly selected adapters. Their callers can reuse older
adapters and tables, including ones extended by named Java proxy classes.
Validate the complete path against one selection and one receiver inventory.
"""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'expanded_call_path', Path(__file__).with_name('original-call-path-linked.py'))
PATH = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PATH)
EXPANDED = PATH.EXPANDED
require = PATH.require


def _extensions(sources, selection, tables, sites, records):
    root = sources.lookup('bootstrap', 'java/lang/Object')
    extensions, inputs = {}, {}
    for key, table in tables.items():
        routes = {name: site for name, site in sites.items() if site['table'] == table['id']}
        require(routes, 'Missing callers for receiver table')
        if table['interface']:
            owners = {site['dispatch']['resolved_owner'] for site in routes.values()}
            require(len(owners) == 1, 'Conflicting interface declarations')
            if root['id'] in owners:
                declaration = EXPANDED.object_declaration(sources, selection, root, table['resolved_method'])
                require(declaration and declaration['class_id'] == root['id'], 'Missing Object declaration')
                rows = EXPANDED.interface_object_extension(sources, root, table, routes, declaration, records)
            else:
                rows, refs = EXPANDED.interface_extension(sources, table, routes, records,
                                                          selected_methods=selection['selected_methods'])
                for ref in refs:
                    require(inputs.setdefault(ref['path'], ref) == ref, 'Generated class input changed')
        else:
            method = EXPANDED.object_declaration(sources, selection, root, table['resolved_method'])
            if not method or method['class_id'] != root['id']:
                continue
            rows = EXPANDED.extension(table, method, root['id'], records)
        if rows:
            extensions[key] = rows
    return extensions, list(inputs.values())


def project(sources, selection, incoming, outgoing, emitted, prefix, namespace):
    """Require emitted, retained and previously selected dispatch on one call path."""
    path = PATH.project(selection, incoming, outgoing)
    return _complete(sources, selection, path, emitted, prefix, namespace)


def replay(sources, selection, methods, calls, emitted, prefix, namespace):
    """Recover both sides from original bytecode before appending any generated receivers."""
    path = PATH.replay(sources, selection, methods, calls)
    return _complete(sources, selection, path, emitted, prefix, namespace)


def replay_incoming(sources, selection, methods, calls, prefix, namespace):
    """A batch of direct helpers can still be called through older, expanded tables."""
    require(all(c['opcode'] in (183, 184) for c in calls), 'Expected direct helper calls')
    path = PATH.replay(sources, selection, methods, calls)
    require(path['calls'] and all(c['incoming'] and not c['outgoing'] for c in path['calls']),
            'Expected retained incoming dispatch only')
    return _expand(sources, selection, path, prefix, namespace, {})


def _complete(sources, selection, path, emitted, prefix, namespace):
    require(emitted['verified'] and emitted['complete_cached_data_replay']
            and emitted['linked_receiver_check_required'] and not emitted['receiver_pruning']
            and not emitted['writable_data'] and not emitted['Code_emitted'],
            'Verified read-only dispatch fragments required')
    tables, sites = path['tables'], path['sites']
    added = set(emitted['sites'])
    new = set(emitted['tables'])
    outgoing_sites = {row['label'] for row in path['calls'] if row['outgoing']}
    require(added and len(added) == len(emitted['sites']) and added <= outgoing_sites
            and len(new) == len(emitted['tables']) == emitted['new_tables'],
            'Missing or duplicated emitted dispatch site or table')
    keys = {str(sites[label]['table']) for label in added}
    retained = {str(item['table_id']): item for item in emitted['retained_tables']}
    require(len(retained) == len(emitted['retained_tables']) and new.isdisjoint(retained)
            and keys == new | retained.keys(), 'Table ownership differs from emitted sites')
    reused = {label for label in added if str(sites[label]['table']) in retained}
    require(reused == set(emitted['retained_sites']) and len(reused) == len(emitted['retained_sites']),
            'Retained adapter grouping differs')
    result = _expand(sources, selection, path, prefix, namespace, retained)
    extensions = result['generated_rows']
    require({k: rows for k, rows in extensions.items() if k in new} == emitted['new_interface_rows'],
            'New table generated receiver rows differ')
    require(sum(len(extensions.get(k, [])) for k in keys) == emitted['generated_receiver_count'],
            'Incorrect emitted receiver count')
    return result


def _expand(sources, selection, path, prefix, namespace, retained):
    tables, sites = path['tables'], path['sites']
    require(all(table == selection['selected_dispatch_tables'][key] for key, table in tables.items()),
            'Expected original receiver table')
    records = EXPANDED.receivers(prefix, namespace)
    extensions, inputs = _extensions(sources, selection, tables, sites, records)
    symbols = set(path['symbols'])
    runtime = {}
    for key, table in tables.items():
        rows = extensions.get(key, [])
        last = max((r['receiver'] for r in table['rows']), default=-1)
        for row in rows:
            require(type(row['receiver']) is int and row['receiver'] > last
                    and type(row['target']) is int and row['target'] >= 0 and row['error'] == 0,
                    'Invalid generated receiver order or target')
            last = row['receiver']
            symbols.add('boom_m' + str(row['target']))
        runtime[key] = dict(table, rows=table['rows'] + rows)
        if key in retained:
            item = retained[key]
            require(item['original_table'] == table and item['extension_rows'] == rows
                    and EXPANDED.runtime_table(item) == runtime[key],
                    'Retained assembly disagrees with selected receivers')
    return dict(path, tables=runtime, symbols=sorted(symbols), generated_rows=extensions,
                inputs=inputs, linked=False)
