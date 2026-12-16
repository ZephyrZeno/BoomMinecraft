"""Select a source replay for a batch of original virtual call sites."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'batch_runtime_tables', Path(__file__).with_name('original-runtime-dispatch-source.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
require, TABLE, CONSTRAINT = R.require, R.MIXED.TABLE, R.MIXED.CONSTRAINT


def classify(delta, table_owners):
    """Classify by table identity, since many call sites can share one table."""
    require(delta.get('verified_unchanged_prefix_and_explicit_additions') is True,
            'Verified original source delta required')
    changes = delta['source_map_additions']
    sites = changes['selected_dispatch_sites']
    new = changes['selected_dispatch_tables']
    require(sites, 'No new call sites')
    needed = set()
    for label, row in sites.items():
        require(label == row['label'] and type(row['table']) is int and row['table'] >= 0,
                'Invalid original call site')
        needed.add(str(row['table']))
    require(all(type(row['id']) is int and key == str(row['id']) for key, row in new.items()),
            'Wrong new table identity')
    retained = needed - new.keys()
    require(new.keys() <= needed and retained == table_owners.keys(),
            'Missing, duplicated or unrelated table ownership')
    expected = {TABLE + key for key in new} | {CONSTRAINT + label for label in sites}
    require(changes['selected_dispatch_data_sha256'].keys() == expected,
            'Each new table or constraint needs its original fragment')
    if not retained:
        return 'new'
    return 'mixed' if new else 'retained'


def _new_interfaces(sources, new, sites, prefix, namespace):
    """Resolve generated receivers even when a new interface has no original implementations."""
    rows, refs = {}, []
    interfaces = {k: t for k, t in new.items() if t.get('interface')}
    if interfaces:
        records = R.EXPANDED.receivers(prefix, namespace)
        for key, table in interfaces.items():
            extra, inputs = R.EXPANDED.interface_extension(sources, table, sites, records)
            if extra:
                rows[key] = extra
                refs.extend(inputs)
    return rows, refs


def _extended_tables(new, extensions):
    tables = dict(new)
    for key, rows in extensions.items():
        require(key in new and new[key]['interface'] and rows, 'Expected new interface table')
        table = new[key]
        last = max((row['receiver'] for row in table['rows']), default=-1)
        for row in rows:
            require(type(row['receiver']) is int and row['receiver'] > last
                    and type(row['target']) is int and row['target'] >= 0 and row['error'] == 0,
                    'Expected ordered generated interface implementations')
            last = row['receiver']
        tables[key] = dict(table, rows=table['rows'] + rows)
    return tables


def _emit_interfaces(result, new, extensions):
    """Change only verified table fragments and add the exact additional method imports."""
    tables = _extended_tables(new, extensions)
    imports = set(result['imports'])
    header = 'option casemap:none\n'
    def declarations():
        return header + ''.join('EXTERN ' + name + ':BYTE\n' for name in sorted(imports))
    prefix = declarations()
    require(result['assembly'].startswith(prefix), 'Unexpected dispatch import header')
    body = result['assembly'][len(prefix):]
    for key, rows in extensions.items():
        original = R.T.D.table_source(new[key])
        require(body.count(original) == 1, 'Expected one complete original table fragment')
        body = body.replace(original, R.T.D.table_source(tables[key]), 1)
        imports.update('boom_m' + str(row['target']) for row in rows)
    return dict(result, assembly=declarations() + body, imports=sorted(imports),
                generated_receiver_count=result['generated_receiver_count'] + sum(map(len, extensions.values())))


def project_existing(previous, current, delta, calls):
    """Reuse complete, already emitted adapters for newly compiled callers."""
    require(delta.get('verified_unchanged_prefix_and_explicit_additions') is True and calls
            and previous['dispatch_rows_pruned'] is False and current['dispatch_rows_pruned'] is False,
            'Complete original call sites required')
    changes = delta['source_map_additions']
    for name in ('selected_dispatch_sites', 'selected_dispatch_tables', 'selected_dispatch_data_sha256'):
        require(not changes[name] and previous[name] == current[name], 'Dispatch data changed')
    added = changes['selected_methods']
    require(set(added) == current['selected_methods'].keys() - previous['selected_methods'].keys()
            and all(current['selected_methods'][k] == v for k, v in added.items()),
            'Selection differs from original method delta')
    sites, tables, positions = {}, {}, set()
    for call in calls:
        uid, pc, label = call['caller'], call['PC'], call['label']
        site = current['selected_dispatch_sites'].get(label)
        key = str(call['table'])
        table = current['selected_dispatch_tables'].get(key)
        require(type(uid) is int and str(uid) in added and type(pc) is int and pc >= 0
                and (uid, pc) not in positions and site and table
                and site['label'] == label and not site['diagnostic'] and not table['diagnostic']
                and type(call['table']) is int and type(site['table']) is int and type(table['id']) is int
                and call['table'] == site['table'] == table['id'] >= 0
                and site['caller_methods'].count(uid) == 1
                and site['caller_class'] == added[str(uid)]['class_id']
                and site['class_sha256'] == added[str(uid)]['source_sha256']
                and site['resolved_method'] == table['resolved_method'],
                'Call differs from the retained site')
        require(all(current['selected_dispatch_data_sha256'].get(k)
                    for k in (TABLE + key, CONSTRAINT + label)), 'Missing retained dispatch data')
        positions.add((uid, pc))
        sites[label], tables[key] = site, table
    return dict(verified=True, mode='existing', sites=sites, tables=tables,
                calls=len(positions), new_tables=0, exports=[], receiver_pruning=False,
                linked_receiver_check_required=True, Source_only=True, actual_runtime_graph_installed=False)


def verify_existing(image, symbols, proof, previous, current, delta, calls):
    """Bind the same calls again and compare the linked constraints and every row."""
    expected = project_existing(previous, current, delta, calls)
    require(proof == expected, 'Existing dispatch plan differs from selected calls')
    return R.MIXED.verify_linked(image, symbols, expected['tables'], expected['sites'])


def project(sources, current, delta, table_owners, actual_objects, prefix, namespace):
    mode = classify(delta, table_owners)
    changes = delta['source_map_additions']
    new = changes['selected_dispatch_tables']
    sites = changes['selected_dispatch_sites']
    if mode == 'new':
        result = R.T.project(sources, current, delta)
        result.update(retained_sites=[], retained_tables=[], retained_unselected_target_UIDs=[],
                      retained_target_Code_selection=[], generated_receiver_count=0,
                      retained_whole_owner_PE_required=False)
    elif mode == 'retained':
        result = R.EXPANDED.project(sources, current, delta, table_owners, actual_objects, prefix, namespace)
        result['retained_sites'] = list(result['sites'])
    else:
        result = R.project(sources, current, delta, table_owners, actual_objects, prefix, namespace)
    require(result['complete_cached_data_replay'] and not result['receiver_pruning']
            and not result['writable_data'] and not result['Code_emitted'],
            'Expected complete read-only dispatch data')
    require(set(result['sites']) == sites.keys() and set(result['tables']) == new.keys()
            and set(result['exports']) == changes['selected_dispatch_data_sha256'].keys(),
            'Call sites or emitted data differ from original delta')
    reused = {label for label, site in sites.items() if str(site['table']) in table_owners}
    require(set(result['retained_sites']) == reused and
            (not reused or result['complete_retained_table_Source_replayed']),
            'Unverified retained call sites')
    extensions, refs = _new_interfaces(sources, new, sites, prefix, namespace)
    if extensions:
        result = _emit_interfaces(result, new, extensions)
    tables = R.runtime_tables(_extended_tables(new, extensions), result['retained_tables'])
    require(tables.keys() == new.keys() | table_owners.keys(), 'Runtime table coverage differs')
    inputs = {item['path']: item for item in result['inputs']}
    for module in (R, R.MIXED, R.T, R.EXPANDED, R.EXPANDED.VIRTUAL):
        refs.append(R.T.A.artifact(module.__file__))
    for ref in refs:
        require(inputs.setdefault(ref['path'], ref) == ref, 'Dispatch source changed')
    return dict(result, verified=True, mode=mode, new_tables=len(new), inputs=list(inputs.values()),
                new_interface_rows=extensions,
                linked_receiver_check_required=True, Source_only=True, actual_runtime_graph_installed=False)


def verify_linked(image, symbols, proof, changes):
    """Reconstruct all new and reused receiver rows before reading the linked tables."""
    require(proof['verified'] and proof['linked_receiver_check_required'], 'Dispatch replay required')
    sites = changes['selected_dispatch_sites']
    new = _extended_tables(changes['selected_dispatch_tables'], proof.get('new_interface_rows', {}))
    tables = R.runtime_tables(new, proof['retained_tables'])
    require(set(proof['sites']) == sites.keys() and
            tables.keys() == {str(site['table']) for site in sites.values()}, 'Incomplete receiver set')
    return R.MIXED.verify_linked(image, symbols, tables, sites)
