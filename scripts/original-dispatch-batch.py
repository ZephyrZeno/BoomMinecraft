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
    tables = R.runtime_tables(new, result['retained_tables'])
    require(tables.keys() == new.keys() | table_owners.keys(), 'Runtime table coverage differs')
    inputs = {item['path']: item for item in result['inputs']}
    for module in (R, R.MIXED, R.T, R.EXPANDED):
        ref = R.T.A.artifact(module.__file__)
        require(inputs.setdefault(ref['path'], ref) == ref, 'Dispatch source changed')
    return dict(result, verified=True, mode=mode, new_tables=len(new), inputs=list(inputs.values()),
                linked_receiver_check_required=True, Source_only=True, actual_runtime_graph_installed=False)


def verify_linked(image, symbols, proof, changes):
    """Reconstruct all new and reused receiver rows before reading the linked tables."""
    require(proof['verified'] and proof['linked_receiver_check_required'], 'Dispatch replay required')
    sites = changes['selected_dispatch_sites']
    tables = R.runtime_tables(changes['selected_dispatch_tables'], proof['retained_tables'])
    require(set(proof['sites']) == sites.keys() and
            tables.keys() == {str(site['table']) for site in sites.values()}, 'Incomplete receiver set')
    return R.MIXED.verify_linked(image, symbols, tables, sites)
