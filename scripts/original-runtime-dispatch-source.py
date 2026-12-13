"""Combine new virtual tables with retained tables extended by generated classes.

Original Class files describe only the original receivers. A retained Object
method can have extra receivers and overrides from the published namespace.
Keep both views so that the linker can compare every row in the executable.
"""
import importlib.util
from pathlib import Path


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MIXED = _load('original-mixed-dispatch-source')
EXPANDED = _load('original-dispatch-expanded-source')
# This private reader also supports the public, overridable Object.toString.
EXPANDED.SIGNATURES = EXPANDED.SIGNATURES | {('toString', '()Ljava/lang/String;')}
T, require = MIXED.T, MIXED.require


def runtime_tables(original, retained):
    """Rebuild a disjoint set of runtime tables with exact source digests."""
    tables = dict(original)
    for key, table in tables.items():
        require(key == str(table['id']), 'New table identity mismatch')
    for record in retained:
        key = str(record['table_id'])
        require(key not in tables, 'Duplicate runtime table')
        tables[key] = EXPANDED.runtime_table(record)
    return tables


def project(sources, current, delta, table_owners, actual_objects, prefix, namespace):
    changes = delta['source_map_additions']
    old_delta = MIXED.partition(delta, table_owners)
    emitted = T.project(sources, current, delta)
    old = EXPANDED.project(sources, current, old_delta, table_owners, actual_objects, prefix, namespace)
    require(emitted['complete_cached_data_replay'] and not emitted['receiver_pruning']
            and old['verified'] and old['complete_retained_table_Source_replayed']
            and not old['tables'] and set(old['sites']) < set(emitted['sites']),
            'Expected new sites plus retained table constraints')
    require(set(emitted['tables']) == set(changes['selected_dispatch_tables'])
            and {str(r['table_id']) for r in old['retained_tables']} == set(table_owners),
            'Incomplete new or retained receiver table coverage')
    require(set(emitted['exports']) == set(changes['selected_dispatch_data_sha256'])
            and not any(MIXED.TABLE + key in emitted['exports'] for key in table_owners),
            'Retained tables must not be emitted a second time')
    facts = [row for row in emitted['original_callers'] if row['label'] in old['sites']]
    require(facts == old['original_callers'], 'Retained call site Class or Code differs')
    tables = runtime_tables(changes['selected_dispatch_tables'], old['retained_tables'])
    require(set(tables) == {str(site['table']) for site in changes['selected_dispatch_sites'].values()},
            'Runtime receiver table set differs from call sites')
    inputs = {}
    for ref in [*emitted['inputs'], *old['inputs'], T.A.artifact(MIXED.__file__), T.A.artifact(__file__)]:
        require(inputs.setdefault(ref['path'], ref) == ref, 'Dispatch source identity changed')
    return dict(emitted, verified=True, inputs=list(inputs.values()), new_tables=len(emitted['tables']),
                retained_tables=old['retained_tables'], retained_sites=old['sites'],
                retained_target_Code_selection=old['retained_target_Code_selection'],
                retained_unselected_target_UIDs=old['retained_unselected_target_UIDs'],
                complete_retained_table_Source_replayed=True, retained_whole_owner_PE_required=True,
                source_projection_inverse=old['source_projection_inverse'],
                runtime_projection_inverse=old['runtime_projection_inverse'],
                generated_receiver_count=old['generated_receiver_count'],
                linked_receiver_check_required=True, Source_only=True, actual_runtime_graph_installed=False)
