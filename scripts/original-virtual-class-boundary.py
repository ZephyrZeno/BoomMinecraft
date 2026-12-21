"""Keep virtual targets with unavailable declaring Class states on their original stops."""
import importlib.util
from collections import defaultdict
from pathlib import Path


_spec = importlib.util.spec_from_file_location(
    'virtual_readiness', Path(__file__).with_name('original-method-readiness-source.py'))
READINESS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(READINESS)
require = READINESS.need


def project(request, previous, adapters, states):
    """Partition a replay without removing receivers or treating pending Code as ready.

    Only a virtual leaf reached through a new table can wait here. A direct
    dependency, an already provided symbol or a missing diagnostic must stop
    the build. The actual table is regenerated and checked again after linking.
    """
    require(request['verified'] and not request['dispatch_rows_pruned'] and not request['deferred_UIDs']
            and not previous['dispatch_rows_pruned'] and not adapters['dispatch_data']['receiver_pruning'],
            'Expected complete original requests and unpruned dispatch')
    requests = request['compiler_requests']
    missing = READINESS.required_classes(requests, previous['selected_classes'])
    by_class = {state['class_id']: state for state in states}
    require(missing and len(states) == len(by_class) and sorted(by_class) == missing,
            'Expected exactly the missing declaring Class states')
    by_id = {r['method_id']: r for r in requests}
    held = {uid for uid, r in by_id.items() if r['class_id'] in by_class}
    eligible = by_id.keys() - held
    require(eligible and held <= set(request['additional_virtual_ids'])
            and set(request['direct_method_ids']) <= eligible
            and (set(request['direct_method_ids']) | set(request['additional_virtual_ids'])
                 | {c['target'] for c in request['calls'] if c['kind'] == 'original-code'}) == by_id.keys(),
            'Cannot defer a direct method or an unknown target')
    roots = {r['UID']: r for r in request['original_method_roots']}
    require(len(roots) == len(request['original_method_roots']) == len(by_id) and roots.keys() == by_id.keys(),
            'Original method roots differ')
    require(all(call.get('target') not in held for call in request['calls'] if call['caller'] in eligible),
            'Deferred target has a direct Code dependency')
    additions = adapters['additions']
    sites, tables = additions['selected_dispatch_sites'], additions['selected_dispatch_tables']
    require(all(p['caller'] in eligible for p in adapters['positions']),
            'Cannot detach a caller from its adapter')
    rows = defaultdict(list)
    for key, table in tables.items():
        require(str(table['id']) == key and table['array_target'] not in held and not table['diagnostic'],
                'Invalid table or deferred array target')
        for row in table['rows']:
            if row['target'] in held:
                require(not row['error'], 'Deferred receiver has a dispatch error')
                rows[table['id'], row['target']].append(row['receiver'])
    evidence = []
    for edge in request['dispatch_sources']:
        uid = edge['UID']
        if uid not in held:
            continue
        site = sites.get(edge['site'])
        receivers = rows.get((edge['table'], uid))
        require(site and site['table'] == edge['table'] and not site['diagnostic']
                and edge['caller'] in eligible and edge['status'] == 'request'
                and any((p['caller'], p['PC'], p['label']) == (edge['caller'], edge['PC'], edge['site'])
                        for p in adapters['positions'])
                and receivers and sorted(receivers) == sorted(set(receivers)) == sorted(edge['receivers']),
                'Missing or changed virtual receiver evidence')
        evidence.append(edge)
    require({(e['table'], e['UID']) for e in evidence} == rows.keys()
            and {e['UID'] for e in evidence} == held, 'Unaccounted virtual receiver')
    pending = []
    for uid in sorted(held):
        r, root = by_id[uid], roots[uid]
        state = by_class[r['class_id']]
        initializer = state['initializer']
        label = 'boom_m' + str(uid)
        require(not state['diagnostic'] and initializer and initializer['assembly_emitted']
                and state['source_sha256'] == r['class_sha256'] == root['origin']['sha256']
                and root['ClassID'] == state['class_id'] and root['Class'] == state['name']
                and root['Code_SHA256'] == r['code_sha256'] and not root['access'] & 0x508
                and root['name'] == r['name'] and root['descriptor'] == r['descriptor']
                and r['name'] not in ('<clinit>', '<init>'), 'Wrong virtual owner or method')
        require(str(uid) not in previous['selected_methods']
                and str(initializer['method']) not in previous['selected_methods']
                and initializer['method'] not in by_id
                and label in previous['unprovided_diagnostic_symbols']
                and label not in previous['selected_function_sha256']
                and label in adapters['dispatch_data']['imports'], 'No original pending diagnostic')
        pending.append(dict(UID=uid, class_id=r['class_id'], initializer=initializer['method'], label=label))
    return dict(methods=sorted(eligible), pending=pending, receivers=evidence,
                dispatch_rows_pruned=False, executed=False)
