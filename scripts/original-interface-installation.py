"""Carry pending Java interface targets across a verified native relink."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('installation_peers', Path(__file__).with_name('original-interface-companions.py'))
PEERS = module_from_spec(spec)
spec.loader.exec_module(PEERS)
require = PEERS.require


def plan(request, pending, retired, paths):
    """Derive the remaining diagnostics from the original receiver rows of this batch."""
    group = request['interface_implementations']
    require(request['verified'] and not request['dispatch_rows_pruned'] and not group['dispatch_rows_pruned']
            and not group['execution_inferred'] and not paths['execution_inferred'],
            'Unpruned original dispatch required')
    targets = {r['UID']: r['sites'] for r in group['candidates']}
    require(targets and len(targets) == len(group['candidates'])
            and all(type(uid) is int and uid >= 0 and sites for uid, sites in targets.items())
            and targets.keys() <= {m['UID'] for m in request['original_method_roots']},
            'Incomplete original interface implementations')
    labels = {f'boom_m{uid}' for uid in targets}
    require(len(retired) == len(labels) and set(retired) == labels, 'Unexpected diagnostic replacement')
    rows, remaining = {}, {}
    for name, records in pending.items():
        remaining[name] = []
        for record in records:
            label = record['symbol']
            require(label not in rows, 'Duplicate pending symbol')
            rows[label] = record['row']
            if label not in labels:
                remaining[name].append(record)
    require(len(set(rows.values())) == len(rows) and labels <= rows.keys(),
            'Missing or ambiguous diagnostic row')

    incoming = {(r['caller'], r['PC']): r for r in paths['calls'] if r['incoming']}
    require(len(incoming) == sum(r['incoming'] for r in paths['calls']), 'Duplicate incoming call')
    selection = dict(selected_dispatch_sites=paths['sites'], selected_dispatch_tables=paths['tables'])
    observed = {uid: {} for uid in targets}
    sites = {}
    for label, previous in group['sites'].items():
        current = incoming.get((previous['caller'], previous['PC']))
        require(previous['outgoing'] and previous['label'] == label, 'Unrelated original interface call')
        if not current:
            # An already implemented site may have no target in the new batch.
            require(all(label not in sites_for_uid for sites_for_uid in targets.values()),
                    'Missing incoming implementation call')
            continue
        require(all(previous[key] == current[key] for key in ('end_PC', 'label', 'table')),
                'Changed original caller or dispatch table')
        site, receivers = PEERS._table(selection, current)
        require(site['opcode'] == 185, 'Expected an interface receiver table')
        for receiver, uid in receivers.items():
            if uid in targets:
                observed[uid].setdefault(label, []).append(receiver)
        sites[label] = current
    require(observed == targets, 'Missing, reordered or changed receiver')
    return dict(remaining=remaining, replaced={k: rows[k] for k in sorted(labels)},
                targets=targets, sites=sites, execution_inferred=False)


def verify_linked(model, linked, symbols):
    """Bind each replacement to the new image and its ordinary method directory."""
    paths = linked['paths']
    require(not linked['execution_inferred'] and not paths['execution_inferred'],
            'Expected verified linked calls')
    calls = {(r['caller'], r['PC']): r for r in paths['calls']}
    require(len(calls) == len(paths['calls']), 'Duplicate linked call')
    for site in model['sites'].values():
        actual = calls.get((site['caller'], site['PC']))
        require(actual and actual['incoming'] and all(actual[k] == site[k] for k in ('label', 'table', 'end_PC'))
                and actual['call_RVA'] > 0 and actual['adapter_RVA'] == symbols[site['label']] > 0,
                'Unverified linked interface site')
    directory = {r['UID']: r for r in linked['directory']}
    require(len(directory) == len(linked['directory']), 'Duplicate method directory row')
    result = []
    for uid, sites in model['targets'].items():
        label = f'boom_m{uid}'
        row = directory.get(uid)
        require(uid in linked['entries'] and row and row['state'] == 1 and row['diagnostic_RVA'] == 0
                and row['entry_RVA'] == symbols[label] > 0, 'Replacement is not a callable method')
        result.append(dict(UID=uid, previous_diagnostic=model['replaced'][label],
                           entry_RVA=row['entry_RVA'], sites=sites))
    return dict(implementations=result, remaining=model['remaining'], execution_inferred=False)
