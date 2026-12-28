"""Select the code reachable from the observed callback implementations first.

Keep every original receiver in the data. Only the order of preparation changes.
An unresolved receiver remains an external symbol and prevents final linking.
"""
from collections import defaultdict


def select(require, roots, walk, facts, additions, installed, targets):
    require(roots and not walk['receiver_pruning'] and not walk['missing_ids'],
            'A complete unpruned callback projection is required')
    candidates = set(walk['method_ids'])
    require(candidates == {int(i) for i in facts} and set(roots) <= candidates,
            'Missing original method identity')
    edges, receivers = defaultdict(set), defaultdict(set)
    blocked = {i for i in candidates if facts[str(i)]['class_id'] not in installed}
    for users in walk['other'].values():
        blocked.update(users)
    for child, callers in walk['direct'].items():
        require(int(child) in candidates and set(callers) <= candidates, 'Missing direct method body')
        for caller in callers:
            edges[caller].add(int(child))
    sites = additions['selected_dispatch_sites']
    tables = additions['selected_dispatch_tables']
    require(sites.keys() == walk['virtual'].keys() and tables.keys() == walk['new_tables'].keys(),
            'Missing original callback receiver inventory')
    by_table = {key: targets(table, require) for key, table in tables.items()}
    for label, callers in walk['virtual'].items():
        key = str(sites[label]['table'])
        require(key in tables or key in walk['retained_tables'], 'Missing original table')
        if key in tables:
            for caller in callers:
                receivers[caller].update(by_table[key] & candidates)

    def direct(seeds):
        found = set(seeds)
        queue = list(found)
        for uid in queue:
            for child in sorted(edges[uid] - found):
                found.add(child)
                queue.append(child)
        return found

    mandatory = direct(roots)
    require(not mandatory.intersection(blocked), 'A direct dependency still needs a provider or class')
    # Accept complete mutually recursive groups. A single blocked import
    # prevents selection of every direct caller, including its whole cycle.
    parents = defaultdict(set)
    for uid, children in edges.items():
        for child in children:
            parents[child].add(uid)
    queue = list(blocked)
    for uid in queue:
        for caller in sorted(parents[uid] - blocked):
            blocked.add(caller)
            queue.append(caller)
    active = set(mandatory)
    queue = sorted(active)
    waiting = set()
    for uid in queue:
        waiting.update(receivers[uid] & blocked)
        for child in sorted((edges[uid] | receivers[uid]) - active - blocked):
            active.add(child)
            queue.append(child)
    return dict(mandatory=sorted(mandatory), methods=sorted(active), pending=sorted(waiting),
                sites=sorted(k for k, users in walk['virtual'].items() if active.intersection(users)))


def project(entry, sources, previous, projection, methods, units, *, read_assembly, known, save_data):
    """Reopen selected Code and require unchanged tables and every external receiver."""
    require = entry.require
    ready = entry._load('original-ready-batch')
    lazy = entry._load('original-lazy-dispatch-batch')
    callbacks = entry._load('original-callback-imports')
    pack = entry._load('original-method-pack')
    classes = entry._load('original-entry-class-batch').ClassRequirements(entry.D, sources, previous)
    require(projection['verified'] and not projection['linked'] and not projection['executed']
            and not projection['missing_initializers'] and not projection['runtime_admission_complete'],
            'Expected complete unlinked callback projection')
    origins = entry._implementations(sources, previous, projection['stop'])
    require(list(origins) == projection['roots'], 'Different observed callback roots')
    dispatch = projection['dispatch']['additions']
    priority = select(require, list(origins), projection['walk'], projection['methods'], dispatch,
                      classes.known, callbacks._targets)
    ids = priority['methods']
    source, facts = callbacks._originals(entry, sources, previous, methods, units, ids)
    require(all(projection['methods'][k] == row for k, row in facts.items()), 'Changed callback code')
    rows = entry._requests(source)
    initial = classes.collect(rows, source)
    require(not initial and not classes.added, 'Additional class installation required')
    code = [methods[i] for i in ids]
    objects = [units[i] for i in ids]
    bundle = pack.pack(code, objects, lambda ref: read_assembly(ref).decode('ascii'),
                       ready.BATCH_SOURCE.procedure_spans, sources=sources)
    selected = dict(previous, selected_methods={**previous['selected_methods'], **facts})
    proposal = ready.ADAPTERS.select(sources, selected, code, priority['sites'])
    data, additions = proposal['dispatch_data'], proposal['additions']
    require(data and data['complete_cached_data_replay'] and not data['receiver_pruning']
            and data['sites'] == priority['sites'], 'Changed priority dispatch')
    for key in ('selected_dispatch_sites', 'selected_dispatch_tables'):
        require(all(dispatch[key][name] == row for name, row in additions[key].items()),
                'Changed original dispatch entry')
    pending = data['unselected_target_UIDs']
    require(pending and set(priority['pending']) <= set(pending), 'Missing external receiver')
    current = dict(selected, **{k: {**selected.get(k, {}), **rows} for k, rows in additions.items()})
    delta = lazy.P.T.A.source_difference(selected, current)
    nominal = dict(data, verified=True, assembly=save_data(data['assembly'].encode('ascii')))
    qualification = lazy.P.qualify(sources, current, delta, nominal)
    names = {f'boom_m{i}' for i in pending}
    require(names == {row['symbol'] for row in qualification['rows']}, 'Different pending Code')
    adapters = ready._adapter_assembly(proposal, code, objects, None, pending)
    require(set(bundle['imports']) - known == set(adapters['exports'])
            and not set(adapters['imports']) - known - set(data['exports'])
            and set(data['imports']) - known - set(bundle['exports']) == names,
            'Missing priority dependency or hidden pending import')
    return dict(priority=priority, facts=facts, requests=rows, bundle=bundle, adapters=adapters,
                data=data, additions=additions, pending=sorted(names), pending_methods=qualification['rows'],
                inputs=proposal['inputs'] + qualification['inputs'], receiver_pruning=False,
                verified=True, linked=False, executed=False, runtime_admission_complete=False, full_game_ready=False)
