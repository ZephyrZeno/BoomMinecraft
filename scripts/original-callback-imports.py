"""Project original callback code and the dispatch adapters required by its COFF imports.

Only the previous executable and explicitly paired original methods may supply
code. A retained diagnostic can remain behind a receiver check. A direct call
to the same symbol always requests the real implementation.
"""
from collections import defaultdict, deque
import re


def _method_id(name):
    if re.fullmatch(r'boom_m(0|[1-9][0-9]*)', name):
        return int(name[6:])
    return None


def _targets(table, require):
    require(table['diagnostic'] is None, 'Unresolved dispatch table')
    targets = set()
    for row in [*table['rows'], dict(target=table['array_target'], error=table['array_error'])]:
        uid, error = row['target'], row['error']
        require(type(error) is int and (uid is None and error > 0
                or type(uid) is int and uid >= 0 and error == 0), 'Invalid receiver outcome')
        if uid is not None:
            targets.add(uid)
    return targets


def _walk(require, roots, units, known, diagnostics, previous, cache, *, special=None):
    """Expand each new table once, preserving its entire receiver and array inventory."""
    require(roots and len(roots) == len(set(roots)) and set(roots) <= units.keys()
            and not previous['dispatch_rows_pruned'] and not known.intersection(diagnostics),
            'Distinct paired implementations and disjoint physical providers required')
    pending = diagnostics.intersection(previous['unprovided_diagnostic_symbols'])
    retained = previous['selected_dispatch_tables']
    todo, visited = deque(roots), set()
    order, replacements = [], []
    external, direct, calls = defaultdict(set), defaultdict(set), defaultdict(set)
    tables, new, existing = {}, {}, {}
    while todo:
        uid = todo.popleft()
        if uid in visited:
            continue
        visited.add(uid)
        name = f'boom_m{uid}'
        if uid not in units:
            continue
        unit = units[uid]
        require(unit['UID'] == uid and unit['complete_COFF_equal'] is True
                and sorted(unit['exports']) == [name, name + '_body']
                and str(uid) not in previous['selected_methods'] and not known.intersection(unit['exports']),
                'Duplicate or unverified callback provider')
        order.append(uid)
        if name in diagnostics:
            replacements.append(name)
        for label in sorted(set(unit['imports']) - known):
            target = _method_id(label)
            if target is not None:
                direct[target].add(uid)
                todo.append(target)
                continue
            if not re.fullmatch(r'boom_batch_call_[0-9]+_[0-9]+_(182|185)', label):
                external[label].add(uid)
                continue
            if special is not None and special(uid, label):
                external[label].add(uid)
                continue
            lookup = getattr(cache, 'site_for', None)
            site = lookup(label, uid) if lookup is not None else cache.site(label)
            require(site['label'] == label and site['diagnostic'] is None and uid in site['caller_methods']
                    and label not in previous['selected_dispatch_sites'], 'Unverified original callback site')
            calls[label].add(uid)
            number = site['table']
            if number in tables:
                continue
            table = cache.table(number)
            require(number == table['id'], 'Different dispatch table')
            tables[number] = table
            targets = _targets(table, require)
            unresolved = {i for i in targets if f'boom_m{i}' not in known}
            require(all(str(i) not in previous['selected_methods'] for i in unresolved),
                    'Missing executable for a selected receiver')
            waiting = {i for i in unresolved if f'boom_m{i}' in pending}
            if str(number) in retained:
                require(retained[str(number)] == table and waiting == unresolved,
                        'Retained receiver table or physical diagnostic differs')
                existing[str(number)] = sorted(waiting)
            else:
                new[str(number)] = sorted(waiting)
                todo.extend(sorted(unresolved - waiting))
    missing = sorted(visited - units.keys())
    return dict(method_ids=order, missing_ids=missing, replacements=sorted(replacements),
                direct={str(k): sorted(v) for k, v in sorted(direct.items())},
                virtual={k: sorted(v) for k, v in sorted(calls.items())},
                other={k: sorted(v) for k, v in sorted(external.items())},
                new_tables=new, retained_tables=existing, receiver_pruning=False)


def direct_requests(calls, sources, selection, objects, missing):
    """Turn missing method symbols into original Code requests or explicit non-Code records."""
    require = calls.require
    wanted = {i for name in missing if (i := _method_id(name)) is not None}
    users = {i: [] for i in wanted}
    seen = set()
    for unit in objects:
        uid = unit['UID']
        require(uid not in seen and unit['complete_COFF_equal'] is True
                and sorted(unit['exports']) == [f'boom_m{uid}', f'boom_m{uid}_body'],
                'Unpaired or repeated method object')
        seen.add(uid)
        for name in set(unit['imports']):
            i = _method_id(name)
            if i in users:
                users[i].append(uid)
    require(not seen.intersection(wanted) and all(users.values()), 'Unreferenced or already paired method')
    return dict(_method_requests(calls, sources, selection, wanted),
                callers={str(i): sorted(users[i]) for i in sorted(wanted)})


def _method_requests(calls, sources, selection, wanted):
    require = calls.require
    owners = {}
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid in wanted:
                require(uid not in owners and not cls['origin'].get('transformed') and not cls['origin'].get('generated'), 'Ambiguous original owner')
                owners[uid] = cls, slot
    require(owners.keys() == wanted, 'Missing original owner')
    rows, unavailable = [], []
    for uid in sorted(wanted):
        cls, slot = owners[uid]
        method, _, body = calls._method(sources, cls, slot, selection['selected_methods'])
        require(method['UID'] == uid and not method['already_selected_Code'], 'Selected or incorrect direct target')
        request = dict(class_id=cls['id'], method_id=uid, class_sha256=cls['origin']['sha256'],
                       name=method['name'], descriptor=method['descriptor'], code_sha256=method['Code_SHA256'])
        if body is None:
            require(method['access'] & 0x500, 'Expected a native or abstract declaration')
            unavailable.append(dict(request, access=method['access']))
        else:
            rows.append(request)
    return dict(compiler_requests=rows, declarations=unavailable,
                runtime_admission_complete=False, linked=False, executed=False)


def missing_requests(calls, sources, previous, objects, walk, cache):
    """Keep a real method import or an original dispatch row for every queued UID."""
    require = calls.require
    missing = set(walk['missing_ids'])
    require(missing and len(missing) == len(walk['missing_ids']) and not walk['receiver_pruning']
            and {u['UID'] for u in objects} == set(walk['method_ids']), 'Incomplete callback walk')
    direct = [f'boom_m{i}' for i in missing if str(i) in walk['direct']]
    imports = direct_requests(calls, sources, previous, objects, direct)
    require(all(walk['direct'][i] == users for i, users in imports['callers'].items()),
            'Different direct callback users')
    tables = defaultdict(set)
    reached = {cache.site(label)['table'] for label in walk['virtual']}
    for name in walk['new_tables']:
        number = int(name)
        require(number in reached and name not in previous['selected_dispatch_tables'],
                'Unreachable or previously selected receiver table')
        table = cache.table(number)
        require(table['id'] == number, 'Different original receiver table')
        for uid in missing & _targets(table, require):
            tables[uid].add(number)
    require(set(tables) | {int(i) for i in imports['callers']} == missing,
            'Missing original source of a callback request')
    return dict(_method_requests(calls, sources, previous, missing), direct=imports,
                receiver_tables={str(i): sorted(tables[i]) for i in sorted(tables)})


def _originals(entry, sources, previous, methods, units, ordered):
    """Tie every COFF caller back to its immutable class, Code and entry procedure pair."""
    ready = entry._load('original-ready-batch')
    calls, require = entry.D.CODE, entry.require
    selected = previous['selected_methods']
    source, facts = [], {}
    for uid in ordered:
        method, unit = methods[uid], units[uid]
        fact = ready.ENTRY_CLOSURE._paired_method(method, unit)
        cls = sources.classes[method['Class']]
        item, _, body = calls._method(sources, cls, method['declared_slot'], selected)
        require(item['UID'] == uid and body and not item['already_selected_Code']
                and not cls['origin'].get('transformed') and item['access'] == method['access']
                and fact == dict(class_id=item['ClassID'], source_sha256=item['origin']['sha256'],
                                 code_sha256=item['Code_SHA256'], name=item['name'], descriptor=item['descriptor'])
                and bytes.fromhex(method['Code_hex']) == body['bytes'], 'Method differs from original Code')
        facts[str(uid)] = fact
        source.append(dict(item, owner=item['Class'], loader=item['origin']['loader']))
    return source, facts


def _expand(entry, sources, previous, roots, methods, units, known, diagnostics, cache, replay, classes):
    """Alternate object dependencies and active class uses until no paired initializer is left."""
    require = entry.require
    queue = list(roots)
    sources_by_id, facts, initializers, levels = {}, {}, {}, []
    while True:
        walk = _walk(require, queue, units, known, diagnostics, previous, cache)
        ordered = walk['method_ids']
        fresh = [uid for uid in ordered if uid not in sources_by_id]
        batch, additions = _originals(entry, sources, previous, methods, units, fresh)
        sources_by_id.update(zip(fresh, batch, strict=True))
        facts.update(additions)
        require(sources_by_id.keys() == set(ordered), 'Discarded original dependencies during class expansion')
        # A new initializer may itself refer to other classes, receiver tables or direct targets.
        requests = entry._requests(list(sources_by_id.values()))
        initial = entry._requests(classes.collect(requests, batch, replay=replay))
        next_ids = []
        for row in initial:
            uid = row['method_id']
            require(uid not in initializers and uid not in sources_by_id, 'Repeated class initializer')
            initializers[uid] = row
            if uid in units:
                require(replay.requests[uid] == row, 'Mismatched precompiled initializer')
                next_ids.append(uid)
        levels.append(dict(new_methods=len(fresh), required_classes=len(classes.added),
                           initializers=[r['method_id'] for r in initial], reused=next_ids))
        if not next_ids:
            break
        queue.extend(next_ids)
    require(entry._requests([sources_by_id[uid] for uid in roots]) == entry._requests(list(roots.values())),
            'Different original callback implementations')
    pending = [row for uid, row in initializers.items() if uid not in sources_by_id]
    return dict(walk=walk, methods=facts, levels=levels, initializer_requests=list(initializers.values()),
                missing_initializers=pending, required_classes=[classes.added[i] for i in sorted(classes.added)])


def _dispatch(entry, sources, previous, facts, methods, objects, walk, diagnostics, save_data):
    """Rebuild every cached call and require the physical old stop for each pending receiver."""
    ready = entry._load('original-ready-batch')
    lazy = entry._load('original-lazy-dispatch-batch')
    require = entry.require
    prior = dict(previous, selected_methods={**previous['selected_methods'], **facts})
    sites = sorted(walk['virtual'])
    proposal = ready.ADAPTERS.select(sources, prior, methods, sites)
    data = proposal['dispatch_data']
    require(data and data['sites'] == sites and data['tables'] == sorted(walk['new_tables'])
            and proposal['retained_tables'] == sorted(walk['retained_tables']),
            'Original site or dispatch table inventory changed')
    for name, callers in walk['virtual'].items():
        require(callers == sorted({r['caller'] for r in proposal['positions'] if r['label'] == name}),
                'Call site differs from COFF imports')
    labels = {f'boom_m{i}' for values in walk['new_tables'].values() for i in values if str(i) not in facts}
    require(labels == {f'boom_m{i}' for i in data['unselected_target_UIDs']},
            'Unverified new receiver target')
    pending = None
    if labels:
        current = dict(prior, **{k: {**prior.get(k, {}), **rows}
                                 for k, rows in proposal['additions'].items()})
        delta = lazy.P.T.A.source_difference(prior, current)
        nominal = dict(data, verified=True, assembly=save_data(data['assembly'].encode('ascii')))
        pending = lazy.project(sources, prior, current, delta, nominal, nominal, labels, diagnostics,
                               set(proposal['procedures']) | {f'boom_m{i}' for i in facts})
        require(pending.pop('assembly') == diagnostics and not pending['added']
                and not pending['append'] and not delta['removed_diagnostic_symbols']
                and pending['retained'].keys() == labels, 'Dispatch changed a diagnostic bank')
        unit = ready.retained_adapter_assembly(proposal, methods, objects, selected=prior['selected_methods'],
                                               pending=dict(pending, retired=[]))
    else:
        unit = ready.adapter_assembly(proposal, methods, objects)
    return dict(code=unit, data=data, pending=pending, additions=proposal['additions'],
                inputs=proposal['inputs'] + (pending['inputs'] if pending else []))


def project(entry, sources, previous, stop, batches, *, read_assembly, known, diagnostic_symbols,
            diagnostics, save_data):
    """Project machine dependencies before class storage, generated callbacks or final linking."""
    require = entry.require
    require(stop['verified'] and not stop['implementation_observed']
            and stop['factories'] and stop['factories'][0]['observed'], 'Expected observed callback factory')
    roots = entry._implementations(sources, previous, stop)
    batches = tuple(batches)
    for source, machine in batches:
        require(all(source[k] == stop[k] for k in ('actual_build', 'actual_PE'))
                and all(machine.get(k, stop[k]) == stop[k] for k in ('actual_build', 'actual_PE')),
                'Callback objects belong to a different image')
    replay = entry._load('original-replay-reachability').Replay(sources, batches, read_assembly)
    methods = {m['UID']: m for source, _ in batches for m in source['original_methods']}
    objects = {u['UID']: u for _, machine in batches for u in machine['units']}
    require(methods.keys() == objects.keys() == replay.requests.keys(), 'Incomplete paired callback inventory')
    classes = entry._load('original-entry-class-batch').ClassRequirements(entry.D, sources, previous)
    cache = entry.Q.V.I._cache(sources)
    projection = _expand(entry, sources, previous, roots, methods, objects, set(known), set(diagnostic_symbols),
                         cache, replay, classes)
    walk = projection['walk']
    code = [methods[uid] for uid in walk['method_ids']]
    units = [objects[uid] for uid in walk['method_ids']]
    result = dict(projection, verified=True, stop=stop, roots=list(roots), linked=False, executed=False,
                  runtime_admission_complete=False, full_game_ready=False)
    if walk['missing_ids'] or projection['missing_initializers']:
        pending = (missing_requests(entry.D.CODE, sources, previous, units, walk, cache)
                   if walk['missing_ids'] else None)
        # A class initializer may also have been reached as a method import.
        requests = {r['method_id']: r for r in projection['missing_initializers']}
        for row in pending['compiler_requests'] if pending else ():
            require(requests.setdefault(row['method_id'], row) == row, 'Conflicting requested initializer')
        return dict(result, missing_methods=pending, dispatch=None,
                    compiler_requests=[requests[i] for i in sorted(requests)])
    ready = entry._load('original-ready-batch')
    pack = entry._load('original-method-pack')
    bundle = pack.pack(code, units, lambda ref: read_assembly(ref).decode('ascii'),
                       ready.BATCH_SOURCE.procedure_spans, sources=sources)
    adapters = None
    unresolved = set(bundle['imports']) - set(known)
    if walk['virtual']:
        adapters = _dispatch(entry, sources, previous, projection['methods'], code, units, walk,
                             diagnostics, save_data)
        unresolved.difference_update(adapters['code']['exports'])
    require(unresolved == walk['other'].keys(), 'Unexpected external method import')
    return dict(result, bundle=bundle, dispatch=adapters, unresolved_imports=sorted(unresolved))
