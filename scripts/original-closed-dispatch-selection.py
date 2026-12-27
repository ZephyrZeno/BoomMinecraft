"""Select original instance methods and optional dispatch tables in one reversible patch.

Use the observed method and any replayed registration overrides as roots.
Resolve ordinary calls against the
previous image and compute receiver coverage after admitting the new bodies.
Every new table must have executable providers for all its concrete targets.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DIRECT = _load('original-direct-selection')
READY = _load('original-ready-batch')
MIXED = _load('original-mixed-invocation-plan')
require = DIRECT.require


def _targets(table):
    return {uid for uid in [table['array_target'], *(row['target'] for row in table['rows'])]
            if uid is not None}


def _reachable(root, calls, tables, ids, *, peers=()):
    """Follow local calls and every possible receiver, including array fallback."""
    require(type(root) is int and root in ids, 'Missing observed root')
    edges = {uid: set() for uid in ids}
    by_table = {key: _targets(table) & ids for key, table in tables.items()}
    for call in calls:
        if 'table' in call:
            edges[call['caller']].update(by_table[str(call['table'])])
        elif call['label'].startswith('boom_m') and call['label'][6:].isdigit():
            target = int(call['label'][6:])
            if target in ids:
                edges[call['caller']].add(target)
    seen = {root, *peers}
    require(seen <= ids and len(seen) == len(peers) + 1, 'Invalid override roots')
    work = list(seen)
    while work:
        for uid in edges[work.pop()] - seen:
            work.append(uid)
            seen.add(uid)
    require(seen == ids, 'Unreachable method in dispatch group')


def _check_providers(methods, units, selected, adapters, provided, diagnostics, *,
                     fresh=frozenset(), direct=frozenset()):
    entries = {f"boom_m{m['UID']}" for m in methods}
    pairs = entries | {name + '_body' for name in entries}
    data = adapters['ready']['dispatch_data']
    code = adapters['unit']
    labels, records = set(code['exports']), set(data['exports'])
    introduced = {f'boom_m{uid}' for uid in fresh | direct}
    require(provided.isdisjoint(diagnostics) and entries & diagnostics == entries - introduced
            and provided.isdisjoint(pairs | labels | records)
            and diagnostics.isdisjoint((pairs - entries) | labels | records),
            'Existing provider or missing original diagnostic')
    require(not data['unselected_target_UIDs'] and data['complete_cached_data_replay']
            and not data['receiver_pruning'] and not data['writable_data'] and not data['Code_emitted'],
            'Incomplete or mutable receiver data')
    tables = adapters['ready']['additions']['selected_dispatch_tables']
    targets = {uid for table in tables.values() for uid in _targets(table)}
    concrete = {row['target'] for table in tables.values() for row in table['rows'] if not row['error']}
    require(fresh <= concrete and fresh <= {m['UID'] for m in methods},
            'New virtual target lacks a concrete receiver')
    require(direct.isdisjoint(targets) and direct <= {m['UID'] for m in methods},
            'Direct dependency cannot supply an unverified receiver')
    require(data['target_Code_selection'] == [dict(UID=uid, original_Code_selected=True)
                                               for uid in sorted(targets)]
            and all(str(uid) in selected for uid in targets),
            'Incomplete target selection')
    names = {f'boom_m{uid}' for uid in targets}
    require(names <= set(data['imports']) <= provided | entries
            and set(code['imports']) <= provided | records and records <= set(code['imports']),
            'Unresolved dispatch import')
    for obj in units:
        name = f"boom_m{obj['UID']}"
        require(sorted(obj['exports']) == [name, name + '_body'] and obj['complete_COFF_equal']
                and set(obj['imports']) <= provided | entries | labels,
                'Missing Java body or unresolved method import')


def _override_roots(sources, previous, request, root, route):
    """Rebuild sibling roots from the witnessed call before admitting any extra Code."""
    group = request.get('registration_overrides')
    if group is None:
        # A new virtual call can be the first reference to its implementation.
        # Require a source receiver now. The emitted table, provider, original
        # call resolution and reachability are independently checked in create.
        pending = set(previous[DIRECT.PATCH.DIAGNOSTICS])
        fresh = {uid for uid in request.get('additional_virtual_ids', ()) if f'boom_m{uid}' not in pending}
        if fresh:
            new_sites = {(s['caller'], s['PC'], s['site'], s['table']) for s in request['virtual_sites']
                         if not s['table_selected'] and not s['site_selected']}
            targets = {r['UID'] for r in request['dispatch_sources']
                       if r['UID'] in fresh and r['status'] == 'request' and r['receivers']
                       and (r['caller'], r['PC'], r['site'], r['table']) in new_sites}
            require(root not in fresh and fresh.isdisjoint(request['direct_method_ids']) and fresh == targets,
                    'Expected a new virtual dependency with source receivers')
        return (), fresh
    require(route and route['kind'] == 'bytecode' and route.get('expansion') == 'registration-overrides'
            and route['stop']['target']['UID'] == root and group['method_ids'][:1] == [root]
            and not group['execution_inferred'], 'Expected the observed registration override')
    registrations = _load('original-array-registration-batch')
    replay = registrations.expand_overrides(sources, previous, route['stop'], route['initial_request'],
                                            max_methods=len(request['original_method_roots']))
    require(replay and replay == route['request'] and all(request.get(k) == v for k, v in replay.items()),
            'Registration overrides differ from original dispatch')
    dependencies = set(group['dependency_ids'])
    targets = set(request['additional_virtual_ids'])
    require(targets <= dependencies, 'Virtual dependency outside registration group')
    pending = set(previous[DIRECT.PATCH.DIAGNOSTICS])
    fresh = {uid for uid in targets if f'boom_m{uid}' not in pending}
    return group['method_ids'][1:], fresh


def _new_direct_dependencies(previous, request, ids, entries, virtual):
    """Identify previously unreferenced local callees for the original call replay."""
    pending = set(previous[DIRECT.PATCH.DIAGNOSTICS])
    direct = {i for i in ids - virtual if f'boom_m{i}' not in pending}
    if not direct:
        return direct
    targets = {e['target'] for e in request['calls']
               if e['kind'] == 'original-code' and e['opcode'] in (182, 183)
               and e['caller'] in ids and e['caller'] != e['target']}
    require(direct.isdisjoint(entries) and direct.isdisjoint(request.get('additional_virtual_ids', ()))
            and direct <= targets, 'Missing original diagnostic or direct dependency')
    return direct


def _direct_roots(sources, previous, request, stop, seed):
    """Admit extra entry points only by replaying the witnessed receiver family."""
    root = stop['target']['UID']
    require(stop['verified'] and stop['next_is_original_Java_Code_gap']
            and not stop['target']['already_selected_Code']
            and request['actual_build'] == stop['actual_build'] and request['actual_PE'] == stop['actual_PE']
            and request['entry'] == stop['actual_observation']
            and request['original_method_roots']
            and all(request['original_method_roots'][0].get(k) == v for k, v in stop['target'].items()),
            'Different observed original entry')
    if 'super_predicates' not in request:
        return root, ()
    auto = _load('original-entry-auto-batch')
    replay = auto._super_predicates(sources, previous, stop, seed, len(request['original_method_roots']))
    require(replay and all(request.get(k) == v for k, v in replay.items()),
            'Direct siblings differ from the observed receiver table')
    return root, replay['super_predicates']['methods']


def _direct_providers(ids, entries, units, provided, diagnostics, pending):
    """Distinguish existing ordinary stops from newly referenced dependencies."""
    labels = {f'boom_m{uid}' for uid in ids}
    pairs = labels | {name + '_body' for name in labels}
    fresh = {uid for uid in ids if f'boom_m{uid}' not in pending}
    require(entries <= ids - fresh and provided.isdisjoint(diagnostics)
            and provided.isdisjoint(pairs) and diagnostics & pairs == pending & labels,
            'Existing provider or missing direct entry diagnostic')
    for unit in units:
        name = f"boom_m{unit['UID']}"
        require(sorted(unit['exports']) == [name, name + '_body'] and unit['complete_COFF_equal']
                and all(label in provided or label in labels for label in unit['imports']),
                'Missing original body or unresolved direct import')
    return fresh


def create_direct(parent, request, methods, procedures, *, stop, seed, ordinary, sources, units,
                  provided, diagnostics, read):
    """Select a closed batch of direct calls, including previously unreferenced bodies."""
    previous = read(parent)
    root, peers = _direct_roots(sources, previous, request, stop, seed)
    ids = {m['UID'] for m in methods}
    fresh = _direct_providers(ids, {root, *peers}, units, provided, diagnostics,
                              set(previous[DIRECT.PATCH.DIAGNOSTICS]))
    current, combined = DIRECT._selection(previous, parent, request, methods, procedures, ordinary,
                                         dict(verified=True, retired=[]), set(), set(),
                                         new_direct_targets=fresh)
    proof = MIXED.plan(sources, previous, current, request, methods, units, provided, direct_only=True)
    _reachable(root, proof['calls'], {}, ids, peers=peers)
    delta = DIRECT.PATCH.SOURCE.source_difference(previous, current)
    replay = DIRECT.REPLAY.verify(delta, methods, procedures, combined)
    patch = DIRECT.PATCH.create(parent, current, read=lambda ref: previous if ref == parent else read(ref))
    return dict(selection=patch, dispatch=proof, replay=replay, new_direct_targets=sorted(fresh),
                linked=False, executed=False)


def create(parent, request, methods, procedures, *, root, ordinary, sources, units,
           provided, diagnostics, read, route=None):
    """Return the selection, original adapters and linked-call plan. No code is executed."""
    previous = read(parent)
    ids = {m['UID'] for m in methods}
    require(all(m['name'] not in ('<init>', '<clinit>') and not m['access'] & 0x508
                and all(b['kind'] == 'virtual_dispatch' for b in m['bindings']) for m in methods),
            'Expected original instance methods with only dispatch bindings')
    sites = request['virtual_sites'] + request['verified_interface_calls']
    missing = {s['site'] for s in sites if not s['site_selected']}
    interfaces = {s['site'] for s in request['verified_interface_calls'] if not s['site_selected']}
    tables = {str(s['table']) for s in sites if not s['table_selected']}
    require(missing and tables and missing.isdisjoint(previous['selected_dispatch_sites'])
            and tables.isdisjoint(previous['selected_dispatch_tables']),
            'Expected new dispatch entries and tables')
    peers, fresh = _override_roots(sources, previous, request, root, route)
    direct = _new_direct_dependencies(previous, request, ids, {root, *peers}, fresh)
    current, combined = DIRECT._selection(previous, parent, request, methods, procedures, ordinary,
                                         dict(verified=True, retired=[]), ids, interfaces,
                                         new_virtual_targets=fresh, new_direct_targets=direct)
    adapters = READY.prepare_adapters(sources, current, methods, units, sorted(missing))
    batch = adapters['ready']
    require(batch and adapters['unit'] and not adapters['deferred_whole_sites']
            and not adapters['unselected_for_deferred'] and not adapters['deferred_positions'],
            'A table still needs receiver implementations')
    additions = batch['additions']
    require(additions.keys() == {'selected_dispatch_sites', 'selected_dispatch_tables',
                                 'selected_dispatch_data_sha256', 'selected_function_sha256'}
            and additions['selected_dispatch_sites'].keys() == batch['procedures'].keys() == missing
            and additions['selected_dispatch_tables'].keys() == tables,
            'Different dispatch additions')
    _check_providers(methods, units, current['selected_methods'], adapters, provided, diagnostics,
                     fresh=fresh, direct=direct)
    for key, rows in additions.items():
        require(current[key].keys().isdisjoint(rows), 'Existing dispatch binding changed')
        current[key] = {**current[key], **rows}
    combined.update(batch['procedures'])
    proof = MIXED.plan(sources, previous, current, request, methods, units, provided)
    require({f'boom_m{i}' for i in direct} <= {call['label'] for call in proof['local_calls']},
            'Direct dependency missing from original call replay')
    _reachable(root, proof['calls'], proof['tables'], ids, peers=peers)
    positions = [(p['caller'], p['PC'], p['end_PC'], p['label'])
                 for p in proof['calls'] if p['label'] in missing]
    expected = [(p['caller'], p['PC'], p['end_PC'], p['label']) for p in adapters['unit']['positions']]
    require(sorted(positions) == sorted(expected), 'Different adapter call positions')
    delta = DIRECT.PATCH.SOURCE.source_difference(previous, current)
    replay = DIRECT.REPLAY.verify(delta, methods, procedures, combined)
    patch = DIRECT.PATCH.create(parent, current, read=lambda ref: previous if ref == parent else read(ref))
    return dict(selection=patch, adapters=adapters, dispatch=proof, replay=replay,
                linked=False, executed=False)
