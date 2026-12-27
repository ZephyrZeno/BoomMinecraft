"""Select original instance methods and new dispatch tables in one reversible patch.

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


def _check_providers(methods, units, selected, adapters, provided, diagnostics, *, fresh=frozenset()):
    entries = {f"boom_m{m['UID']}" for m in methods}
    pairs = entries | {name + '_body' for name in entries}
    data = adapters['ready']['dispatch_data']
    code = adapters['unit']
    labels, records = set(code['exports']), set(data['exports'])
    introduced = {f'boom_m{uid}' for uid in fresh}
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
        return (), frozenset()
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
    current, combined = DIRECT._selection(previous, parent, request, methods, procedures, ordinary,
                                         dict(verified=True, retired=[]), ids, interfaces,
                                         new_virtual_targets=fresh)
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
    _check_providers(methods, units, current['selected_methods'], adapters, provided, diagnostics, fresh=fresh)
    for key, rows in additions.items():
        require(current[key].keys().isdisjoint(rows), 'Existing dispatch binding changed')
        current[key] = {**current[key], **rows}
    combined.update(batch['procedures'])
    proof = MIXED.plan(sources, previous, current, request, methods, units, provided)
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
