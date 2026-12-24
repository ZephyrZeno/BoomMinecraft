"""Expand original method selections before assembly and linking.

The selector discovers direct dependencies itself. Deferred virtual targets and
constructors made visible by a newly selected class both require another pass.
The caller supplies the original selector and its projected constructor directory.
This module neither synthesizes Java implementations nor invokes the linker.
"""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re


_spec = importlib.util.spec_from_file_location(
    'entry_constructor_dependencies', Path(__file__).with_name('original-constructor-dependencies.py'))
C = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(C)
require = C.require


def _uids(values, label):
    ids = list(values)
    require(all(type(i) is int and 0 <= i <= 0xffffffff for i in ids)
            and len(set(ids)) == len(ids), 'Invalid or duplicate ' + label)
    return ids


def _request(uid, method):
    require(type(method['class_id']) is int and method['class_id'] >= 0
            and all(isinstance(method[k], str) and method[k] for k in ('name', 'descriptor'))
            and all(re.fullmatch('[0-9a-f]{64}', method[k] or '')
                    for k in ('source_sha256', 'code_sha256')), 'Incomplete original method identity')
    return dict(class_id=method['class_id'], method_id=uid, class_sha256=method['source_sha256'],
                code_sha256=method['code_sha256'], name=method['name'], descriptor=method['descriptor'])


def dependency_requests(sources, selected, methods, units, adapters, unresolved):
    """Join complete receiver tables and actual caller imports before requesting more Code.

    An entry may be referenced by several receivers, an array fallback and
    ordinary callers. Keep each reason even though the compiler gets one UID.
    Missing native bodies and dynamically generated classes require separate work.
    """
    current = set(map(int, selected))
    callers = {m['UID']: m for m in methods}
    require(len(callers) == len(methods) == len(units) and callers.keys() == {u['UID'] for u in units}
            and current.isdisjoint(callers), 'Expected distinct new caller methods and objects')
    current.update(callers)
    missing, stops = set(unresolved['missing']), set(unresolved['diagnostics'])
    require(not missing & stops, 'A missing import cannot be a diagnostic')
    direct = {int(n[6:]): [] for n in missing | stops if re.fullmatch(r'boom_m(0|[1-9][0-9]*)', n)}
    for unit in units:
        uid = unit['UID']
        require(unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == callers[uid]['assembly_SHA256']
                and sorted(unit['exports']) == [f'boom_m{uid}', f'boom_m{uid}_body'],
                'Incomplete caller object or different assembly')
        for name in set(unit['imports']):
            if name in missing or name in stops:
                if re.fullmatch(r'boom_m(0|[1-9][0-9]*)', name):
                    direct[int(name[6:])].append(uid)
    require(all(direct.values()) and current.isdisjoint(direct), 'Unbound or already selected direct method')

    data = adapters['dispatch_data']
    tables = adapters['additions']['selected_dispatch_tables']
    require(data['complete_cached_data_replay'] and data['receiver_pruning'] is False
            and sorted(tables) == data['tables'], 'Expected complete original dispatch data')
    targets, receivers = set(), {}
    for key, table in tables.items():
        require(key == str(table['id']) and table['diagnostic'] is None, 'Unresolved or mismatched table')
        rows = [(r['receiver'], r['target'], r['error']) for r in table['rows']]
        rows.append((None, table['array_target'], table['array_error']))
        for receiver, uid, error in rows:
            if uid is None:
                continue
            require(type(uid) is int and uid >= 0 and not error, 'Invalid dispatch method or error')
            targets.add(uid)
            if uid not in current:
                receivers.setdefault(uid, []).append([table['id'], receiver])
    require(data['unselected_target_UIDs'] == sorted(receivers)
            and data['target_Code_selection'] == [dict(UID=i, original_Code_selected=i in current)
                                                  for i in sorted(targets)], 'Stale target selection')

    wanted = direct.keys() | receivers.keys()
    owners = {}
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid in wanted:
                require(uid not in owners, 'Duplicate original method owner')
                owners[uid] = cls, slot
    require(owners.keys() == wanted, 'Missing original method owner')
    rows, origins = [], {}
    for uid in sorted(wanted):
        cls, slot = owners[uid]
        raw, origin = sources.raw(cls), cls['origin']
        require(not origin.get('generated') and raw.name == cls['name']
                and len(raw.methods) == len(cls['method_ids']), 'Original class inventory required')
        method = raw.methods[slot]
        code = raw.code(method)
        require(code and code['bytes'] and not method['access'] & 0x500, 'Original Java body required')
        if uid in receivers:
            require(not method['access'] & 0x0a and method['name'] not in ('<init>', '<clinit>'),
                    'Expected an instance dispatch target')
        rows.append(_request(uid, dict(class_id=cls['id'], name=method['name'], descriptor=method['descriptor'],
                                       source_sha256=origin['sha256'], code_sha256=sha256(code['bytes']).hexdigest())))
        origins[uid] = dict(slot=slot, access=method['access'], class_name=cls['name'], loader=origin['loader'],
                            receiver_rows=receivers.get(uid, []), callers=sorted(direct.get(uid, [])))
    return dict(requests=rows, targets=sorted(receivers), receivers=receivers, methods=sorted(direct), origins=origins)


def runtime_roots(sources, previous, request, methods, units, adapters, unresolved, states, *,
                  max_methods=4096):
    """Extend original calls with missing receiver entries and class initialization.

    Retain existing diagnostic entries only for indirect calls. They still
    require verification against the linked bank and never count as Code.
    Class states are returned separately from the original compilation walk.
    """
    def load(name):
        spec = importlib.util.spec_from_file_location('runtime_roots_' + name,
                                                     Path(__file__).with_name(name + '.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    require(request['verified'] and not request['deferred_UIDs'] and not request['dispatch_rows_pruned']
            and not previous['dispatch_rows_pruned'] and type(max_methods) is int and max_methods > 0,
            'Complete original call plan and positive method limit required')
    selected = previous['selected_methods']
    pending = set(previous['unprovided_diagnostic_symbols'])
    deps = dependency_requests(sources, selected, methods, units, adapters, unresolved)
    retained = [i for i in deps['targets'] if f'boom_m{i}' in pending and i not in deps['methods']]
    missing = [r for r in deps['requests'] if r['method_id'] not in retained]
    by_id = {m['UID']: m for m in methods}
    paired = {u['UID']: u for u in units}
    original = request['original_method_roots']
    ids = _uids((r['UID'] for r in original), 'initial method')
    require(ids and set(ids) == by_id.keys() and len(ids) <= max_methods, 'Different initial batch')
    for root in original:
        uid = root['UID']
        require(_paired_method(by_id[uid], paired[uid]) == dict(
            class_id=root['ClassID'], name=root['name'], descriptor=root['descriptor'],
            source_sha256=root['origin']['sha256'], code_sha256=root['Code_SHA256']),
            'Original caller differs from paired assembly')

    calls = load('original-entry-call-batch')
    init = load('class-initializer-source')
    known = set(_uids((r['class_id'] for r in previous['selected_classes']), 'selected class'))
    owners = {c['id']: c for c in sources.classes}
    require(len(owners) == len(sources.classes), 'Duplicate class identity')
    added, initializers = {}, []

    def method(cid, uid):
        cls = owners[cid]
        require(cls['method_ids'].count(uid) == 1, 'Different method owner')
        item, _, code = calls._method(sources, cls, cls['method_ids'].index(uid), selected)
        require(code and not item['already_selected_Code'], 'Expected unselected original Code')
        return item

    targets = [{k: v for k, v in r.items() if k not in ('loader', 'owner')} for r in original]
    extra = [method(r['class_id'], r['method_id']) for r in missing]
    wanted = {m['ClassID'] for m in targets + extra}
    while True:
        new = []
        todo = sorted(wanted - known - added.keys())
        for cid in todo:
            if cid in added:
                continue
            require(cid in states and cid in owners, 'Missing original class state')
            row = states[cid]
            init.original_state(sources, owners[cid], row)
            added[cid] = row
            todo.extend(i for i in row['dependencies'] if i not in known and i not in added)
            if row['initializer']:
                uid = row['initializer']['method']
                initializers.append(uid)
                if uid not in ids:
                    new.append(method(cid, uid))
        targets.extend(sorted(new, key=lambda m: m['ClassID']))
        targets.extend(extra)
        extra = []
        require(len(targets) <= max_methods, 'Runtime roots exceed method limit')
        walk = calls.discover_roots(sources, previous, targets, max_methods=max_methods)
        require(not walk['deferred_UIDs'], 'Incomplete runtime dependencies')
        members = walk['original_method_roots']
        require(members[:len(original)] == original and [r for r in walk['calls'] if r['caller'] in by_id]
                == request['calls'], 'Original calls changed during expansion')
        wanted = {m['ClassID'] for m in members}
        if wanted <= known | added.keys():
            break
        targets = [{k: v for k, v in r.items() if k not in ('loader', 'owner')} for r in members]
        ids = [r['UID'] for r in members]
    return dict(walk=walk, classes=[added[i] for i in sorted(added)], initializers=sorted(initializers),
                retained_targets=retained, requested=[r['method_id'] for r in missing],
                dependencies=deps, linked=False, executed=False)


def _paired_method(method, unit):
    uid = method['UID']
    require(type(unit['UID']) is int and unit['UID'] == uid and unit['complete_COFF_equal'] is True
            and re.fullmatch('[0-9a-f]{64}', method['assembly_SHA256'] or '')
            and unit['assembly']['digest']['sha256'] == method['assembly_SHA256']
            and sorted(unit['exports']) == [f'boom_m{uid}', f'boom_m{uid}_body'],
            'Replayed method or object changed')
    return dict(class_id=method['Class'], name=method['name'], descriptor=method['descriptor'],
                source_sha256=method['Class_SHA256'], code_sha256=method['Code_SHA256'])


def _directory_requests(previous, cohort, view):
    selection = dict(selected_methods={**previous['selected_methods'], **cohort['methods']},
                     selected_classes=[*previous['selected_classes'], *cohort['classes']])
    groups = C.partition(view['model'], view['projection'], selection, view['assembly'])
    rows = groups['requests'] + groups['requires_replay']
    ids = _uids((row['method_id'] for row in rows), 'constructor')
    return dict(zip(ids, rows, strict=True)), {r['method_id'] for r in groups['requires_replay']}


def _method_frontiers(cohort, current, known):
    """Index incomplete method selections without losing duplicate call sites."""
    sites = {}
    for site in cohort.get('frontiers', []):
        if site.get('kind') != 'method':
            continue
        method = site['method']
        uid = method['id']
        require(type(uid) is int and 0 <= uid <= 0xffffffff and uid not in current
                and str(uid) not in known and type(site['class_id']) is int
                and (site['symbol'] == f'boom_m{uid}'
                     or (method['name'] == '<clinit>' and site['symbol'] == f'boom_m{uid}_body'))
                and method['assembly_emitted'] is False and method['assembly_unit'] is None,
                'Invalid or already compiled method frontier')
        binding = site.get('binding')
        if binding is not None:
            require(binding['label'] == site['symbol'] and binding['resolved_method'] == uid,
                    'Method frontier binding differs from target')
        sites.setdefault(uid, []).append(site)
    return sites


def _check_method_frontier(site, cls, method, code):
    """Recover only a real Code attribute rejected by the earlier operand pass."""
    record = site['method']
    require(site['class_id'] == cls['id'] and site['source_sha256'] == cls['origin']['sha256']
            and record['name'] == method['name'] and record['descriptor'] == method['descriptor'],
            'Different method frontier declaration')
    if method['access'] & 0x500:
        require(code is None and record['stage'] == 'declaration' and record['code_sha256'] is None,
                'Expected a declaration without Java Code')
    else:
        require(code and code['bytes'] and record['stage'] == 'operand_verification'
                and record['code_sha256'] == sha256(code['bytes']).hexdigest(),
                'Different or unsupported method frontier Code')


def cohort_requests(sources, previous, methods, units, cohort, *, constructors=None):
    """Reconcile a selector pass with emitted objects before compiling the next batch.

    The selector may list a method both as a direct dependency and as a lazy
    receiver target. Only original bytecode enters the compiler. Keep native
    declarations visible so callers cannot mistake an empty queue for closure.
    """
    current = set(_uids((m['UID'] for m in methods), 'compiled caller'))
    requested = set(_uids(cohort['requested'], 'selector input'))
    require(current == requested and not cohort['differences'] and not any(cohort['native'].values()),
            'Different selector roots or implicit native additions')
    known = previous['selected_methods']
    by_uid = {u['UID']: u for u in units}
    require(len(units) == len(by_uid) and by_uid.keys() == current, 'Missing or duplicate compiled object')
    selected = cohort['methods']
    require(all(isinstance(k, str) and re.fullmatch('0|[1-9][0-9]*', k) for k in selected),
            'Invalid selector method key')
    ids = set(_uids(map(int, selected), 'selector method'))
    require(current <= ids and known.keys().isdisjoint(selected), 'Incomplete or overlapping method selection')
    for method in methods:
        uid = method['UID']
        require(selected[str(uid)] == _paired_method(method, by_uid[uid]), 'Replayed method or object changed')

    labels = cohort['lazy']
    require(all(isinstance(n, str) and re.fullmatch(r'boom_m(0|[1-9][0-9]*)', n) for n in labels),
            'Invalid deferred method symbol')
    lazy = set(_uids((int(n[6:]) for n in labels), 'deferred method'))
    require(lazy.isdisjoint(current) and all(str(uid) not in known for uid in lazy),
            'Deferred method already available')
    additional = ids - current
    directory, uncompiled = ({}, set()) if constructors is None else _directory_requests(previous, cohort, constructors)
    require(directory.keys().isdisjoint(current | additional | lazy),
            'Constructor already selected or requested by another edge')
    frontiers = _method_frontiers(cohort, current, known)
    pending = additional | lazy | directory.keys() | frontiers.keys()
    owners = {}
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid in pending:
                require(uid not in owners, 'Duplicate original declaration')
                owners[uid] = cls, slot
    require(owners.keys() == pending, 'Missing original declaration')
    requests, deferred, origins, backend = [], {}, {}, []
    for uid in sorted(pending):
        cls, slot = owners[uid]
        origin = cls['origin']
        require(not origin.get('generated') and re.fullmatch('[0-9a-f]{64}', origin['sha256']),
                'Expected original class for deferred method')
        raw = sources.raw(cls)
        require(raw.name == cls['name'] and len(raw.methods) == len(cls['method_ids']),
                'Different original declaration inventory')
        method = raw.methods[slot]
        name, flags = method['name'], method['access']
        if uid in lazy:
            require(not flags & 0x0a and name not in ('<init>', '<clinit>'), 'Expected virtual method')
        if uid in directory:
            require(name == '<init>' and not flags & 0x508, 'Original instance constructor required')
        code = raw.code(method)
        origins[uid] = dict(owner=cls['name'], slot=slot, class_id=cls['id'], source_sha256=origin['sha256'],
                            direct=uid in additional, virtual=uid in lazy)
        if uid in frontiers:
            for site in frontiers[uid]:
                _check_method_frontier(site, cls, method, code)
            origins[uid]['method_sites'] = len(frontiers[uid])
        if flags & 0x100 or (uid in frontiers and flags & 0x400):
            require(code is None and uid not in additional and flags & 0x500 != 0x500,
                    'Inconsistent native or abstract declaration')
            deferred[uid] = dict(owner=cls['name'], name=name, descriptor=method['descriptor'], flags=flags)
            continue
        require(code and code['bytes'] and not flags & 0x400, 'Original Java body required')
        item = dict(class_id=cls['id'], name=name, descriptor=method['descriptor'],
                    source_sha256=origin['sha256'], code_sha256=sha256(code['bytes']).hexdigest())
        if uid in additional:
            require(selected[str(uid)] == item, 'Original dependency differs from selector')
        row = _request(uid, item)
        if uid in directory:
            require(row == directory[uid], 'Constructor directory differs from original bytecode')
            origins[uid]['constructor'] = True
            if uid in uncompiled:
                backend.append(row)
                continue
        requests.append(row)
    result = dict(requests=requests, deferred=deferred, origins=origins, additional=sorted(additional),
                  delayed=sorted(lazy - additional), linked=False, executed=False)
    if backend:
        result['requires_replay'] = backend
    return result


def advance_cohort(sources, previous, methods, units, cohort, replay, machine, *, constructors=None):
    """Derive the next selector roots from a complete, unlinked compiler batch.

    Recompute the queue from the preceding selection. Worker completion order
    cannot change the root order. Native declarations and unresolved call sites
    remain visible until the next selection has rechecked them.
    """
    plan = cohort_requests(sources, previous, methods, units, cohort, constructors=constructors)
    require(plan['requests'] and replay['verified'] is True and replay['Source_only'] is True
            and not replay['failed_methods'] and replay['actual_graph_installed'] is False
            and machine['verified'] is True and machine['complete_COFF_equal'] is True
            and machine['actual_graph_installed'] is machine['linked'] is machine['executed'] is False,
            'Expected a complete source batch and unlinked paired objects')
    emitted = replay['original_methods']
    pairs = machine['units']
    wanted = [row['method_id'] for row in plan['requests']]
    require(sorted(_uids((m['UID'] for m in emitted), 'emitted method')) == wanted
            and sorted(_uids((u['UID'] for u in pairs), 'paired method')) == wanted
            and machine['assembly_emitted'] == len(wanted), 'Compiler batch differs from original requests')
    rows = {m['UID']: m for m in emitted}
    objects = {u['UID']: u for u in pairs}
    owners = {cls['id']: cls for cls in sources.classes}
    for request in plan['requests']:
        uid = request['method_id']
        method, origin = rows[uid], plan['origins'][uid]
        identity = _paired_method(method, objects[uid])
        require(_request(uid, identity) == request and type(method['declared_slot']) is int
                and method['declared_slot'] == origin['slot']
                and method['access'] == sources.raw(owners[origin['class_id']]).methods[origin['slot']]['access'],
                'Original dependency, declaration slot or access flags changed')
    return dict(requested=[*cohort['requested'], *wanted], added=wanted,
                deferred=plan['deferred'], frontiers=cohort['frontiers'],
                selection_complete=False, linked=False, executed=False)


def replay_cohorts(sources, previous, methods, units, cohort, compile_batch, select, *, project_constructors=None):
    """Compile successive Java batches until selection has no more bytecode to request.

    compile_batch(plan) returns an original replay and its paired objects.
    select(ids) reruns the same selector against the same linked program. This
    loop adds methods only. Only a method frontier covered by the verified
    batch may disappear. Native and dynamic sites remain outstanding.

    When provided, project_constructors(selection) returns the model, projection
    and assembly against the original linked directory. Revisit it on each
    selection to compile eligible constructors in the same pass as other Code.
    An original constructor without cached assembly needs separate backend
    qualification. Keep its Class and Code identity through intervening batches.
    """
    def sites(selection, compiled=frozenset()):
        return Counter(json.dumps(row, sort_keys=True) for row in selection['frontiers']
                       if not (row.get('kind') == 'method' and row['method']['id'] in compiled))

    def queue(selection):
        if project_constructors is None:
            return cohort_requests(sources, previous, methods, units, selection), None
        view = project_constructors(selection)
        plan = cohort_requests(sources, previous, methods, units, selection, constructors=view)
        ready = {view['model']['records'][i]['method'] for i in view['projection']['added_ready_indices']}
        require(compiled_constructors <= ready, 'Compiled constructor missing from ready directory')
        current = {r['method_id']: r for r in plan.get('requires_replay', [])}
        require(all(current.get(uid) == row for uid, row in backend.items()),
                'Uncompiled constructor changed or disappeared during selection')
        backend.update(current)
        return plan, view

    methods, units = list(methods), list(units)
    compiled_constructors = set()
    backend = {}
    rounds = []
    pending, directory = queue(cohort)
    while pending['requests']:
        replay, machine = compile_batch(deepcopy(pending))
        step = advance_cohort(sources, previous, methods, units, cohort, replay, machine,
                              constructors=directory)
        before = sites(cohort, set(step['added']))
        if directory is not None:
            compiled_constructors.update(uid for uid in step['added']
                                         if pending['origins'][uid].get('constructor'))
            del directory
        requested = step['requested']
        cohort = select(tuple(requested))
        require(cohort['requested'] == requested and before <= sites(cohort),
                'Different selector roots or missing call sites after replay')
        methods.extend(replay['original_methods'])
        units.extend(machine['units'])
        following, directory = queue(cohort)
        require(all(following['deferred'].get(uid) == row for uid, row in pending['deferred'].items()),
                'Native declaration changed or disappeared during bytecode selection')
        rounds.append(dict(added=step['added'], total=len(requested),
                           remaining=len(following['requests'])))
        pending = following

    result = dict(requested=list(cohort['requested']), rounds=rounds, deferred=pending['deferred'],
                  frontiers=cohort['frontiers'], selection_complete=False, linked=False, executed=False)
    if backend:
        result['requires_replay'] = [backend[i] for i in sorted(backend)]
    return result


def walk(roots, select, *, max_methods=4096):
    """Call select(tuple_of_explicit_UIDs) until both kinds of dependency close.

    Each result contains the delta from the same original base. The selector may
    finish resolving lazy virtual targets before building the constructor view.
    A pass without lazy targets must always supply that view. No partial plan
    is returned on missing bodies, unrelated frontiers, or budget exhaustion.
    """
    explicit = _uids(roots, 'root')
    require(explicit and type(max_methods) is int and len(explicit) <= max_methods,
            'Expected roots within the method budget')
    history, previous, promised = [], {}, {}
    while True:
        step = select(tuple(explicit))
        require(not step['frontiers'] and not any(step['new_native_selections'].values()),
                'Separate provider or diagnostic work required')
        methods = step['methods']
        ids = _uids(methods, 'selected method')
        require(set(explicit) <= methods.keys() and len(ids) <= max_methods,
                'Missing requested method or exceeded method budget')
        current = {i: _request(i, methods[i]) for i in ids}
        require(all(current.get(i) == row for i, row in previous.items()),
                'Previously selected method was removed or changed')
        require(all(current.get(i) == row for i, row in promised.items()),
                'Constructor identity changed during selection')
        labels = list(step['lazy_targets'])
        require(all(isinstance(label, str) and re.fullmatch(r'boom_m(0|[1-9][0-9]*)', label)
                    for label in labels), 'Non-method or malformed lazy target')
        lazy = set(_uids((int(label[6:]) for label in labels), 'lazy target'))
        require(lazy.isdisjoint(current), 'Lazy target already selected')
        added = {}
        if not lazy:
            view = step['constructors']
            candidates = C.requests(view['model'], view['projection'], view['selection'], view['assembly'])
            selected = view['selection']['selected_methods']
            require(all(selected.get(str(i)) == methods[i] for i in ids),
                    'Constructor projection uses a different selection')
            added = {row['method_id']: row for row in candidates}
            require(len(added) == len(candidates) and added.keys().isdisjoint(current),
                    'Unexpected repeated constructor')
            _uids(added, 'constructor')
        new = sorted(lazy | added.keys())
        history.append(dict(explicit=list(explicit), methods=sorted(ids),
                            virtual=sorted(lazy), constructors=sorted(added)))
        if not new:
            return dict(verified=True, rounds=history, requests=[current[i] for i in sorted(ids)],
                        fixed_point=True, linked=False, executed=False)
        require(len(current) + len(new) <= max_methods, 'Expansion exceeds method budget')
        previous, promised = current, added
        explicit.extend(new)
