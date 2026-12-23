"""Reconcile original callback targets with the next bytecode compiler batch.

The selector can see an invokedynamic instruction without following the
implementation handle. Keep unsupported bootstraps and receiver dispatch
separate from the Java bodies to be compiled. No factory is installed here.
"""
import importlib.util
from collections import defaultdict
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


META = _load('original-callback-metadata')
FACTORY = META.CAPTURED
require = META.require


def _index(rows, selected, deferred):
    index = {}
    for row in rows:
        uid = row['method_id']
        require(type(uid) is int and uid >= 0 and uid not in selected and uid not in deferred,
                'Callback queue contains a selected method or a declaration without Code')
        require(uid not in index, 'Duplicate method in compiler input')
        index[uid] = row
    return index


def merge(primary, dependencies, selected):
    """Retain exact original Class and Code identities across both request sources."""
    deferred = {int(k) for k in primary['deferred']}
    direct = _index(primary['requests'], selected, deferred)
    targets = _index(dependencies['requests'], selected, deferred)
    overlap = direct.keys() & targets.keys()
    require(all(direct[i] == targets[i] for i in overlap), 'Different bytecode for the same callback target')
    combined = {**direct, **targets}
    return dict(requests=[combined[i] for i in sorted(combined)], additional=sorted(targets.keys() - direct.keys()),
                overlap=sorted(overlap), deferred=primary['deferred'], callbacks=dependencies,
                selection_complete=False, linked=False, executed=False)


def _enqueue(jobs, member):
    uid = member['method']
    request = dict(method_id=uid, class_id=member['class_id'], name=member['name'],
                   descriptor=member['descriptor'], class_sha256=member['class_sha256'],
                   code_sha256=member['code_sha256'])
    require(jobs.setdefault(uid, request) == request, 'Conflicting callback method identities')


def _default_requests(contract, selection, jobs):
    """A generated SAM inherits original default methods which need their own Java entries."""
    if 'long_function_declarations' not in contract:
        return
    require(FACTORY.M.STATIC.F.long_function(contract), 'Unverified inherited function declarations')
    for member in contract['long_function_declarations'].values():
        if member['access'] != 1:
            continue
        uid = member['method']
        if str(uid) in selection['selected_methods']:
            FACTORY.M.selected_member(member, selection)
            continue
        _enqueue(jobs, member)


def plan(sources, selection, units, frontiers, primary, *, records=()):
    """Expand the bytecode queue without preparing new factory classes."""
    return _discover(sources, selection, units, frontiers, primary, records, {})


def _discover(sources, selection, units, frontiers, primary, records, candidates):
    """Recheck every caller, including all callers of a shared constant.

    records are previously generated candidate classes. Their factories are
    still unlinked. Only omit a request when the exact contract and original
    target are available in the current selection.
    """
    selected = {int(uid): row for uid, row in selection['selected_methods'].items()}
    require(len(selected) == len(selection['selected_methods']), 'Ambiguous original method identity')
    prior = {}
    for record in records:
        contract = record['contract']
        label = contract['binding_label']
        require(label not in prior, 'Repeated generated factory label')
        prior[label] = contract

    groups = defaultdict(list)
    seen, unpaired = set(), defaultdict(list)
    for row in frontiers:
        if row['kind'] != 'invokedynamic':
            continue
        binding, label = row['binding'], row['symbol']
        uid = binding['caller_method']
        unit = units.get(uid)
        require(type(uid) is int and uid >= 0 and binding['label'] == label and binding['opcode'] == 186
                and (label, uid) not in seen, 'Invalid or duplicated callback caller')
        if unit is None:
            # A frontier can originate in the linked program or in a method
            # still waiting for assembly. Keep these positions visible even
            # when their bootstrap is outside the supported profiles.
            unpaired[label].append(uid)
        else:
            require(uid in selected and unit['UID'] == uid and unit['complete_COFF_equal'] is True
                    and label in unit['imports'], 'Different callback caller or import')
        seen.add((label, uid))
        groups[label].append(row)
    require(prior.keys() <= groups.keys(), 'Generated callback lost its original caller')

    pending, retained, unsupported, defaults = [], {}, {}, {}
    shared, partial = {}, {}
    for label, group in sorted(groups.items()):
        if any(row['binding']['protocol'] != FACTORY.PROTOCOL for row in group):
            require(label not in prior, 'Generated callback bootstrap changed')
            unsupported[label] = 'different bootstrap'
            continue
        try:
            contracts = [FACTORY.Expansion.qualify(sources, row, selected)['contract'] for row in group]
        except FACTORY.MissingSharedCallers as error:
            if label in prior:
                raise
            if label in unpaired:
                unsupported[label] = str(error)
                continue
            # Re-read every occurrence and verify the binding even if the first
            # reported method was sufficient to discover the missing callers.
            proof = FACTORY.shared_caller_requests(sources, selection, units, group)
            contract = proof['contracts'][label]
            if not META._supported(contract):
                unsupported[label] = 'metadata'
                continue
            missing = proof['sites'][label]
            require(missing and missing == sorted({r['method_id'] for r in proof['requests']})
                    and not selected.keys() & set(missing), 'Invalid shared caller requests')
            shared[label] = missing
            partial[label] = contract
            for job in proof['requests']:
                require(defaults.setdefault(job['method_id'], job) == job, 'Conflicting shared caller Code')
            continue
        except (ValueError, AssertionError) as error:
            if label in prior:
                raise
            unsupported[label] = str(error)
            continue
        contract = contracts[0]
        require(contract['binding_label'] == label and all(c == contract for c in contracts),
                'Conflicting shared callback contracts')
        if label in prior:
            require(label not in unpaired and prior[label] == contract and META._supported(contract),
                    'Generated callback contract or caller changed')
            retained[label] = FACTORY._target(sources, contract, selection)
        elif META._supported(contract):
            require(label not in unpaired, 'A supported callback requires every paired caller')
            _default_requests(contract, selection, defaults)
            candidates[label] = contract
            pending.extend(group)
        else:
            unsupported[label] = 'metadata'
    if partial:
        _check_callers(partial, units, frontiers, missing=shared)
    dependencies = META.implementation_requests(sources, selection, units, pending)
    if shared:
        dependencies = dict(dependencies, shared_callers=shared)
    if defaults:
        for request in dependencies['requests']:
            require(defaults.setdefault(request['method_id'], request) == request,
                    'Different callback dependency identities')
        dependencies = dict(dependencies, requests=[defaults[uid] for uid in sorted(defaults)])
    covered = set(dependencies['targets']) | set(dependencies['dispatch'])
    require(covered == {row['symbol'] for row in pending} and dependencies['caller_count'] == len(pending),
            'Callback dependency inventory is incomplete')
    return dict(merge(primary, dependencies, selected), retained=retained, unsupported=unsupported,
                unpaired={label: sorted(ids) for label, ids in unpaired.items()})


def caller_units(labels, objects):
    """Find all paired importers, including callers of a shared constant."""
    labels = set(labels)
    found = {}
    for unit in objects:
        if labels.isdisjoint(unit['imports']):
            continue
        uid = unit['UID']
        require(type(uid) is int and uid >= 0 and uid not in found and unit['complete_COFF_equal'] is True,
                'Duplicate or unpaired callback object')
        found[uid] = unit
    return found


def _check_callers(contracts, units, frontiers, *, missing=None):
    """The selector may retain just one binding per constant. Verify every import."""
    bound, imports = defaultdict(set), defaultdict(set)
    for row in frontiers:
        if row['kind'] == 'invokedynamic' and row['symbol'] in contracts:
            bound[row['symbol']].add(row['binding']['caller_method'])
    for uid, unit in units.items():
        for label in unit['imports']:
            if label in contracts:
                require(type(uid) is int and uid == unit['UID'] and unit['complete_COFF_equal'] is True,
                        'Expected a paired object for every original callback caller')
                imports[label].add(uid)
    for label, contract in contracts.items():
        expected = {row['method'] for row in FACTORY.PROFILE.instructions(contract)}
        absent = set(missing[label]) if missing is not None else set()
        require(bound[label] and bound[label] <= imports[label] and absent <= expected
                and expected - absent == imports[label],
                'Factory caller inventory differs from original instructions or object imports')


def prepare(sources, selection, units, frontiers, primary, *, records=()):
    """Select a whole batch for propose() while retaining every outstanding dependency.

    Missing virtual dispatch cannot be replaced by the declaration body.
    A proven final method can be requested only after binding verifies its
    original owner, flags and Code. Existing records never get renumbered.
    """
    records = list(records)
    candidates = {}
    queue = _discover(sources, selection, units, frontiers, primary, records, candidates)
    contracts = {r['contract']['binding_label']: r['contract'] for r in records}
    _check_callers({**contracts, **candidates}, units, frontiers)
    available = set(selection['selected_function_sha256'])
    selected = set(map(int, selection['selected_methods']))
    deps = queue['callbacks']
    jobs = {row['method_id']: row for row in deps['requests']}
    ready, targets = {}, {}
    waiting = {label: dict(kind='methods', methods=ids)
               for label, ids in deps.get('shared_callers', {}).items()}
    for label, contract in candidates.items():
        member = contract['implementation_member']
        uid = member['method']
        defaults = {}
        _default_requests(contract, selection, defaults)
        missing = set(defaults)
        if label in deps['targets'] and uid not in selected:
            missing.add(uid)
        if missing:
            require(missing <= jobs.keys(), 'Missing callback Code has no compiler request')
            waiting[label] = dict(kind='methods', methods=sorted(missing))
            continue
        try:
            target = FACTORY._target(sources, contract, selection, available)
        except FACTORY.PUBLIC.A.MissingDispatch:
            require(deps['dispatch'].get(label) == uid, 'Expected a virtual callback')
            waiting[label] = dict(kind='dispatch', declaration=uid)
            continue
        except FACTORY.PUBLIC.MissingFinalEntry:
            require(deps['dispatch'].get(label) == uid and uid not in selected,
                    'Expected a missing final method')
            _enqueue(jobs, member)
            waiting[label] = dict(kind='methods', methods=[uid])
            continue
        FACTORY.PROFILE.selected_callers(sources, contract, selection)
        ready[label] = contract
        targets[label] = target
    requests = sorted((p['host']['class_id'], p['constant']) for p in ready.values())
    require(len(requests) == len(set(requests)), 'Conflicting factory coordinates')
    updated = dict(deps, requests=[jobs[uid] for uid in sorted(jobs)])
    queue.update(merge(primary, updated, selected))
    return dict(queue=queue, sites=ready, targets=targets, requests=requests, waiting=waiting,
                linked=False, executed=False, actual_graph_installed=False)
