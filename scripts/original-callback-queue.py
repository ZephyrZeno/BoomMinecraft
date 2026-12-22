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
        request = dict(method_id=uid, class_id=member['class_id'], name=member['name'],
                       descriptor=member['descriptor'], class_sha256=member['class_sha256'],
                       code_sha256=member['code_sha256'])
        require(jobs.setdefault(uid, request) == request, 'Conflicting inherited method identities')


def plan(sources, selection, units, frontiers, primary, *, records=()):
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
    for label, group in sorted(groups.items()):
        if any(row['binding']['protocol'] != FACTORY.PROTOCOL for row in group):
            require(label not in prior, 'Generated callback bootstrap changed')
            unsupported[label] = 'different bootstrap'
            continue
        try:
            contracts = [FACTORY.Expansion.qualify(sources, row, selected)['contract'] for row in group]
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
            pending.extend(group)
        else:
            unsupported[label] = 'metadata'
    dependencies = META.implementation_requests(sources, selection, units, pending)
    if defaults:
        for request in dependencies['requests']:
            require(defaults.setdefault(request['method_id'], request) == request,
                    'Different callback implementation and default method identities')
        dependencies = dict(dependencies, requests=[defaults[uid] for uid in sorted(defaults)])
    covered = set(dependencies['targets']) | set(dependencies['dispatch'])
    require(covered == {row['symbol'] for row in pending} and dependencies['caller_count'] == len(pending),
            'Callback dependency inventory is incomplete')
    return dict(merge(primary, dependencies, selected), retained=retained, unsupported=unsupported,
                unpaired={label: sorted(ids) for label, ids in unpaired.items()})
