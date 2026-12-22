"""Build bounded bytecode compiler batches for an unlinked original selection.

Call after cohort_requests(), callback discovery and replayed dispatch planning.
The program may already have a table whose targets are still diagnostic stops.
Keep those implementations in the queue even when no new table is needed.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = _load('original-replayed-dispatch')
REPLAY = _load('original-entry-replay')
require = REPLAY.require


def _ids(mapping):
    result = {}
    for key, value in mapping.items():
        uid = int(key)
        require(type(key) in (int, str) and 0 <= uid <= 0xffffffff and str(uid) == str(key)
                and uid not in result, 'Invalid or repeated numeric identifier')
        result[uid] = value
    return result


def _missing_targets(dispatch, selected):
    """Reconcile every table with selection, including targets shared by several tables."""
    require(dispatch['receiver_pruning'] is False and dispatch['actual_graph_installed'] is False
            and dispatch['linked'] is False and dispatch['executed'] is False,
            'Expected uninstalled complete receiver tables')
    tables = _ids(dispatch['tables'])
    retained = set(dispatch['retained'])
    require(len(retained) == len(dispatch['retained']) and retained <= tables.keys()
            and all(type(i) is int for i in retained)
            and {v['table'] for v in dispatch['records'].values()} == tables.keys(),
            'Different retained table or caller inventory')
    pending = {}
    for number, table in tables.items():
        require(table['id'] == number and table['diagnostic'] is None and table['array_target'] is None,
                'Invalid replayed receiver table')
        receivers = [r['receiver'] for r in table['rows']]
        require(receivers == sorted(set(receivers)), 'Duplicate or reordered receiver')
        targets = DISPATCH._targets(table, (table['resolved_method'], table['interface']), receivers)
        missing = targets - selected
        if missing:
            pending[number] = sorted(missing)
    ready = sorted(label for label, site in dispatch['records'].items() if site['table'] not in pending)
    require(pending == _ids(dispatch['missing']) and ready == dispatch['ready'],
            'Stale virtual targets or prematurely available call')
    new = {uid for i in pending.keys() - retained for uid in pending[i]}
    old = {uid for i in pending.keys() & retained for uid in pending[i]}
    return new, old


def prepare(sources, selected_methods, cohort, callbacks, dispatch):
    """Join qualified discovery results without dropping any pending implementation.

    The first group contains ordinary dependencies, constructors, callbacks
    and targets for new tables. Additional targets of existing tables follow.
    Their requests can be compiled independently against the same selection.
    """
    selected = set(_ids(selected_methods))
    new, retained = _missing_targets(dispatch, selected)
    targets, native = DISPATCH._requests(sources, new | retained)
    require([r for r in targets if r['method_id'] in new] == dispatch['requests']
            and {uid: r for uid, r in native.items() if uid in new} == _ids(dispatch['native']),
            'Different original virtual implementation')
    deferred = _ids(cohort['deferred'])
    jobs, origins = {}, {}
    for kind, rows in [('method', cohort['requests']), ('constructor', cohort.get('requires_replay', [])),
                       ('callback', callbacks['requests']), ('virtual', targets)]:
        for row in rows:
            uid = row['method_id']
            require(type(uid) is int and 0 <= uid <= 0xffffffff and uid not in selected
                    and uid not in deferred and uid not in native, 'Selected or non-Code compiler request')
            require(jobs.setdefault(uid, row) == row and kind not in origins.setdefault(uid, []),
                    'Repeated request or conflicting original method')
            if kind == 'constructor':
                require(row['name'] == '<init>' and row['descriptor'].endswith(')V'),
                        'Expected an original constructor')
            origins[uid].append(kind)

    # Reopen each original method by its declaration slot, independent of the
    # order in which the selector, callbacks and dispatch tables discovered it.
    verified = set()
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid not in jobs:
                continue
            raw = sources.raw(cls)
            require(uid not in verified and not cls['origin'].get('generated') and raw.name == cls['name']
                    and len(raw.methods) == len(cls['method_ids']), 'Different original declaration inventory')
            method = raw.methods[slot]
            code = raw.code(method)
            require(code and code['bytes'] and not method['access'] & 0x500,
                    'Original Java implementation required')
            expected = DISPATCH.X._request(uid, dict(
                class_id=cls['id'], name=method['name'], descriptor=method['descriptor'],
                source_sha256=cls['origin']['sha256'], code_sha256=sha256(code['bytes']).hexdigest()))
            require(jobs[uid] == expected and type(jobs[uid]['class_id']) is int,
                    'Compiler request differs from original Class or Code')
            verified.add(uid)
    require(verified == jobs.keys(), 'Unknown original method')
    later = {uid for uid in retained - new if uid in jobs and origins[uid] == ['virtual']}
    first = sorted(jobs.keys() - later)
    batches = REPLAY._partitions([jobs[i] for i in first]) + REPLAY._partitions([jobs[i] for i in sorted(later)])
    return dict(batches=batches, origins=origins, retained_only=sorted(later), deferred=deferred,
                native=native, selection_complete=False, linked=False, executed=False)
