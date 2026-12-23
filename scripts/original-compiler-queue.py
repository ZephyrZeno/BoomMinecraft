"""Build bounded bytecode compiler batches for an unlinked original selection.

Call after cohort_requests(), callback discovery and replayed dispatch planning.
The program may already have a table whose targets are still diagnostic stops.
Keep those implementations in the queue even when no new table is needed.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = _load('original-replayed-dispatch')
REPLAY = _load('original-entry-replay')
CLONE = _load('original-object-clone-linked')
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


def replay_batches(sources, queue, compile_batch):
    """Compile a prepared queue and return all original roots for one reselection.

    The launch driver supplies compile_batch(index, requests) returning the
    verified source replay and its independently assembled objects. No batch
    becomes selectable until every partition has passed the same checks.
    """
    require(queue['selection_complete'] is queue['linked'] is queue['executed'] is False,
            'Expected a pending compiler queue')
    origins = _ids(queue['origins'])
    native, deferred = _ids(queue['native']), _ids(queue['deferred'])
    batches = queue['batches']
    ordered = [r['method_id'] for batch in batches for r in batch]
    require(set(DISPATCH.X._uids(ordered, 'queued method')) == origins.keys()
            and not (origins.keys() & (native.keys() | deferred.keys())), 'Different compiler queue origins')
    for batch in batches:
        require(batch and REPLAY._partitions(batch) == [batch], 'Invalid compiler partition')
    methods, units, sizes = [], [], []
    for index, batch in enumerate(batches):
        replay, machine = compile_batch(index, [dict(r) for r in batch])
        require(replay['verified'] is replay['Source_only'] is replay['nominal_ids_unchanged'] is True
                and not replay['failed_methods'] and machine['verified'] is machine['complete_COFF_equal'] is True
                and all(p['actual_graph_installed'] is p['linked'] is p['executed'] is False
                        for p in (replay, machine)), 'Incomplete or already installed compiler output')
        rows, pairs = replay['original_methods'], machine['units']
        expected = {r['method_id'] for r in batch}
        require(set(DISPATCH.X._uids((r['UID'] for r in rows), 'compiled method')) == expected
                and set(DISPATCH.X._uids((u['UID'] for u in pairs), 'compiled object')) == expected
                and machine['assembly_emitted'] == len(batch), 'Different methods in compiler partition')
        by_uid = {r['UID']: r for r in rows}
        by_object = {u['UID']: u for u in pairs}
        for request in batch:
            uid, cid = request['method_id'], request['class_id']
            row, unit = by_uid[uid], by_object[uid]
            require(type(cid) is int and 0 <= cid < len(sources.classes) and type(row['Class']) is int
                    and DISPATCH.X._request(uid, DISPATCH.X._paired_method(row, unit)) == request
                    and unit['assembly']['digest']['sha256'] == unit['canonical_assembly']['digest']['sha256']
                    and unit['object']['path'] != unit['canonical_object']['path'],
                    'Original method or paired assembly differs from the queue')
            owner = sources.classes[cid]
            raw = sources.raw(owner)
            slot = row['declared_slot']
            require(owner['id'] == cid and owner['name'] == raw.name and not owner['origin'].get('generated')
                    and owner['origin']['sha256'] == request['class_sha256']
                    and len(raw.methods) == len(owner['method_ids']) and type(slot) is int
                    and 0 <= slot < len(raw.methods) and owner['method_ids'][slot] == uid,
                    'Original declaration slot changed')
            member = raw.methods[slot]
            code = raw.code(member)
            require(code and code['bytes'] and not member['access'] & 0x500 and type(row['access']) is int
                    and all(row[k] == member[k] for k in ('name', 'descriptor', 'access'))
                    and bytes.fromhex(row['Code_hex']) == code['bytes']
                    and sha256(code['bytes']).hexdigest() == request['code_sha256'],
                    'Replayed declaration or Code changed')
            methods.append(row)
            units.append(unit)
        sizes.append(len(batch))

    return dict(added=ordered, original_methods=methods, units=units, batch_sizes=sizes, origins=origins,
                deferred=deferred, native=native, selection_complete=False, linked=False, executed=False)


def native_reference(sources, site, binding):
    """Check an original direct native call without granting it an implementation."""
    target = site['method']
    require(set(binding) == {'caller_class', 'caller_method', 'constant', 'label', 'implemented',
                             'resolved_method', 'kind', 'opcode', 'descriptor'}
            and type(binding['resolved_method']) is int and type(binding['opcode']) is int,
            'Incomplete native method binding')
    cid, uid, label = site['class_id'], target['id'], site['symbol']
    require(type(cid) is int and 0 <= cid < len(sources.classes) and type(uid) is int and uid >= 0
            and site['kind'] == 'method' and label == f'boom_m{uid}'
            and target['stage'] == 'declaration' and target['code_sha256'] is None
            and target['assembly_emitted'] is False and target['assembly_unit'] is None
            and binding['kind'] == 'native_declaration' and binding['implemented'] is False
            and binding['label'] == label and binding['resolved_method'] == uid
            and binding['descriptor'] == target['descriptor'], 'Expected an unimplemented native declaration')
    owner = sources.classes[cid]
    declaration = sources.raw(owner)
    require(owner['id'] == cid and owner['origin']['sha256'] == site['source_sha256']
            and not owner['origin'].get('generated') and owner['name'] == declaration.name
            and len(declaration.methods) == len(owner['method_ids']) and owner['method_ids'].count(uid) == 1,
            'Different original native owner or declaration slot')
    method = declaration.methods[owner['method_ids'].index(uid)]
    flags = method['access']
    require(flags & 0x500 == 0x100 and declaration.code(method) is None
            and all(method[k] == target[k] for k in ('name', 'descriptor')),
            'Expected the same concrete native declaration')
    opcode = binding['opcode']
    if opcode == 183:
        require(owner['name'] == 'java/lang/Object' and method['name'] == 'clone'
                and method['descriptor'] == CLONE.DESC and flags & 0xf == 4,
                'Unsupported special native selection')
        clone = dict(symbol=label, method=uid, class_id=cid, source_sha256=site['source_sha256'])
        return CLONE._caller(sources, clone, binding)

    # For a virtual invocation a native declaration alone does not establish
    # the receiver target. Only a final declaration or final owner suffices.
    require(owner['access'] & 0x201 == 1 and flags & 7 == 1
            and ((opcode == 184 and flags & 8)
                 or (opcode == 182 and not flags & 8 and (flags | owner['access']) & 0x10)),
            'Expected a public static or non-overridable virtual call')
    host_id, caller, cp = (binding[k] for k in ('caller_class', 'caller_method', 'constant'))
    require(type(host_id) is int and 0 <= host_id < len(sources.classes) and type(caller) is int
            and type(cp) is int and cp > 0, 'Invalid native caller identity')
    host = sources.classes[host_id]
    raw = sources.raw(host)
    require(host['id'] == host_id and raw.name == host['name'] and not host['origin'].get('generated')
            and sources.lookup(host['origin']['loader'], owner['name']) == owner
            and len(raw.methods) == len(host['method_ids']) and host['method_ids'].count(caller) == 1
            and cp < len(raw.cp) and raw.cp[cp] and raw.cp[cp][0] == 10
            and raw.member(cp) == dict(owner=owner['name'], name=method['name'],
                                       descriptor=method['descriptor'], interface=False),
            'Different original native caller, loader or Methodref')
    member = raw.methods[host['method_ids'].index(caller)]
    code = raw.code(member)
    require(code and not member['access'] & 0x500, 'Original native caller Code required')
    pcs = [op['pc'] for op in CLONE.BYTECODE.stream(code['bytes'])
           if op['opcode'] == opcode and op['operand']['Constant'] == cp]
    require(pcs, 'Native call missing from original Code')
    return dict(caller=caller, class_id=host_id, constant=cp, PCs=pcs,
                code_sha256=sha256(code['bytes']).hexdigest())


def check_frontiers(sources, previous, current, added):
    """Compare a full reselection, retaining native declarations across caller changes.

    The selector stores one representative per native symbol. The first caller
    visited can change in a larger batch. Reopen both original sites in that
    case. All other surviving rows must remain present with their multiplicity.
    """
    compiled = set(DISPATCH.X._uids(added, 'compiled method'))

    def index(rows):
        groups = defaultdict(list)
        for row in rows:
            groups[row['symbol']].append(row)
        return groups

    def counts(rows):
        return Counter(json.dumps(r, sort_keys=True) for r in rows)

    def remaining(rows, *, before):
        for row in rows:
            if row['kind'] != 'method' or row['method']['id'] not in compiled:
                yield row
                continue
            require(before and row['method']['stage'] == 'operand_verification'
                    and row['method']['code_sha256'], 'Only original bytecode can leave the queue after replay')

    old = index(remaining(previous, before=True))
    new = index(remaining(current, before=False))
    changes = []
    for label, prior in old.items():
        rows = new[label]
        if counts(prior) <= counts(rows):
            continue
        require(len(prior) == len(rows) == 1 and prior[0]['kind'] == 'method',
                'Missing or ambiguous frontier after reselection')
        before, after = prior[0], rows[0]
        require('binding' in before and 'binding' in after and dict(before, binding=after['binding']) == after,
                'Changed declaration after reselection')
        a, b = before['binding'], after['binding']
        require(a.keys() == b.keys() and {'caller_class', 'caller_method', 'constant'} <= b.keys()
                and dict(a, **{k: b[k] for k in ('caller_class', 'caller_method', 'constant')}) == b,
                'Changed native invocation contract')
        changes.append(dict(symbol=label, before=native_reference(sources, before, a),
                            after=native_reference(sources, after, b)))
    return changes
