"""Select replayed interface callbacks without binding a call to one receiver."""
from collections import defaultdict, deque
from hashlib import sha256


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _index(rows, key):
    items = {}
    for row in rows:
        uid = row[key]
        require(type(uid) is int and uid >= 0 and uid not in items, 'Duplicate or invalid identity')
        items[uid] = row
    return items


def plan(selection, callbacks, replay, machine):
    """Find the largest subset whose direct imports are available in the new image.

    A pending diagnostic cannot satisfy a dependency. Keep mutually recursive
    methods together if no member depends on an unavailable external symbol.
    Class initialization and MethodHandle readiness are checked separately.
    """
    require(callbacks['verified'] and not callbacks['receiver_pruning'] and not callbacks['execution_inferred']
            and not selection['dispatch_rows_pruned'] and replay['verified'] and not replay['failed_methods']
            and machine['verified'] and machine['complete_COFF_equal']
            and all(callbacks[k] == replay[k] == machine[k] for k in ('actual_build', 'actual_PE')),
            'Expected unpruned callbacks and paired objects for the same build')
    roots = _index(callbacks['requests'], 'method_id')
    methods = _index(replay['original_methods'], 'UID')
    units = _index(machine['units'], 'UID')
    observed = callbacks['observed_method']
    require(observed in roots and roots.keys() == methods.keys() == units.keys()
            and machine['assembly_emitted'] == len(units), 'Incomplete callback replay')
    installed = _index(selection['selected_classes'], 'class_id')
    providers, users, needed = {}, defaultdict(set), set()
    for uid, request in roots.items():
        method, unit = methods[uid], units[uid]
        cid = method['Class']
        require(str(uid) not in selection['selected_methods'] and method['access'] & 0x50f == 1
                and method['name'] not in ('<init>', '<clinit>')
                and request == dict(method_id=uid, class_id=cid, name=method['name'],
                                    descriptor=method['descriptor'], class_sha256=method['Class_SHA256'],
                                    code_sha256=method['Code_SHA256'])
                and sha256(bytes.fromhex(method['Code_hex'])).hexdigest() == request['code_sha256'],
                'Expected original public instance Code')
        if cid in installed:
            require(installed[cid]['source_sha256'] == request['class_sha256'], 'Class selection changed')
        entry = f'boom_m{uid}'
        require(unit['complete_COFF_equal'] and unit['assembly']['digest'] == unit['canonical_assembly']['digest']
                and unit['assembly']['digest']['sha256'] == method['assembly_SHA256']
                and len(unit['exports']) == 2 and set(unit['exports']) == {entry, entry + '_body'},
                'Callback assembly or public entry differs')
        for symbol in unit['exports']:
            providers[symbol] = uid
        for name in unit['imports']:
            users[name].add(uid)
            needed.add(name)

    available = set(machine['available_imports'])
    absent = set(machine['absent_imports'])
    diagnostic = set(machine['diagnostic_imports'])
    require(needed - providers.keys() == available | absent | diagnostic
            and not (available & absent or available & diagnostic or absent & diagnostic),
            'Incomplete or inconsistent import classification')
    require(set(machine['diagnostic_replacements_required']) == set(callbacks['stubs'])
            == {f'boom_m{uid}' for uid in roots}, 'Unexpected diagnostic replacement set')

    blocked = set()
    pending = deque(absent | diagnostic)
    while pending:
        for uid in users[pending.popleft()]:
            if uid not in blocked:
                blocked.add(uid)
                pending.extend(units[uid]['exports'])
    require(observed not in blocked, 'The observed callback still needs dependencies')
    ready = sorted(roots.keys() - blocked)
    missing = absent | diagnostic | {symbol for symbol, uid in providers.items() if uid in blocked}
    return dict(verified=True, methods=ready, observed=observed,
                missing={uid: sorted(missing.intersection(units[uid]['imports'])) for uid in sorted(blocked)},
                deferred_handles=[uid for uid in ready if methods[uid]['Class'] not in installed],
                retired_symbols=sorted(f'boom_m{uid}' for uid in ready),
                receiver_pruning=False, execution_inferred=False, linked=False, executed=False)
