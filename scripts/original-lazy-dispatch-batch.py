"""Keep exact fail-stop rows for newly reachable, unselected dispatch targets.

A method that is already selected, native, missing, or lacks verified Code
cannot acquire a diagnostic via this module. Every new row uses the original
Class and Code identity. No caller or receiver row is removed.
"""
from pathlib import Path
from collections import Counter
import importlib.util


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


P = _load('original-pending-method-source')
Z = _load('original-diagnostic-retirement-source')
D, require = P.D, P.require


def ready_entries(methods, units, known, tables, roots, *, previous=None, diagnostic_symbols=()):
    """Find executable Code before emitting an unpruned dispatch table.

    Direct calls must resolve transitively. A virtual target can stay pending
    only at the receiver boundary, where project() reopens its original Code.
    Callers supply real imports, including the separately qualified adapters.
    For already installed tables, pass the previous selection and the exports
    of the actual diagnostic bank. Unchanged diagnostic entries remain pending
    and never satisfy a direct import.
    """
    by_uid = {m['UID']: m for m in methods}
    objects = {u['UID']: u for u in units}
    require(len(by_uid) == len(methods) == len(objects) == len(units)
            and by_uid.keys() == objects.keys()
            and all(type(uid) is int and 0 <= uid <= 0xffffffff for uid in by_uid),
            'Expected unique original methods and objects')
    roots = set(roots)
    require(roots and all(type(uid) is int for uid in roots) and roots <= by_uid.keys(),
            'Missing entry or initializer')
    symbols = {}
    for uid, unit in objects.items():
        name = f'boom_m{uid}'
        require(unit['complete_COFF_equal'] is True
                and unit['assembly']['digest']['sha256'] == by_uid[uid]['assembly_SHA256']
                and sorted(unit['exports']) == [name, name + '_body'],
                'Different executable entry or method body')
        symbols[name] = symbols[name + '_body'] = uid
    available = set(known)
    require(not available.intersection(symbols), 'Executable provider already present')
    diagnostics = set(diagnostic_symbols)
    require(available.isdisjoint(diagnostics), 'Diagnostic counted as an executable provider')
    if previous is not None:
        require(previous['dispatch_rows_pruned'] is False, 'Complete previous tables required')
        diagnostics.intersection_update(previous['unprovided_diagnostic_symbols'])
    targets = set()
    for table in tables:
        if previous is not None:
            require(type(table.get('id')) is int
                    and previous['selected_dispatch_tables'].get(str(table['id'])) == table,
                    'Retained receiver table differs from previous selection')
        require(table['diagnostic'] is None, 'Unresolved receiver table')
        for row in [*table['rows'], dict(target=table['array_target'], error=table['array_error'])]:
            uid, error = row['target'], row['error']
            require(type(error) is int and ((uid is None and error > 0)
                    or (type(uid) is int and uid >= 0 and error == 0)),
                    'Inconsistent receiver result')
            if uid is not None and f'boom_m{uid}' not in available:
                targets.add(uid)
    if previous is None:
        require(targets <= by_uid.keys(), 'Unverified receiver entry')
    else:
        require(all(str(uid) not in previous['selected_methods'] for uid in targets),
                'Selected receiver lacks executable entry')

    # Propagate blocked imports backwards. Recursive groups with complete
    # imports survive, including cycles containing a static method body.
    dependencies = {}
    callers = {}
    blocked = {}
    for uid, unit in objects.items():
        missing = set(unit['imports']) - available
        dependencies[uid] = {symbols[n] for n in missing if n in symbols}
        for other in dependencies[uid]:
            callers.setdefault(other, set()).add(uid)
        absent = missing - symbols.keys()
        if absent:
            blocked[uid] = sorted(absent)
    pending = list(blocked)
    failed = set(blocked)
    while pending:
        for caller in callers.get(pending.pop(), ()):
            if caller not in failed:
                failed.add(caller)
                pending.append(caller)
    require(roots.isdisjoint(failed), 'Direct entry depends on an unavailable import')
    selected = roots | ((targets & by_uid.keys()) - failed)
    pending = list(selected)
    while pending:
        for uid in dependencies[pending.pop()] - selected:
            selected.add(uid)
            pending.append(uid)
    require(selected.isdisjoint(failed), 'Pending entry reached by a direct call')
    if previous is not None:
        require(all(f'boom_m{uid}' in diagnostics for uid in targets - selected),
                'Retained target lacks a physical and selected diagnostic')
    return dict(methods=sorted(selected), pending=sorted(targets - selected),
                blocked=blocked, receiver_pruning=False, linked=False, executed=False)


def _frontier(row):
    return {k: value for k, value in row.items() if k not in ('id', 'category')}


def _partition(records, previous, current, delta, labels, dispatch):
    require(records and records == D.rows([_frontier(row) for row in records]),
            'Expected canonical qualified pending rows')
    symbols = {row['symbol'] for row in records}
    require(len(records) == len(symbols) == len(labels) and symbols == set(labels),
            'Every lazy method must have exactly one pending row')
    require(dispatch['verified'] and not dispatch['receiver_pruning'] and dispatch['complete_cached_data_replay']
            and symbols == {f'boom_m{uid}' for uid in dispatch['unselected_target_UIDs']},
            'Pending methods must match every unselected target in new tables')
    changes = delta['source_map_additions']
    require(set(dispatch['sites']) == changes['selected_dispatch_sites'].keys()
            and set(dispatch['tables']) == changes['selected_dispatch_tables'].keys(),
            'The same original dispatch delta is required')
    for row in records:
        name, method = row['symbol'], row['method']
        require(row['category'] == 1 and row['kind'] == 'unselected_method'
                and method['assembly_emitted'] and method['stage'] == 'assembly_emitted_unlinked'
                and name == 'boom_m' + str(method['id']) and method['code_sha256']
                and str(method['id']) not in current['selected_methods']
                and name not in current['selected_function_sha256']
                and name + '_body' not in current['selected_function_sha256'],
                'A diagnostic cannot replace executable Code or an unavailable method')
    retained = symbols & set(previous['unprovided_diagnostic_symbols'])
    fresh = symbols - retained
    require(fresh == set(delta['new_diagnostic_symbols']) and symbols <= set(current['unprovided_diagnostic_symbols']),
            'Pending symbols and selected diagnostic delta disagree')
    return retained, fresh


def _check_payload(text, row, index):
    template = D.body([dict(row, id=index)], context_rows=True)
    head = template.split('boom_diagnostic_rows LABEL BYTE\n', 1)[1].split('.data\nALIGN 8\n', 1)[0]
    label = f'boom_diagnostic_label{index} LABEL BYTE\n'
    header, payload = head.split(label, 1)
    require(header in text and (label + payload) in text, 'Diagnostic Class, method or Code identity differs')


def project(sources, previous, current, delta, nominal, dispatch, labels, original, exports, *, factories=()):
    """Verify the original nominal tables before merging old and new stops."""
    require(delta['verified_unchanged_prefix_and_explicit_additions'], 'Verified additive selection required')
    qualification = P.qualify(sources, current, delta, nominal)
    records = qualification['rows']
    retained, fresh = _partition(records, previous, current, delta, labels, dispatch)
    require(not set(labels).intersection(exports), 'A provided Java entry cannot be deferred')
    retire = delta['removed_diagnostic_symbols']
    require(set(retire) <= set(exports), 'Each retired stop must have an executable replacement')
    require(set(factories) <= set(retire), 'Factory outside the retired diagnostic inventory')
    trimmed, retirement = Z.retire(original, retire, factories=set(factories), allowed_missing=set())
    names = Counter(m[1] for m in Z.PUBLIC.finditer(trimmed) if m[1] in retained or m[1] in fresh)
    require(names == Counter(retained), 'Diagnostic bank differs from the selected prior inventory')
    kept = {}
    for match in Z.STUB.finditer(trimmed):
        if match[1] in retained:
            kept[match[1]] = int(match[2])
    require(kept.keys() == retained and len(set(kept.values())) == len(kept), 'Unique retained stop rows required')
    for row in records:
        if row['symbol'] in retained:
            _check_payload(trimmed, row, kept[row['symbol']])
    new = D.rows([_frontier(row) for row in records if row['symbol'] in fresh])
    update = P.append(trimmed, new) if new else None
    result = update.pop('assembly') if update else trimmed
    restored = result
    for edit in reversed(update['inverse_edits'] if update else []):
        require(restored.count(edit['after']) == 1, 'Ambiguous pending batch inverse')
        restored = restored.replace(edit['after'], edit['before'], 1)
    require(Z.restore(restored, retirement) == original, 'Diagnostic bank inverse differs')
    return dict(verified=True, assembly=result, retained=kept, added=sorted(fresh), retirement=retirement,
                append=update, inputs=qualification['inputs'], whole_source_inverse=True, receiver_pruning=False,
                diagnostic_only=True, provided_methods_added=0, linked=False, executed=False, full_game_ready=False)
