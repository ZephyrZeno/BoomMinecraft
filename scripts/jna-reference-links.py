"""Bind ByReference constructors and accessors to their final entries and receiver tables.

Two call sites can reuse the same table. An already selected site can also be
used by a newly compiled caller. Check the entire original batch, including
both kinds of reuse, instead of limiting the check to emitted data fragments.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-dispatch-callers-linked')
CTORS = _load('original-constructor-family-linked')
ENTRIES = CTORS.ENTRIES
require = CTORS.require


def _receivers(site, table, selected):
    groups, errors, seen = {}, [], set()
    for row in table['rows']:
        receiver, uid = row['receiver'], row['target']
        require(receiver not in seen, 'Repeated receiver in class table')
        seen.add(receiver)
        if uid is None:
            require(row['error'], 'Missing error for unresolved receiver')
            errors.append(row)
        else:
            method = selected.get(str(uid))
            require(not row['error'] and method and method['name'] == site['member']['name']
                    and method['descriptor'] == site['member']['descriptor'],
                    'Receiver does not lead to a selected original implementation')
            groups.setdefault(str(uid), []).append(receiver)
    expected = {str(k): v for k, v in site['groups'].items()}
    require(groups and len(expected) == len(site['groups']) and groups == expected
            and errors == site['error_rows'], 'Receiver or error coverage changed')
    return {int(k) for k in groups}


def _initializer_ids(previous, current, request):
    """Account for implicit <clinit> bodies introduced by new value classes."""
    before = {row['class_id'] for row in previous['selected_classes']}
    after = {row['class_id']: row for row in current['selected_classes']}
    required = request.get('required_class_ids', [])
    require(len(before) == len(previous['selected_classes']) and len(after) == len(current['selected_classes'])
            and before <= after.keys() and sorted(after.keys() - before) == required,
            'Unexpected reference class selection')
    result = set()
    for cid in required:
        state = after[cid]
        require(state['diagnostic'] is None, 'Class initialization still pending')
        init = state['initializer']
        if init is None:
            continue
        uid = init['method']
        require(init['assembly_emitted'] and uid not in result
                and current['selected_methods'].get(str(uid)) == dict(
                    class_id=cid, name='<clinit>', descriptor='()V', source_sha256=state['source_sha256'],
                    code_sha256=init['code_sha256']), 'Wrong value class initializer')
        result.add(uid)
    return result


def plan(previous, current, request, calls, constructors):
    """Join the source-qualified invocation PCs to the actual selection and reflection slots."""
    require(request['verified'] and not request['dispatch_rows_pruned'] and not request['deferred_UIDs']
            and not request['execution_inferred'] and not previous['dispatch_rows_pruned']
            and not current['dispatch_rows_pruned'], 'Complete original dispatch required')
    selected = current['selected_methods']
    roots = request['original_method_roots']
    ids = {r['UID'] for r in roots}
    implicit = _initializer_ids(previous, current, request)
    require(ids and len(ids) == len(roots) and not ids & implicit
            and selected.keys() - previous['selected_methods'].keys() == {str(uid) for uid in ids | implicit},
            'Unexpected method additions')
    for root in roots:
        require(selected[str(root['UID'])] == dict(
            class_id=root['ClassID'], name=root['name'], descriptor=root['descriptor'],
            source_sha256=root['origin']['sha256'], code_sha256=root['Code_SHA256']),
            'Selected method differs from the original class or bytecode')
    incoming = request.get('incoming_sites', [])
    require(bool(incoming) == (constructors is None), 'Expected either new or retained constructors')
    records = [] if incoming else constructors['sites']
    slots = {str(row['row']['method']): row['index'] for row in records}
    wanted = {str(k): v for k, v in request['constructor_slots'].items()}
    require((slots or incoming) and len(slots) == len(records) == len(request['constructor_slots'])
            and slots == wanted and set(slots) == {str(r['UID']) for r in roots if r['name'] == '<init>'},
            'Missing or different constructor record')
    ordinary = ids - set(map(int, slots))
    positions = {(r['caller'], r['PC']): (r['label'], r['table']) for r in calls}
    require(positions and len(positions) == len(calls), 'Duplicate or missing invocation position')
    sites, tables, targets = {}, {}, set()
    before = previous['selected_dispatch_sites']
    retained = previous['selected_dispatch_tables']
    retained_calls = []
    for source in incoming:
        uid, pc = source['caller'], source['PC']
        method = previous['selected_methods'].get(str(uid))
        require(method and method == selected.get(str(uid)) and method['name'] == '<init>'
                and source['site_selected'] and source['table_selected']
                and source['target'] in ids and source['member']['name'] == 'setValue'
                and pc >= 0 and source['end_PC'] == pc + 3 and (uid, pc) not in positions,
                'Expected a unique call from a retained constructor')
        site = before.get(source['site'])
        require(site and site['resolved_method'] == source['target']
                and site['class_sha256'] == method['source_sha256']
                and site['dispatch']['resolved_owner'] == method['class_id']
                and selected[str(source['target'])]['class_id'] == method['class_id'],
                'Retained setter declaration changed')
        positions[uid, pc] = source['site'], source['table']
        retained_calls.append(dict(caller=uid, PC=pc, end_PC=pc + 3, label=source['site'], table=source['table']))
    for source in request['virtual_sites'] + incoming:
        uid, pc, label, key = source['caller'], source['PC'], source['site'], str(source['table'])
        require(positions.pop((uid, pc), None) == (label, source['table']),
                'Invocation position disagrees with qualified caller')
        site = current['selected_dispatch_sites'][label]
        table = current['selected_dispatch_tables'][key]
        require(site['label'] == label and site['caller_methods'].count(uid) == 1
                and site['caller_class'] == selected[str(uid)]['class_id'] and site['opcode'] == 182
                and not site['diagnostic'] and site['descriptor'] == source['member']['descriptor']
                and not site['dispatch']['interface'] and not source['member']['interface']
                and site['table'] == table['id'] == source['table'] and not table['interface']
                and table['resolved_method'] == site['resolved_method'],
                'Invalid class dispatch binding')
        require(source['site_selected'] is (label in before) and (label not in before or before[label] == site)
                and source['table_selected'] is (key in retained) and (key not in retained or retained[key] == table),
                'Changed retained call site or receiver table')
        targets.update(_receivers(source, table, selected))
        sites[label], tables[key] = site, table
    require(not positions and ordinary and ordinary <= targets and all(r['caller'] in ids for r in calls),
            'Incomplete class invocation coverage')
    require(current['selected_dispatch_sites'].keys() - before.keys() == sites.keys() - before.keys()
            and current['selected_dispatch_tables'].keys() - retained.keys() == tables.keys() - retained.keys(),
            'Unrelated dispatch additions')
    return dict(constructors=constructors, calls=calls, retained_calls=retained_calls, sites=sites, tables=tables,
                ordinary=sorted(ordinary), targets=sorted(targets), initializers=sorted(implicit))


def verify(image, symbols, materialized, directory, selected, batch, *, retained_callers=()):
    """Read the linked executable, including calls to previously installed adapters."""
    constructors, retained = [], []
    if batch['retained_calls']:
        functions = [f for owner in retained_callers for f in owner['runtime_functions']]
        local_starts = {f[0] for f in materialized['runtime_functions']}
        require(functions and not any(f[0] in local_starts for f in functions),
                'Expected separate retained constructor bodies')
        retained = CALLS.verify(image, symbols, dict(runtime_functions=functions), batch['retained_calls'])
    else:
        constructors = CTORS.verify(image, symbols, batch['constructors'])
    calls = CALLS.verify(image, symbols, materialized, batch['calls'])
    dispatch = ENTRIES.TABLES.verify_linked(image, symbols, batch['tables'], batch['sites'])
    entries = ENTRIES.DIRECTORY.verify(image, symbols, directory, batch['targets'], selected)
    frames = {start for start, end, _ in image.frames if start < end}
    local = {start for start, end, _ in materialized['runtime_functions'] if start < end}
    for uid in batch['initializers']:
        body = symbols[f'boom_m{uid}_body']
        require(body in frames and body in local and body > 0
                and image.virtual_section(body, 1)['flags'] & 0xa0000000 == 0x20000000,
                'Class initializer has no local executable method body')
    for entry in entries:
        require(entry['state'] == 1 and entry['entry_RVA'] and not entry['diagnostic_RVA'],
                'Reference target still points at a diagnostic')
        flags = directory['rows'][entry['index']][2]
        entry['route'] = ENTRIES.instance_entry(image, symbols, entry['UID'], flags, frames)
    return dict(verified=True, constructors=constructors, calls=calls, retained_calls=retained,
                dispatch=dispatch, targets=entries,
                new_ordinary_methods=batch['ordinary'], initializers=batch['initializers'], execution_inferred=False)
