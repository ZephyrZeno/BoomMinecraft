"""Bind a ByReference constructor batch to its final Java entries and receiver tables.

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


def plan(previous, current, request, calls, constructors):
    """Join the source-qualified invocation PCs to the actual selection and reflection slots."""
    require(request['verified'] and not request['dispatch_rows_pruned'] and not request['deferred_UIDs']
            and not request['execution_inferred'] and not previous['dispatch_rows_pruned']
            and not current['dispatch_rows_pruned'], 'Complete original dispatch required')
    selected = current['selected_methods']
    roots = request['original_method_roots']
    ids = {r['UID'] for r in roots}
    require(ids and len(ids) == len(roots) and selected.keys() - previous['selected_methods'].keys()
            == {str(uid) for uid in ids}, 'Unexpected method additions')
    for root in roots:
        require(selected[str(root['UID'])] == dict(
            class_id=root['ClassID'], name=root['name'], descriptor=root['descriptor'],
            source_sha256=root['origin']['sha256'], code_sha256=root['Code_SHA256']),
            'Selected method differs from the original class or bytecode')
    slots = {str(row['row']['method']): row['index'] for row in constructors['sites']}
    wanted = {str(k): v for k, v in request['constructor_slots'].items()}
    require(slots and len(slots) == len(constructors['sites']) == len(request['constructor_slots'])
            and slots == wanted and set(slots) == {str(r['UID']) for r in roots if r['name'] == '<init>'},
            'Missing or different constructor record')
    ordinary = ids - set(map(int, slots))
    positions = {(r['caller'], r['PC']): (r['label'], r['table']) for r in calls}
    require(positions and len(positions) == len(calls), 'Duplicate or missing invocation position')
    sites, tables, targets = {}, {}, set()
    before = previous['selected_dispatch_sites']
    retained = previous['selected_dispatch_tables']
    for source in request['virtual_sites']:
        uid, pc, label, key = source['caller'], source['PC'], source['site'], str(source['table'])
        require(uid in ids and positions.pop((uid, pc), None) == (label, source['table']),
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
    require(not positions and ordinary and ordinary <= targets, 'Incomplete class invocation coverage')
    require(current['selected_dispatch_sites'].keys() - before.keys() == sites.keys() - before.keys()
            and current['selected_dispatch_tables'].keys() - retained.keys() == tables.keys() - retained.keys(),
            'Unrelated dispatch additions')
    return dict(constructors=constructors, calls=calls, sites=sites, tables=tables,
                ordinary=sorted(ordinary), targets=sorted(targets))


def verify(image, symbols, materialized, directory, selected, batch):
    """Read the linked executable, including calls to previously installed adapters."""
    constructors = CTORS.verify(image, symbols, batch['constructors'])
    calls = CALLS.verify(image, symbols, materialized, batch['calls'])
    dispatch = ENTRIES.TABLES.verify_linked(image, symbols, batch['tables'], batch['sites'])
    entries = ENTRIES.DIRECTORY.verify(image, symbols, directory, batch['targets'], selected)
    frames = {start for start, end, _ in image.frames if start < end}
    for entry in entries:
        require(entry['state'] == 1 and entry['entry_RVA'] and not entry['diagnostic_RVA'],
                'Reference target still points at a diagnostic')
        flags = directory['rows'][entry['index']][2]
        entry['route'] = ENTRIES.instance_entry(image, symbols, entry['UID'], flags, frames)
    return dict(verified=True, constructors=constructors, calls=calls, dispatch=dispatch, targets=entries,
                new_ordinary_methods=batch['ordinary'], execution_inferred=False)
