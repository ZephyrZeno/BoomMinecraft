"""Join ordinary Java callers, retained receiver tables and direct native calls.

A virtual native declaration can be bound directly only when overriding is
excluded. Keep one call per bytecode position, even for repeated Methodrefs.
The PE check preserves pending overrides and distinguishes them from Code.
"""
from collections import Counter
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('retained_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-dispatch-callers-linked')
ENTRIES = _load('original-dispatch-entries-linked')
BATCH = _load('original-entry-call-batch')
STUBS = _load('original-diagnostic-retirement-source')
require = CALLS.require


def native_calls(methods, edges, declarations, provided):
    """Check final invokevirtual bindings against original declarations and emitted instructions."""
    remaining, positions, bindings = {}, {}, Counter()
    for method in methods:
        uid = method['UID']
        body = bytes.fromhex(method['Code_hex'])
        require(uid not in positions and sha256(body).hexdigest() == method['Code_SHA256'],
                'Duplicate or altered Java caller')
        positions[uid] = {op['pc']: op for op in BATCH.IR.stream(body)}
        require(list(positions[uid]) == method['emitted_PCs'], 'Missing original instruction')
        for ref in method['bindings']:
            if ref['kind'] == 'native_declaration':
                require(ref['caller_method'] == uid and ref['caller_class'] == method['Class'],
                        'Native declaration moved to another caller')
                bindings[uid, ref['constant'], ref['opcode'], ref['resolved_method'],
                         ref['descriptor'], ref['label']] += 1
    used = set()
    for edge in edges:
        if edge['kind'] != 'native':
            continue
        uid, pc, target = edge['caller'], edge['PC'], edge['target']
        member, index = edge['member'], edge['constant']
        op = positions.get(uid, {}).get(pc)
        require(op and (uid, pc) not in remaining and op['opcode'] == edge['opcode'] == 182
                and op['operand']['Constant'] == index > 0 and op['next'] in positions[uid],
                'Missing, repeated or changed native invocation')
        decl = declarations.get(target)
        require(decl and decl['UID'] == target and decl['ClassID'] == edge['defining_class']
                and decl['access'] & 0x511 == 0x111 and not decl['access'] & 8
                and decl['Code_SHA256'] is None and member == dict(owner=decl['Class'], name=decl['name'],
                    descriptor=decl['descriptor'], interface=False), 'Expected a final public instance native')
        label = f'boom_m{target}'
        key = uid, index, 182, target, member['descriptor'], label
        require(bindings[key] > 0 and label in provided, 'Missing native binding or provider')
        bindings[key] -= 1
        remaining[uid, pc] = dict(caller=uid, PC=pc, end_PC=op['next'], label=label)
        used.add(target)
    require(not any(bindings.values()) and used == declarations.keys(), 'Unaccounted native declaration')
    return list(remaining.values())


def check_receivers(table, groups, errors):
    by_target, missing, seen = {}, [], set()
    for row in table['rows']:
        receiver, uid = row['receiver'], row['target']
        require(receiver not in seen, 'Duplicate receiver in retained table')
        seen.add(receiver)
        if uid is None:
            require(row['error'], 'Unresolved receiver without an error')
            missing.append(row)
        else:
            require(not row['error'], 'Receiver has both a target and an error')
            by_target.setdefault(str(uid), []).append(receiver)
    expected = {str(k): v for k, v in groups.items()}
    require(len(expected) == len(groups) and by_target == expected and missing == errors,
            'Different original receiver groups or errors')


def check_inheritance(call, site, binding, table, selected):
    """Keep the declaration chosen by class lookup separate from receiver overrides."""
    actual = call.get('inherited')
    claimed = site.get('inherited')
    if actual is None:
        require(claimed is None, 'Unexpected inherited resolution')
        return
    dispatch = binding['dispatch']
    require(actual['selected'] and binding['opcode'] == 182 and not site['member']['interface']
            and not table['interface'] and not binding['diagnostic'] and not table['diagnostic']
            and actual['owner'] == dispatch['resolved_owner'] != dispatch['symbolic_owner']
            and actual['method'] == binding['resolved_method'] == table['resolved_method']
            and claimed == dict(symbolic_owner=dispatch['symbolic_owner'], resolved_owner=actual['owner'],
                                resolved_index=dispatch['resolved_index'], resolved_method=actual['method']),
            'Inherited declaration differs from original lookup')
    method = selected.get(str(actual['method']))
    require(method and method['class_id'] == actual['owner'] and method['code_sha256'] == actual['Code_SHA256']
            and method['name'] == site['member']['name']
            and method['descriptor'] == site['member']['descriptor'] == binding['descriptor'],
            'Missing or mismatched inherited Code')


def plan(sources, previous, current, request, methods, qualified, provided):
    """Bind an ordinary instance batch with no new receiver tables or substituted calls."""
    roots = {r['UID']: r for r in request['original_method_roots']}
    selected = current['selected_methods']
    require(request['verified'] and not request['execution_inferred'] and not request['deferred_UIDs']
            and not request['dispatch_rows_pruned'] and not previous['dispatch_rows_pruned']
            and not current['dispatch_rows_pruned'] and roots
            and len(roots) == len(request['original_method_roots']) == len(methods)
            and roots.keys() == {m['UID'] for m in methods}
            and set(map(str, roots)) == selected.keys() - previous['selected_methods'].keys(),
            'Unexpected original method batch')
    for method in methods:
        root = roots[method['UID']]
        require(method['name'] == root['name'] not in ('<init>', '<clinit>')
                and method['descriptor'] == root['descriptor'] and method['Class'] == root['ClassID']
                and method['Class_SHA256'] == root['origin']['sha256']
                and method['Code_SHA256'] == root['Code_SHA256'] and not root['access'] & 0x508,
                'Ordinary instance Code required')
    declarations = {}
    edges = request['calls']
    for edge in edges:
        if edge['kind'] != 'native':
            require(edge['kind'] in CALLS.KINDS or
                    (edge['kind'] == 'inherited-or-special-resolution' and edge['opcode'] == 182),
                    'Unsupported invocation in retained batch')
            continue
        uid = edge['target']
        cls = sources.classes[edge['defining_class']]
        require(cls['method_ids'].count(uid) == 1, 'Ambiguous native target')
        decl, _, _ = BATCH._method(sources, cls, cls['method_ids'].index(uid), selected)
        require(declarations.setdefault(uid, decl) == decl, 'Conflicting native declarations')
    direct = native_calls(methods, edges, declarations, provided)
    calls = CALLS.qualify(methods, current, edges, sources=sources)
    require(calls == qualified and len(calls) + len(direct) == len(edges), 'Incomplete qualified calls')
    sites, tables, grouped = {}, {}, {}
    for row in request['dispatch_sources']:
        key = row['caller'], row['PC']
        group = grouped.setdefault(key, {})
        require(row['UID'] not in group, 'Duplicate receiver group')
        group[row['UID']] = row['receivers']
    positions = {(r['caller'], r['PC']): r for r in calls}
    members = {(e['caller'], e['PC']): e['member'] for e in edges}
    for site in request['virtual_sites'] + request['verified_interface_calls']:
        pos = site['caller'], site['PC']
        call = positions.pop(pos, None)
        name, key = site['site'], str(site['table'])
        row = current['selected_dispatch_sites'][name]
        old = previous['selected_dispatch_sites'].get(name)
        table = current['selected_dispatch_tables'][key]
        require(call and members[pos] == site['member']
                and (call['label'], call['table']) == (name, site['table'])
                and row['table'] == site['table'] and site['table_selected']
                and table == previous['selected_dispatch_tables'][key]
                and site['site_selected'] == (old is not None), 'Unexpected dispatch site or table')
        if old is not None:
            require(dict(row, caller_methods=old['caller_methods']) == old
                    and set(old['caller_methods']) <= set(row['caller_methods']), 'Existing adapter changed')
        check_inheritance(call, site, row, table, selected)
        groups = site['groups'] if site['member']['interface'] else grouped.pop(pos, None)
        require(groups is not None, 'Missing dispatch targets')
        check_receivers(table, groups, site['error_rows'])
        sites[name], tables[key] = row, table
    require(not grouped and not positions and sites, 'Incomplete retained receiver evidence')
    return dict(ordinary=sorted(roots), sites=sites, tables=tables, native_declarations=declarations,
                calls=sorted(calls + direct, key=lambda r: (r['caller'], r['PC'])), execution_inferred=False)


def verify(image, symbols, materialized, directory, previous_directory, selected, diagnostics, batch):
    """Verify the exact caller intervals, entry points, receiver rows and remaining stop records."""
    calls = CALLS.verify(image, symbols, materialized, batch['calls'])
    entries = ENTRIES.DIRECTORY.verify(image, symbols, directory, batch['ordinary'], selected)
    frames = {a for a, b, _ in materialized['runtime_functions'] if a < b}
    for entry in entries:
        flags = directory['rows'][entry['index']][2]
        entry['route'] = ENTRIES.instance_entry(image, symbols, entry['UID'], flags, frames)
    targets = {str(uid) for table in batch['tables'].values()
               for uid in [table['array_target'], *(r['target'] for r in table['rows'])] if uid is not None}
    ready = {key: selected[key] for key in targets if key in selected}
    missing = targets - ready.keys()
    stubs = {}
    for match in STUBS.STUB.finditer(diagnostics):
        key = match[1].removeprefix('boom_m')
        if key in missing:
            require(key not in stubs, 'Duplicate diagnostic symbol')
            stubs[key] = dict(symbol=match[1], row=int(match[2]))
    retained = [r[0] for r in previous_directory['rows']
                if r[3] == 2 and str(r[0]) in ready and r[0] not in batch['ordinary']]
    mixed = ENTRIES.verify_mixed(image, symbols, directory, batch, ready, {}, stubs,
                                 diagnostics, retained_diagnostics=retained)
    return dict(verified=True, calls=calls, entries=entries, dispatch=mixed,
                new_ordinary_methods=batch['ordinary'], execution_inferred=False)
