"""Reconstruct generated receiver rows on all sides of a newly linked Java batch.

The emitter only owns newly selected adapters. Their callers can reuse older
adapters and tables, including ones extended by named Java proxy classes.
Validate the complete path against one selection and one receiver inventory.
"""
import importlib.util
from hashlib import sha256
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'expanded_call_path', Path(__file__).with_name('original-call-path-linked.py'))
PATH = importlib.util.module_from_spec(spec)
spec.loader.exec_module(PATH)
EXPANDED = PATH.EXPANDED
require = PATH.require


def _extensions(sources, selection, tables, sites, records):
    root = sources.lookup('bootstrap', 'java/lang/Object')
    extensions, inputs = {}, {}
    for key, table in tables.items():
        routes = {name: site for name, site in sites.items() if site['table'] == table['id']}
        require(routes, 'Missing callers for receiver table')
        if table['interface']:
            owners = {site['dispatch']['resolved_owner'] for site in routes.values()}
            require(len(owners) == 1, 'Conflicting interface declarations')
            if root['id'] in owners:
                declaration = EXPANDED.object_declaration(sources, selection, root, table['resolved_method'])
                require(declaration and declaration['class_id'] == root['id'], 'Missing Object declaration')
                rows = EXPANDED.interface_object_extension(sources, root, table, routes, declaration, records)
            else:
                rows, refs = EXPANDED.interface_extension(sources, table, routes, records,
                                                          selected_methods=selection['selected_methods'])
                for ref in refs:
                    require(inputs.setdefault(ref['path'], ref) == ref, 'Generated class input changed')
        else:
            method = EXPANDED.object_declaration(sources, selection, root, table['resolved_method'])
            if not method or method['class_id'] != root['id']:
                continue
            rows = EXPANDED.extension(table, method, root['id'], records)
        if rows:
            extensions[key] = rows
    return extensions, list(inputs.values())


def project(sources, selection, incoming, outgoing, emitted, prefix, namespace):
    """Require emitted, retained and previously selected dispatch on one call path."""
    path = PATH.project(selection, incoming, outgoing)
    return _complete(sources, selection, path, emitted, prefix, namespace)


def replay(sources, selection, methods, calls, emitted, prefix, namespace):
    """Recover both sides from original bytecode before appending any generated receivers."""
    path = PATH.replay(sources, selection, methods, calls)
    return _complete(sources, selection, path, emitted, prefix, namespace)


def _generated_origin(sources, selection, namespace, stop, entry, initializer):
    require(stop['verified'] and not stop['before_main'] and stop['next_is_original_Java_Code_gap']
            and not stop['direct_caller_inferred'] and not selection['dispatch_rows_pruned'],
            'Expected an unambiguous pending dispatch in the previous image')
    witness = initializer._location(stop)
    require(witness is not None, 'Missing generated call position')
    position, location, failures = witness
    uid, pc = position['UID'], position['PC']
    require(failures and position['kind'] == 0xb001 and str(uid) not in selection['selected_methods']
            and location.get('generated', {}).get('id') == uid, 'Conflicting generated caller')
    matches = [(record, m) for record in namespace['all_normal_additions']
               for m in record['methods'] if m['id'] == uid]
    require(len(matches) == 1, 'Expected a unique generated instance caller')
    record, method = matches[0]
    require(location == entry._lambda_location(sources, record, method, pc),
            'Generated instance call differs from the original bootstrap')
    return position, location, failures, record


def verify_generated_stop(sources, selection, namespace, stop, image, symbols):
    """Find a generated caller's retained adapter and verify the old pending target in the PE."""
    entry = PATH._load('original-entry-next-batch')
    initializer = PATH._load('original-initializer-dispatch')
    instance = PATH._load('normal-lambda-instance-assembly')
    position, location, failures, record = _generated_origin(
        sources, selection, namespace, stop, entry, initializer)
    original = instance.original_dispatch(record['contract'], selection, symbols)
    site, table = original['site'], original['table']
    op, member = location['operation'], location['member']
    uid, pc, label = position['UID'], position['PC'], site['label']
    target, diag = stop['target'], stop['diagnostic']
    dest, owner = target['UID'], target['ClassID']
    require(uid not in site['caller_methods'] and site['opcode'] == op['opcode'] in (182, 185)
            and site['table'] == table['id'] and not table['diagnostic']
            and table['interface'] is member['interface'] is (op['opcode'] == 185)
            and (member['name'], member['descriptor']) == (target['name'], target['descriptor']),
            'Incompatible generated invocation')
    receivers = sorted(r['receiver'] for r in table['rows'] if r['target'] == dest and not r['error'])
    symbol, row = diag['canonical_symbol'], diag['row']
    require(receivers and len(set(receivers)) == len(receivers)
            and not target['already_selected_Code'] and not target['access'] & 0x508
            and str(dest) not in selection['selected_methods']
            and symbol == f'boom_m{dest}' and symbol in selection['unprovided_diagnostic_symbols']
            and diag['DWORDs'] == [row, 1, owner, dest, 0, 0], 'Expected a pending receiver method')
    edge = dict(caller=uid, PC=pc, end_PC=op['next'], label=label, table=table['id'], generated=True,
                constant=entry.DIAG.REPLAY.SOURCE.constant_index(op), opcode=op['opcode'],
                member=member, incoming=True, outgoing=False)
    frames = [f for f in image.frames if f[0] == symbols[f'boom_m{uid}_body']]
    invoke, = PATH.CALLS.verify(image, symbols, dict(runtime_functions=frames), [edge])
    adapter = initializer.ADAPTERS.verify_adapter(image, symbols, site)
    dispatch = initializer.ENTRIES.TABLES.verify_linked(image, symbols, {str(table['id']): table}, {label: site})
    helper = initializer.ENTRIES._pending(image, symbols, dest, owner, dict(row=row, symbol=symbol),
                                         source_row=(owner, 1))
    require(helper == symbols['boom_diagnostic_stop_context'], 'Different diagnostic helper')
    return dict(verified=True, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                position=position, matching_failures=failures, invoke=invoke, site=site, table=table,
                possible_receivers=receivers, diagnostic_row=row, pending_diagnostic=symbol,
                adapter=adapter, dispatch=dispatch, linked_new_body=False, execution_inferred=False)


def with_generated_caller(sources, selection, namespace, path, stop, binding):
    """Recover an instance method reference that reused an original call adapter.

    The generated class has its own constant pool. Preserve the adapter's original
    caller list and use the generated instruction's PC and constant for this edge.
    The linked verifier resolves both addresses again in the new image.
    """
    entry = PATH._load('original-entry-next-batch')
    initializer = PATH._load('original-initializer-dispatch')
    instance = PATH._load('normal-lambda-instance-assembly')
    position, location, failures, record = _generated_origin(
        sources, selection, namespace, stop, entry, initializer)
    require(binding['verified'] and not binding['linked_new_body'] and not binding['execution_inferred']
            and not path['linked'] and not path['execution_inferred']
            and all(binding[k] == stop[k] for k in ('actual_build', 'actual_PE')),
            'Expected an unambiguous pending dispatch in the previous image')
    invoke = binding['invoke']
    uid, pc = position['UID'], position['PC']
    require(position == binding['position'] and failures == binding['matching_failures']
            and invoke.get('generated') is True and (invoke['caller'], invoke['PC']) == (uid, pc)
            and all(r['caller'] != uid for r in path['calls']), 'Conflicting generated caller')
    op = location['operation']
    require(invoke['opcode'] == op['opcode'] and invoke['end_PC'] == op['next']
            and invoke['constant'] == entry.DIAG.REPLAY.SOURCE.constant_index(op)
            and invoke['member'] == location['member'] and invoke['call_RVA'] > 0
            and invoke['adapter_RVA'] > 0, 'Different generated invocation')
    label = invoke['label']
    original = instance.original_dispatch(record['contract'], selection, {label})
    site, table = original['site'], original['table']
    key = str(table['id'])
    require(site == binding['site'] == path['sites'].get(label) and uid not in site['caller_methods']
            and site['table'] == table['id'] and site['opcode'] == op['opcode']
            and table == binding['table'] == path['tables'].get(key)
            and not path['generated_rows'].get(key)
            and binding['dispatch'] == dict(tables=1, sites=1, rows=len(table['rows'])),
            'Changed adapter or receiver table')
    target, diag = stop['target'], stop['diagnostic']
    dest = target['UID']
    selected = selection['selected_methods'].get(str(dest))
    receivers = sorted(row['receiver'] for row in table['rows'] if row['target'] == dest and not row['error'])
    require(receivers and receivers == binding['possible_receivers'] and selected
            and not target['already_selected_Code'] and not target['access'] & 0x508
            and selected['class_id'] == target['ClassID'] and selected['source_sha256'] == target['origin']['sha256']
            and selected['code_sha256'] == target['Code_SHA256']
            and all(selected[k] == target[k] == location['member'][k] for k in ('name', 'descriptor'))
            and diag['row'] == binding['diagnostic_row'] and diag['row'] > 0
            and diag['canonical_symbol'] == binding['pending_diagnostic'] == f'boom_m{dest}'
            and diag['DWORDs'] == [diag['row'], 1, target['ClassID'], dest, 0, 0],
            'Different pending implementation or receiver group')
    edge = dict(caller=uid, PC=pc, end_PC=op['next'], label=label, table=table['id'], generated=True,
                constant=invoke['constant'], opcode=op['opcode'], incoming=True, outgoing=False)
    symbols = sorted(set(path['symbols']) | {f'boom_m{uid}_body'})
    return dict(path, calls=sorted([*path['calls'], edge], key=lambda r: (r['caller'], r['PC'])),
                symbols=symbols, inputs=[*path['inputs'], record['class_file']])


def replay_incoming(sources, selection, methods, calls, prefix, namespace):
    """A batch of direct helpers can still be called through older, expanded tables."""
    require(all(c['opcode'] in (183, 184) for c in calls), 'Expected direct helper calls')
    path = PATH.replay(sources, selection, methods, calls)
    require(path['calls'] and all(c['incoming'] and not c['outgoing'] for c in path['calls']),
            'Expected retained incoming dispatch only')
    return _expand(sources, selection, path, prefix, namespace, {})


def replay_retained(sources, selection, methods, calls, ready, prefix, namespace):
    """Recover a batch of new call adapters that reuse existing dispatch tables.

    The adapter emitter writes constraints only. Its empty table list does not
    mean there are no receivers. Derive the table set from the original calls,
    then reconstruct generated rows once per table, including shared callers.
    """
    path = PATH.replay(sources, selection, methods, calls)
    additions = ready['additions']
    sites = additions['selected_dispatch_sites']
    data = ready['dispatch_data']
    require(sites and not ready['linked'] and not ready['executed']
            and not ready['special'] and not ready['concat_data']
            and not additions.get('selected_dispatch_tables')
            and data['complete_cached_data_replay'] and data['target_machine_qualification_required']
            and not any(data[k] for k in ('tables', 'receiver_pruning', 'writable_data',
                                          'Code_emitted', 'Native_executed')),
            'Expected new adapters with retained receiver tables only')
    outgoing = [r for r in path['calls'] if r['outgoing']]
    labels = {r['label'] for r in outgoing}
    require(labels == sites.keys() == ready['procedures'].keys() == additions['selected_function_sha256'].keys()
            and sorted(labels) == sorted(data['sites'])
            and all(path['sites'][label] == site for label, site in sites.items()),
            'Retained adapter set differs from original calls')
    positions = [dict(caller=r['caller'], PC=r['PC'], end_PC=r['end_PC'], label=r['label'],
                      opcode=sites[r['label']]['opcode']) for r in outgoing]
    require(sorted(ready['positions'], key=lambda r: (r['caller'], r['PC'])) == positions,
            'Retained adapter positions differ')
    keys = {str(site['table']) for site in sites.values()}
    constraints = {PATH.TABLES.CONSTRAINT + name for name in labels}
    require(sorted(keys) == sorted(ready['retained_tables']) and sorted(constraints) == sorted(data['exports'])
            and constraints == additions['selected_dispatch_data_sha256'].keys(),
            'Retained table or constraint coverage differs')
    for label, body in ready['procedures'].items():
        name = PATH.TABLES.CONSTRAINT + label
        constraint = EXPANDED.T.D.constraint_source(sites[label])
        require(sha256(body.encode('ascii')).hexdigest() == additions['selected_function_sha256'][label]
                == selection['selected_function_sha256'][label]
                and sha256(constraint.encode('ascii')).hexdigest() == additions['selected_dispatch_data_sha256'][name]
                == selection['selected_dispatch_data_sha256'][name],
                'Changed retained adapter or receiver constraint')
    return _expand(sources, selection, path, prefix, namespace, {})


def _complete(sources, selection, path, emitted, prefix, namespace):
    require(emitted['verified'] and emitted['complete_cached_data_replay']
            and emitted['linked_receiver_check_required'] and not emitted['receiver_pruning']
            and not emitted['writable_data'] and not emitted['Code_emitted'],
            'Verified read-only dispatch fragments required')
    tables, sites = path['tables'], path['sites']
    added = set(emitted['sites'])
    new = set(emitted['tables'])
    outgoing_sites = {row['label'] for row in path['calls'] if row['outgoing']}
    require(added and len(added) == len(emitted['sites']) and added <= outgoing_sites
            and len(new) == len(emitted['tables']) == emitted['new_tables'],
            'Missing or duplicated emitted dispatch site or table')
    keys = {str(sites[label]['table']) for label in added}
    retained = {str(item['table_id']): item for item in emitted['retained_tables']}
    require(len(retained) == len(emitted['retained_tables']) and new.isdisjoint(retained)
            and keys == new | retained.keys(), 'Table ownership differs from emitted sites')
    reused = {label for label in added if str(sites[label]['table']) in retained}
    require(reused == set(emitted['retained_sites']) and len(reused) == len(emitted['retained_sites']),
            'Retained adapter grouping differs')
    result = _expand(sources, selection, path, prefix, namespace, retained)
    extensions = result['generated_rows']
    require({k: rows for k, rows in extensions.items() if k in new} == emitted['new_interface_rows'],
            'New table generated receiver rows differ')
    require(sum(len(extensions.get(k, [])) for k in keys) == emitted['generated_receiver_count'],
            'Incorrect emitted receiver count')
    return result


def _expand(sources, selection, path, prefix, namespace, retained):
    tables, sites = path['tables'], path['sites']
    require(all(table == selection['selected_dispatch_tables'][key] for key, table in tables.items()),
            'Expected original receiver table')
    records = EXPANDED.receivers(prefix, namespace)
    extensions, inputs = _extensions(sources, selection, tables, sites, records)
    symbols = set(path['symbols'])
    runtime = {}
    for key, table in tables.items():
        rows = extensions.get(key, [])
        last = max((r['receiver'] for r in table['rows']), default=-1)
        for row in rows:
            require(type(row['receiver']) is int and row['receiver'] > last
                    and type(row['target']) is int and row['target'] >= 0 and row['error'] == 0,
                    'Invalid generated receiver order or target')
            last = row['receiver']
            symbols.add('boom_m' + str(row['target']))
        runtime[key] = dict(table, rows=table['rows'] + rows)
        if key in retained:
            item = retained[key]
            require(item['original_table'] == table and item['extension_rows'] == rows
                    and EXPANDED.runtime_table(item) == runtime[key],
                    'Retained assembly disagrees with selected receivers')
    return dict(path, tables=runtime, symbols=sorted(symbols), generated_rows=extensions,
                inputs=inputs, linked=False)
