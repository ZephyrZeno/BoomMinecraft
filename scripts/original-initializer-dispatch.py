"""Locate a linked virtual call at an original Java stop or its class initialization failure."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('initializer_peers', Path(__file__).with_name('original-interface-companions.py'))
PEERS = module_from_spec(spec)
spec.loader.exec_module(PEERS)
require = PEERS.require
ENTRIES = PEERS._load('original-dispatch-entries-linked')
ADAPTERS = PEERS._load('original-dispatch-adapters-linked')


def _location(stop):
    failures = stop['failures']
    if not failures:
        # After class initialization the only instruction witness is the recorded context.
        context = stop.get('original_Context')
        location = stop.get('context_location')
        if not context or not location or context['kind'] != 0xb001:
            return None
        require(not stop.get('class_failure_locations') and not stop.get('class_failure_location')
                and stop.get('caller') is None and location['original']['already_selected_Code'] is True,
                'Ambiguous context or unselected caller')
        return context, location, []
    depth = max(row['depth'] for row in failures)
    deepest = [row for row in failures if row['depth'] == depth]
    if any(row['kind'] != 0xb001 for row in deepest):
        return None
    # Several initializers can propagate the same invocation. Keep all class
    # identities and only accept the shared location supplied by the decoder.
    shared = stop.get('class_failure_location')
    if len(deepest) > 1 and not shared:
        return None
    locations = stop['class_failure_locations']
    records = {}
    for row in deepest:
        key = row['class_id']
        require(type(key) is int and key not in records and ((key in locations) != (str(key) in locations)),
                'Missing, repeated or ambiguous class failure location')
        records[key] = locations[key] if key in locations else locations[str(key)]
    if len(deepest) == 1:
        return deepest[0], records[deepest[0]['class_id']], deepest
    position = {k: deepest[0][k] for k in ('kind', 'depth', 'UID', 'PC')}
    require(all(all(row[k] == value for k, value in position.items()) for row in deepest)
            and all(loc == shared for loc in records.values()),
            'Tied class failures disagree on the original instruction')
    return position, shared, deepest


def locate(selection, stop, calls):
    """Correlate the recorded instruction with the diagnostic and all possible receivers."""
    require(stop['verified'] and not stop['before_main'] and stop['next_is_original_Java_Code_gap']
            and not stop['direct_caller_inferred'] and not selection['dispatch_rows_pruned'],
            'Expected an observed original method gap with full dispatch data')
    witness = _location(stop)
    if witness is None:
        return None
    position, location, failures = witness
    failure = failures[0] if len(failures) == 1 else None
    op, method = location['operation'], location['original']
    if not op or op['opcode'] not in (182, 185):
        return None
    uid, cid, opcode = method['UID'], method['ClassID'], op['opcode']
    is_interface = opcode == 185
    cp = op['operand']['Interface']['constant'] if is_interface else op['operand']['Constant']
    label = f'boom_batch_call_{cid}_{cp}_{opcode}'
    selected = selection['selected_methods'].get(str(uid))
    require((uid, op['pc']) == (position['UID'], position['PC']) and selected
            and selected['class_id'] == cid and selected['source_sha256'] == method['origin']['sha256']
            and selected['code_sha256'] == method['Code_SHA256']
            and op['next'] - op['pc'] == (5 if is_interface else 3),
            'Recorded context and selected original caller differ')
    site = selection['selected_dispatch_sites'].get(label)
    if site is None:
        return None
    member, target = location['member'], stop['target']
    require(site['constant'] == cp and site['caller_class'] == cid and site['opcode'] == opcode
            and site['class_sha256'] == method['origin']['sha256'] and site['descriptor'] == member['descriptor']
            and member['interface'] == is_interface, 'Different original dispatch site')
    table_id = site['table']
    witness = dict(label=label, caller=uid, table=table_id)
    _, receivers = PEERS._table(selection, witness)
    target_id = target['UID']
    matching = sorted(cid for cid, dest in receivers.items() if dest == target_id)
    if not matching:
        return None
    symbol = f'boom_m{target_id}'
    require(symbol == stop['diagnostic']['canonical_symbol'] and symbol in selection['unprovided_diagnostic_symbols']
            and str(target_id) not in selection['selected_methods']
            and (member['name'], member['descriptor']) == (target['name'], target['descriptor']),
            'Dispatch does not agree with the pending method')
    found = [r for r in calls if (r['caller'], r['PC']) == (uid, op['pc'])]
    require(len(found) == 1, 'Expected one linked caller instruction')
    call, = found
    require((call['end_PC'], call['opcode'], call['label'], call['constant'], call['member']) ==
            (op['next'], opcode, label, cp, member)
            and call['call_RVA'] > 0 and call['adapter_RVA'] > 0,
            'Linked invoke differs from the failing instruction')
    return dict(failure=failure, matching_failures=failures, position=position, site=site,
                invoke=call, table=selection['selected_dispatch_tables'][str(table_id)],
                possible_receivers=matching, execution_inferred=False)


def expand_object_table(sources, selection, table, prefix, namespace):
    """Add the generated receivers of a retained Object table without changing the source selection."""
    require(not selection['dispatch_rows_pruned']
            and selection['selected_dispatch_tables'].get(str(table['id'])) == table,
            'Expected the original full receiver table')
    expanded = PEERS._load('original-dispatch-expanded-source')
    root = sources.lookup('bootstrap', 'java/lang/Object')
    uid = table['resolved_method']
    declaration = expanded.object_declaration(sources, selection, root, uid)
    require(declaration and root['method_ids'].count(uid) == 1, 'Missing Object declaration')
    receivers = expanded.receivers(prefix, namespace)
    if table['interface']:
        extra = expanded.interface_object_extension(sources, root, table, selection['selected_dispatch_sites'],
                                                    declaration, receivers)
    else:
        extra = expanded.extension(table, declaration, root['id'], receivers)
    return dict(table, rows=table['rows'] + extra)


def verify_linked(image, symbols, selection, stop, calls, *, generated_context=None):
    """Recheck a traced invoke, its complete receiver table and the pending method in one image."""
    route = locate(selection, stop, calls)
    if route is None:
        return None
    call, table, site = route['invoke'], route['table'], route['site']
    label, tid = call['label'], str(table['id'])
    target, diag = stop['target'], stop['diagnostic']
    uid, owner, row = target['UID'], target['ClassID'], diag['row']
    require(target['already_selected_Code'] is False and type(row) is int and row > 0
            and diag['DWORDs'] == [row, 1, owner, uid, 0, 0],
            'Expected the original pending Java method diagnostic')

    if generated_context is not None:
        sources, prefix, namespace = generated_context
        original_count = len(table['rows'])
        table = expand_object_table(sources, selection, table, prefix, namespace)
        receivers = [r['receiver'] for r in table['rows'] if r['error'] == 0 and r['target'] == uid]
        route = dict(route, table=table, original_row_count=original_count,
                     possible_receivers=sorted(receivers))
    adapters = ADAPTERS.verify(image, symbols, [call], {label: site})
    checked = ENTRIES.TABLES.verify_linked(image, symbols, {tid: table}, {label: site})
    stub = dict(row=row, symbol=diag['canonical_symbol'])
    helper = ENTRIES._pending(image, symbols, uid, owner, stub, source_row=(owner, 1))
    require(helper == symbols['boom_diagnostic_stop_context'], 'Different diagnostic helper')
    return dict(route, verified=True, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                dispatch=checked, adapters=adapters, pending_diagnostic=stub['symbol'], diagnostic_row=row,
                linked_new_body=False)
