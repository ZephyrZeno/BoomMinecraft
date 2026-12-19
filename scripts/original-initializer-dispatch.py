"""Locate a linked virtual call inside an original class initialization failure."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


spec = spec_from_file_location('initializer_peers', Path(__file__).with_name('original-interface-companions.py'))
PEERS = module_from_spec(spec)
spec.loader.exec_module(PEERS)
require = PEERS.require
ENTRIES = PEERS._load('original-dispatch-entries-linked')


def locate(selection, stop, calls):
    """Correlate the deepest recorded instruction with the diagnostic and all possible receivers."""
    require(stop['verified'] and not stop['before_main'] and stop['next_is_original_Java_Code_gap']
            and not stop['direct_caller_inferred'] and not selection['dispatch_rows_pruned'],
            'Expected an observed original method gap with full dispatch data')
    failures = stop['failures']
    if not failures:
        return None
    depth = max(row['depth'] for row in failures)
    deepest = [row for row in failures if row['depth'] == depth]
    if len(deepest) != 1:
        return None
    failure, = deepest
    if failure['kind'] != 0xb001:
        return None
    # In-memory records use integer keys. JSON objects use decimal strings.
    locations = stop['class_failure_locations']
    key = failure['class_id']
    require(type(key) is int and ((key in locations) != (str(key) in locations)),
            'Missing or ambiguous class failure location')
    location = locations[key] if key in locations else locations[str(key)]
    op, method = location['operation'], location['original']
    if not op or op['opcode'] not in (182, 185):
        return None
    uid, cid, opcode = method['UID'], method['ClassID'], op['opcode']
    is_interface = opcode == 185
    cp = op['operand']['Interface']['constant'] if is_interface else op['operand']['Constant']
    label = f'boom_batch_call_{cid}_{cp}_{opcode}'
    selected = selection['selected_methods'].get(str(uid))
    require((uid, op['pc']) == (failure['UID'], failure['PC']) and selected
            and selected['class_id'] == cid and selected['source_sha256'] == method['origin']['sha256']
            and selected['code_sha256'] == method['Code_SHA256']
            and op['next'] - op['pc'] == (5 if is_interface else 3),
            'Failure record and selected original caller differ')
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
    return dict(failure=failure, site=site, invoke=call, table=selection['selected_dispatch_tables'][str(table_id)],
                possible_receivers=matching, execution_inferred=False)


def verify_linked(image, symbols, selection, stop, calls):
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

    def follow(start, prefix):
        code = ENTRIES._code(image, start, len(prefix) + 4)
        require(code.startswith(prefix), 'Wrong dispatch instruction')
        return start + len(code) + struct.unpack_from('<i', code, len(prefix))[0]

    thunk = call['adapter_RVA']
    tables = ENTRIES.TABLES
    require(follow(call['call_RVA'], b'\xe8') == symbols[label] == thunk
            and follow(thunk, b'\x4c\x8d\x05') == symbols[tables.TABLE + tid]
            and follow(thunk + 7, b'\x4c\x8d\x0d') == symbols[tables.CONSTRAINT + label]
            and follow(thunk + 14, b'\xe9') == symbols['boom_batch_virtual_invoke'],
            'Linked invoke, dispatch table or constraints changed')
    ENTRIES._code(image, symbols['boom_batch_virtual_invoke'], 1)
    checked = tables.verify_linked(image, symbols, {tid: table}, {label: site})
    stub = dict(row=row, symbol=diag['canonical_symbol'])
    helper = ENTRIES._pending(image, symbols, uid, owner, stub, source_row=(owner, 1))
    require(helper == symbols['boom_diagnostic_stop_context'], 'Different diagnostic helper')
    return dict(route, verified=True, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                dispatch=checked, pending_diagnostic=stub['symbol'], diagnostic_row=row,
                linked_new_body=False)
