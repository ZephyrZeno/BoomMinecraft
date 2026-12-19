"""Locate a linked virtual call inside an original class initialization failure."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('initializer_peers', Path(__file__).with_name('original-interface-companions.py'))
PEERS = module_from_spec(spec)
spec.loader.exec_module(PEERS)
require = PEERS.require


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
    location = stop['class_failure_locations'][str(failure['class_id'])]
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
