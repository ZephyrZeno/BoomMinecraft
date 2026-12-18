"""Prepare the remaining original implementations of an observed retained interface call."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('retained_interface', Path(__file__).with_name('original-entry-interface-batch.py'))
INTERFACE = module_from_spec(_spec)
_spec.loader.exec_module(INTERFACE)
require = INTERFACE.require


def plan(sources, selection, stop, pe_ref, pe):
    """Join the original receiver cache with linked diagnostics, keeping the observed UID first."""
    require(stop['verified'] and pe['verified'] and stop['actual_PE'] == pe_ref
            and stop['actual_build'] == pe['actual_build'] and not stop['direct_caller_inferred'],
            'Expected a stop in the verified image')
    proof, targets = pe['retained_dispatch'], pe['retained_targets']
    stubs = pe['retained_diagnostics']
    require(proof['verified'] and proof['mode'] == 'retained-calls' and not proof['receiver_pruning']
            and targets['verified'] and not targets['execution_inferred']
            and targets['dispatch'] == pe['mixed_dispatch']
            and targets['retained_dispatch_diagnostics'] == len(stubs), 'Incomplete linked interface evidence')
    # Verify the instruction against its original Class without treating the final
    # Context as evidence that a specific runtime receiver was used.
    context = stop['context_location']
    group = INTERFACE.discover(sources, selection, dict(stop, caller=context))
    caller, op = context['original'], context['operation']
    label = f"boom_batch_call_{caller['ClassID']}_{op['operand']['Interface']['constant']}_185"
    site = selection['selected_dispatch_sites'][label]
    key = str(site['table'])
    position = [caller['UID'], op['pc'], label, site['table']]
    require(proof['positions'].count(position) == 1 and proof['sites'].get(label) == site
            and proof['tables'].get(key) == selection['selected_dispatch_tables'][key],
            'Retained site or complete receiver table differs from original Code')
    first = stop['target']['UID']
    diagnostic = stop['diagnostic']
    require(stubs.get(str(first)) == dict(row=diagnostic['row'], symbol=diagnostic['canonical_symbol']),
            'Wrong observed diagnostic')
    requests, native, rows = [], [], set()
    for entry in group['dispatch_sources']:
        uid = entry['UID']
        stub = stubs.get(str(uid))
        if entry['status'] == 'selected':
            require(stub is None, 'Selected implementation still points to a stop')
            continue
        if entry['status'] == 'native':
            native.append(uid)
        if stub is None:
            require(entry['status'] == 'native', 'Missing pending Java implementation')
            continue
        require(stub['symbol'] == f'boom_m{uid}' and type(stub['row']) is int
                and stub['row'] > 0 and stub['row'] not in rows, 'Invalid or aliased diagnostic')
        rows.add(stub['row'])
    for item in group['original_method_roots']:
        requests.append(dict(method_id=item['UID'], class_id=item['ClassID'],
                             class_sha256=item['origin']['sha256'], code_sha256=item['Code_SHA256'],
                             name=item['name'], descriptor=item['descriptor']))
    require(requests and requests[0]['method_id'] == first, 'Missing observed Java implementation')
    return dict(verified=True, position=position, requests=requests, native=native,
                targets=group['dispatch_sources'], errors=group['error_rows'], observed_method=first,
                execution_inferred=False, compiled=False, linked=False, executed=False)


def include_in_selection(plan, select):
    """Add pending Java implementations to a dependency walk and recheck their identities every pass."""
    require(plan['verified'] and not plan['execution_inferred'] and plan['requests']
            and plan['requests'][0]['method_id'] == plan['observed_method'], 'Expected original requests')
    expected = {r['method_id']: dict(class_id=r['class_id'], source_sha256=r['class_sha256'],
                                     code_sha256=r['code_sha256'], name=r['name'], descriptor=r['descriptor'])
                for r in plan['requests']}
    require(len(expected) == len(plan['requests']) and expected.keys().isdisjoint(plan['native']),
            'Duplicate or native replay target')

    def expanded(ids):
        require(plan['observed_method'] in ids, 'Observed method missing from selection')
        result = select((*ids, *(i for i in expected if i not in ids)))
        require(all(result['methods'].get(i) == row for i, row in expected.items()),
                'Selector dropped or changed a pending implementation')
        return result

    return expanded
