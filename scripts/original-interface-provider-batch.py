"""Compile related interface implementations on the same original Java class.

An incoming receiver row identifies a compiler candidate only. Keep the
installed dispatch tables intact, including all other providers and errors.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('provider_entry', Path(__file__).with_name('original-entry-diagnostic-batch.py'))
ENTRY = module_from_spec(spec)
spec.loader.exec_module(ENTRY)
CALLS = ENTRY.CODE
INTERFACE = ENTRY.BATCH.Q.J
require = ENTRY.require


def _roots(sources, selection, stop):
    selected = selection['selected_methods']
    target, ctx = stop['target'], stop['original_Context']
    location = stop['context_location']
    caller, observed = location['original'], location['operation']
    _, _, raw, code = INTERFACE.V.V._original(sources, caller, selected)
    owner, _, _, _ = INTERFACE.V.V._original(sources, target, selected)
    require(selection['dispatch_rows_pruned'] is False and caller['already_selected_Code']
            and not target['already_selected_Code'] and observed['opcode'] == 185
            and caller['UID'] == ctx['UID'] and observed['pc'] == ctx['PC']
            and observed in CALLS.IR.stream(code['bytes']), 'Expected the original invokeinterface stop')
    cache = INTERFACE.V.I._cache(sources)
    first = INTERFACE._interface_site(sources, selection, cache, caller, raw, observed)
    member = first['member']
    require(member == location['member'] and member['descriptor'] == target['descriptor']
            and member['name'] == target['name'] and target['descriptor'].startswith('()'),
            'Different observed interface member')
    slots = {uid: i for i, uid in enumerate(owner['method_ids'])}
    require(len(slots) == len(owner['method_ids']), 'Duplicate provider method identity')
    roots, positions, evidence = {}, set(), []

    def collect(call):
        position = call['caller'], call['PC']
        require(position not in positions and call['site_selected'] and call['table_selected'],
                'Missing or duplicated retained interface call')
        positions.add(position)
        receiver = owner['id']
        matches = [uid for uid, receivers in call['groups'].items() if receiver in receivers]
        require(len(matches) <= 1, 'Ambiguous receiver')
        # An inherited method may live on another class. Do not attribute
        # its body to this provider, or change how the runtime chooses it.
        if not matches or matches[0] not in slots:
            return
        uid = matches[0]
        item, _, body = CALLS._method(sources, owner, slots[uid], selected)
        signature = call['member']
        require(signature['interface'] and signature['owner'] == member['owner']
                and item['name'] == signature['name'] and item['descriptor'] == signature['descriptor']
                and item['access'] & 1 and not item['access'] & 0x40a,
                'Invalid interface implementation')
        if not body or item['already_selected_Code']:
            return
        require(roots.setdefault(uid, item) == item, 'Conflicting implementation identity')
        evidence.append(dict(caller=call['caller'], PC=call['PC'], site=call['site'],
                             table=call['table'], receiver=receiver, UID=uid))

    collect(first)
    require(list(roots.values()) == [target], 'Observed table does not select the diagnostic target')
    for host, source, op in INTERFACE._related_calls(sources, selected, caller, observed, member['owner']):
        if source.member(op['operand']['Interface']['constant'])['descriptor'] == member['descriptor']:
            collect(INTERFACE._interface_site(sources, selection, cache, host, source, op))
    return list(roots.values()), evidence


def prepare(sources, selection, stop, *, max_methods=512):
    """Walk shared direct dependencies once. Every interface call must have its full table."""
    require(type(max_methods) is int and 0 < max_methods <= 4096 and stop['verified']
            and stop['next_is_original_Java_Code_gap'], 'Expected a bounded original Java batch')
    roots, evidence = _roots(sources, selection, stop)
    plan = CALLS.discover_roots(sources, selection, roots, max_methods=max_methods)
    require(not plan['deferred_UIDs'] and all(edge['kind'] in ('original-code', 'selected', 'interface-dispatch')
            for edge in plan['calls']), 'Unresolved provider dependency or batch limit exceeded')
    ids = [m['UID'] for m in plan['original_method_roots']]
    plan.update(direct_method_ids=ids, additional_virtual_ids=[], virtual_sites=[], dispatch_sources=[],
                dispatch_rows_pruned=False, actual_graph_installed=False, execution_inferred=False)
    calls = ENTRY.BATCH.retained_calls(sources, selection, plan)
    require(calls is not None, 'Provider dependency needs a new receiver table')
    plan.update(verified_interface_calls=calls, required_interface_tables=[], pending_interface_targets=[],
                required_interface_sites=sorted({c['site'] for c in calls if not c['site_selected']}),
                link_ready=False, provider_sites=evidence, provider_method_ids=[m['UID'] for m in roots],
                actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'])
    plan['compiler_requests'] = ENTRY.REPLAY.requests(stop, plan)
    return plan
