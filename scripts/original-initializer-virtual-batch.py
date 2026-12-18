"""Combine observed implementations of one virtual call during Class initialization.

A provider iterator can encounter different receivers first in different runs.
Keep each diagnostic bound to its own execution. A shared call site can justify
one compilation batch, but never proves the order of calls in another process.
"""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('initializer_virtual_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


VIRTUAL = _load('original-entry-dispatch-batch')
DIAG = _load('original-entry-diagnostic-batch')
require = DIAG.require


def _location(stop):
    target, failure, route = stop['target'], stop['initial_failure'], stop['routing']
    diag = stop['diagnostic']
    require(stop['verified'] and stop['before_main'] and stop['next_is_original_Java_Code_gap']
            and not stop['direct_caller_inferred'] and not stop['full_game_ready']
            and stop['failures'] and failure == stop['failures'][0] and failure['kind'] == 0xb001,
            'Expected an original pre-Main Java stop with a recorded Class failure')
    require(route['verified'] and not route['distinct'] and not route['caller_inferred']
            and route['execution'] == stop['actual_execution']
            and route['main'] == route['first_process'] == diag['row']
            and diag['DWORDs'][:4] == [diag['row'], 1, target['ClassID'], target['UID']]
            and diag['canonical_symbol'] == f"boom_m{target['UID']}"
            and route['requests'] == [dict(target=target, rows=[diag['row']],
                                           scopes=['main', 'first_process'], kind='bytecode')],
            'The two diagnostic scopes must identify the same original method')
    locations = stop['class_failure_locations']
    cid = failure['class_id']
    location = locations.get(cid, locations.get(str(cid)))
    require(location and location['member'] and location['operation'], 'Original failure location required')
    caller, op, member = (location[k] for k in ('original', 'operation', 'member'))
    require(caller['UID'] == failure['UID'] and caller['already_selected_Code']
            and op['pc'] == failure['PC'] and op['opcode'] == 182 and not member['interface']
            and not target['already_selected_Code'] and not target['access'] & 0x50a
            and (target['name'], target['descriptor']) == (member['name'], member['descriptor']),
            'Original virtual call and concrete target must agree')
    return location


def prepare(sources, selection, stops, *, max_methods=512):
    """Validate the original invocation and merge only the independently observed requests."""
    require(stops and type(max_methods) is int and 1 <= max_methods <= 4096
            and selection['dispatch_rows_pruned'] is False, 'Observed stops and complete receiver rows required')
    anchor = next(iter(stops.values()))
    location = _location(anchor)
    caller, op, member = (location[k] for k in ('original', 'operation', 'member'))
    selected = selection['selected_methods']
    _, _, raw, body = VIRTUAL._original(sources, caller, selected)
    cp = op['operand']['Constant']
    require(raw.member(cp) == member and op in VIRTUAL.CALLS.IR.stream(body['bytes']),
            'Failure does not match the selected original instruction')
    sites = [(site, receivers) for site, _, receivers in VIRTUAL._sites(
        sources, selection, caller, raw, {member['name']}, member['owner'])
        if site['constant'] == cp and caller['UID'] in site['caller_methods']]
    require(len(sites) == 1, 'Expected one selected original virtual call')
    site, receivers = sites[0]
    require(not site['diagnostic'] and not selection['selected_dispatch_tables'][str(site['table'])]['diagnostic'],
            'Diagnostic dispatch cannot establish an original receiver')
    observations, executions, methods, calls, targets = [], [], {}, {}, {}
    for tag, stop in stops.items():
        require(_location(stop) == location and all(stop[k] == anchor[k] for k in ('actual_build', 'actual_PE'))
                and stop['actual_observation'] not in observations and stop['actual_execution'] not in executions,
                'Inconsistent program, call site or repeated execution')
        observations.append(stop['actual_observation'])
        executions.append(stop['actual_execution'])
        target = stop['target']
        uid = target['UID']
        VIRTUAL._original(sources, target, selected)
        candidates = sorted(cid for cid, value in receivers.items() if value == uid)
        require(candidates, 'Observed method absent from original receiver table')
        if uid not in targets:
            targets[uid] = dict(target=target, eligible_receivers=candidates, reports=[])
            part = DIAG.prepare(sources, selection, stop, max_methods=max_methods)
            require(not part['dispatch_rows_pruned'] and not part['execution_inferred']
                    and not part['deferred_UIDs'] and not part['required_interface_tables']
                    and not part['pending_interface_targets'], 'Separate interface or dependency work required')
            for method in part['original_method_roots']:
                require(methods.setdefault(method['UID'], method) == method, 'Conflicting method identity')
            for edge in part['calls']:
                require(calls.setdefault((edge['caller'], edge['PC']), edge) == edge, 'Conflicting call edges')
            require(len(methods) <= max_methods, 'Combined batch exceeds the method budget')
        require(targets[uid]['target'] == target, 'Conflicting original receiver implementation')
        targets[uid]['reports'].append(tag)
    plan = dict(verified=True, source_only=True, actual_build=anchor['actual_build'], actual_PE=anchor['actual_PE'],
                entry=anchor['actual_observation'], original_method_roots=list(methods.values()),
                calls=list(calls.values()), deferred_UIDs=[], site=site, original_call=location,
                observed_targets=list(targets.values()), executions=executions, observations=observations,
                compiled=False, linked=False, executed=False, execution_inferred=False, dispatch_rows_pruned=False,
                actual_graph_installed=False, full_game_ready=False)
    plan['compiler_requests'] = DIAG.REPLAY.requests(anchor, plan)
    return plan
