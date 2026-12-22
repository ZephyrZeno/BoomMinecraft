"""Qualify a covariant bridge forwarding one argument through an outer instance chain."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


spec = spec_from_file_location('forwarding_stack', Path(__file__).with_name('original-reference-stack-linked.py'))
STACK = module_from_spec(spec)
spec.loader.exec_module(STACK)
require = STACK.require


def _method(method, edge, fields, site):
    """Derive the receiver and argument stack before every bytecode instruction."""
    uid, cls = method['UID'], method['Class']
    member = edge['member']
    require(not method['access'] & 8 and method['max_locals'] == method['max_stack'] == 2
            and method['access'] & 1 and method['name'] not in ('<init>', '<clinit>'),
            'Expected a public instance method with two reference slots')
    rows = STACK.plan(method, [edge], fields, [])
    require([r['opcode'] for r in rows] == [42, *([180] * len(fields)), 43, 182, 176]
            and fields == [r['edge'] for r in rows if r['opcode'] == 180],
            'Unexpected receiver, argument or dispatch sequence')
    maps = method['reference_maps']
    require(len(maps) == len(rows), 'Incomplete reference maps')
    operands = []
    for row, record in zip(rows, maps, strict=True):
        require(record['pc'] == row['PC'] and record['local_slots'] == [0, 1]
                and record['operand_values'] == operands,
                'Different live references at PC ' + str(row['PC']))
        operands = list(range(len(operands) - row['pop'] + row['push']))
    require(not operands, 'Unconsumed references')
    bindings = method['bindings']
    require(len(bindings) == 1 and bindings[0]['kind'] == 'virtual_dispatch'
            and bindings[0]['caller_method'] == uid and bindings[0]['caller_class'] == cls
            and edge['target'] == bindings[0]['resolved_method']
            and all(edge[key] == bindings[0][key] for key in ('label', 'constant', 'opcode'))
            and bindings[0]['descriptor'] == member['descriptor'], 'Inconsistent virtual binding')
    require(not site['diagnostic'] and uid in site['caller_methods']
            and site['class_sha256'] == method['Class_SHA256']
            and all(site[key] == bindings[0][key] for key in
                    ('caller_class', 'label', 'constant', 'opcode', 'resolved_method', 'descriptor', 'dispatch')),
            'Dispatch site differs from the original method')
    dispatch = site['dispatch']
    require(dispatch['interface'] is False and dispatch['resolved_owner'] == edge['defining_class']
            and dispatch['receiver_constraint'] == dispatch['symbolic_owner'],
            'Different virtual receiver or resolved class')
    return rows


def plan(bridge, implementation, calls, fields, sites):
    """Bind the bridge, receiver chain and outgoing call without specializing dispatch tables."""
    require(bridge['UID'] != implementation['UID'] and bridge['Class'] == implementation['Class']
            and bridge['Class_SHA256'] == implementation['Class_SHA256']
            and bridge['name'] == implementation['name'] and bridge['access'] & 0x1040 == 0x1040
            and not implementation['access'] & 0x40, 'Different bridge and implementation')
    match = re.fullmatch(r'\((' + STACK.REF + r')\)Ljava/lang/Object;', bridge['descriptor'])
    require(match and implementation['descriptor'] != bridge['descriptor']
            and implementation['descriptor'].startswith('(' + match[1] + ')')
            and STACK.signature(implementation['descriptor']) == (1, 1), 'Wrong covariant signature')
    by_id = {e['caller']: e for e in calls}
    require(len(calls) == 2 and set(by_id) == {bridge['UID'], implementation['UID']}
            and fields and len(sites) == 2 and {e['label'] for e in calls} == set(sites),
            'Expected one call in each method and a captured receiver')
    first, last = by_id[bridge['UID']], by_id[implementation['UID']]
    require(first['target'] == implementation['UID'] and first['defining_class'] == bridge['Class']
            and sites[first['label']]['dispatch']['symbolic_owner'] == bridge['Class']
            and first['member']['name'] == implementation['name']
            and first['member']['descriptor'] == last['member']['descriptor'] == implementation['descriptor'],
            'Bridge does not forward to the declared implementation')
    receiver = first['member']['owner']
    for field in fields:
        require(field['field']['owner'] == receiver, 'Field does not belong to the previous result')
        receiver = field['field']['descriptor'][1:-1]
    require(last['member']['owner'] == receiver, 'Final receiver differs from captured object')
    return {method['UID']: _method(method, edge, chain, sites[edge['label']])
            for method, edge, chain in ((bridge, first, []), (implementation, last, fields))}


def verify(image, symbols, material, assembly, bridge, implementation, calls, fields, sites):
    plans = plan(bridge, implementation, calls, fields, sites)
    results = []
    for method in (bridge, implementation):
        uid = method['UID']
        edges = [e for e in calls if e['caller'] == uid]
        accesses = [f for f in fields if f['caller'] == uid]
        steps = STACK.STEPS.verify(image, symbols, material, method, assembly, [
            {k: r['edge'][k] for k in ('caller', 'PC', 'end_PC', 'label')}
            for r in plans[uid] if r['edge']])
        results.append(STACK.verify(image, symbols, material, method, assembly, edges, accesses, [], steps))
    return dict(verified=True, methods=results, field_maps=[f['map_id'] for f in fields],
                reference_maps=sum(map(len, plans.values())), execution_inferred=False)
