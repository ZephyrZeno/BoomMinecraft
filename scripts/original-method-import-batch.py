"""Choose original methods whose paired objects have a complete import closure.

All input reports refer to the same parent image. A diagnostic symbol can
be replaced by a real method in this batch, but cannot satisfy an external
reference by itself. Class initialization and final linkage are separate
checks. The input collector is responsible for hashing both objects in each
pair and establishing the available symbol inventory against the parent.
"""
from collections import deque
import re


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _index(reports):
    units, symbols, states, retired = {}, {}, {}, set()
    parent = reports[0]['actual_build'], reports[0]['actual_PE']
    for report in reports:
        require(report['verified'] and report['complete_COFF_equal'] and not report['linked']
                and not report['executed'] and not report['actual_graph_installed']
                and (report['actual_build'], report['actual_PE']) == parent,
                'Independent unlinked pairs against one parent required')
        provided, imports = set(), set()
        for unit in report['units']:
            uid = unit['UID']
            require(type(uid) is int and uid >= 0 and unit['complete_COFF_equal'],
                    'Invalid method identity or object comparison')
            export = f'boom_m{uid}'
            names = {export, export + '_body'}
            require(set(unit['exports']) == names and len(unit['exports']) == 2
                    and not provided.intersection(names), 'Only unique original Code pairs are eligible')
            require(unit['assembly']['digest'] == unit['canonical_assembly']['digest'],
                    'Independent assembly sources differ')
            first = units.setdefault(uid, unit)
            require(first['assembly']['digest'] == unit['assembly']['digest']
                    and set(first['imports']) == set(unit['imports']), 'Conflicting duplicate method')
            for name in names:
                symbols[name] = uid
            provided.update(names)
            imports.update(unit['imports'])
        status = {}
        for category in ('available_imports', 'diagnostic_imports', 'absent_imports'):
            for name in report[category]:
                require(name not in status and states.setdefault(name, category) == category,
                        'Inconsistent external symbol inventory')
                status[name] = category
        require(status.keys() == imports - provided, 'Incomplete external symbol inventory')
        replacements = set(report['diagnostic_replacements_required'])
        require(replacements <= provided, 'Cannot retire an unrelated diagnostic')
        retired.update(replacements)
    for name in symbols.keys() & states.keys():
        require(states[name] != 'available_imports' and
                (states[name] == 'diagnostic_imports') == (name in retired),
                'A method collides with an existing implementation or unverified diagnostic')
    return units, symbols, states, retired


def _closure(start, edges):
    pending = deque(start)
    found = {}
    while pending:
        uid = pending.popleft()
        if uid not in found:
            found[uid] = None
            pending.extend(edges[uid])
    return list(found)


def plan(reports, requests, roots, selected_classes):
    """Keep complete recursive groups and explain which imports prevent other roots."""
    require(reports and roots and len(roots) == len(set(roots)), 'Distinct ordered roots required')
    units, symbols, states, retired = _index(reports)
    methods = {row['UID']: row for row in requests}
    require(len(requests) == len(methods) and methods.keys() == units.keys()
            and set(roots) <= units.keys(), 'One original request for each paired object required')
    edges, blocked = {}, {}
    for uid, unit in units.items():
        row = methods[uid]
        require(not row['already_selected_Code'] and row['Code_length'] > 0
                and row['Code_SHA256'] and row['origin']['sha256'], 'Unselected original Code required')
        reasons = []
        if row['ClassID'] not in selected_classes:
            reasons.append(dict(kind='class_state', class_id=row['ClassID']))
        if row['name'] == '<clinit>':
            reasons.append(dict(kind='class_initializer'))
        targets = set()
        for name in sorted(unit['imports']):
            if name in symbols:
                targets.add(symbols[name])
            elif states[name] != 'available_imports':
                reasons.append(dict(kind=states[name], symbol=name))
        edges[uid] = sorted(targets)
        if reasons:
            blocked[uid] = reasons
    eligible, deferred = [], []
    for uid in roots:
        failures = [dict(UID=ref, reasons=blocked[ref]) for ref in _closure([uid], edges) if ref in blocked]
        if failures:
            deferred.append(dict(UID=uid, blockers=failures))
        else:
            eligible.append(uid)
    selected = _closure(eligible, edges)
    supplied = {name for uid in selected for name in units[uid]['exports']}
    external = {name for uid in selected for name in units[uid]['imports']} - supplied
    require(all(states[name] == 'available_imports' for name in external), 'Open import in selected group')
    follow_up = sorted({int(reason['symbol'][6:]) for item in deferred for failure in item['blockers']
                        for reason in failure['reasons'] if re.fullmatch(r'boom_m[0-9]+', reason.get('symbol', ''))})
    return dict(verified=True, actual_build=reports[0]['actual_build'], actual_PE=reports[0]['actual_PE'],
                eligible_roots=eligible, deferred_roots=deferred, dependency_UIDs=follow_up,
                original_method_roots=[methods[uid] for uid in selected], units=[units[uid] for uid in selected],
                diagnostic_replacements_required=sorted(retired & supplied), available_imports=sorted(external),
                actual_graph_installed=False, linked=False, executed=False, full_game_ready=False)
