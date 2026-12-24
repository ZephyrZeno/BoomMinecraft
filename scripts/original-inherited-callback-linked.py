"""Check inherited Java calls whose receiver table predates the callback batch."""
from collections import defaultdict
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('inherited_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ADAPTERS = _load('original-dispatch-adapters-linked')
DATA = _load('original-mixed-dispatch-source')
require = ADAPTERS.require


def _method(record):
    return dict(class_id=record['class_id'], name=record['name'], descriptor=record['descriptor'],
                source_sha256=record['class_sha256'], code_sha256=record['code_sha256'])


def project(request, previous, current):
    """Join compiler requests and unchanged receiver rows by original caller and PC.

    A typed lambda parameter can schedule an inherited body. It cannot remove
    overrides. Preserve explicit diagnostics for any deferred Java targets.
    """
    require(all(s['dispatch_rows_pruned'] is False for s in (request, previous, current)),
            'Full dispatch evidence required')
    compiled = {r['method_id']: _method(r) for r in request['compiler_requests']}
    require(len(compiled) == len(request['compiler_requests']), 'Duplicate compiler request')
    old_pending = set(previous['unprovided_diagnostic_symbols'])
    pending = set(current['unprovided_diagnostic_symbols'])
    groups = defaultdict(list)
    for row in request['dispatch_sources']:
        groups[row['caller'], row['PC']].append(row)
    sites, tables, positions, deferred = {}, {}, [], set()
    for call in request['virtual_sites']:
        inherited = call.get('inherited')
        if not inherited or not call['table_selected'] or inherited['resolved_method'] not in compiled:
            continue
        pos = caller, pc = call['caller'], call['PC']
        label, key = call['site'], str(call['table'])
        site = current['selected_dispatch_sites'].get(label)
        table = previous['selected_dispatch_tables'].get(key)
        target = inherited['resolved_method']
        require(site and site['label'] == label and site['opcode'] == 182 and site['diagnostic'] is None
                and site['table'] == call['table'] and site['resolved_method'] == target
                and site['descriptor'] == call['member']['descriptor'] and not site['dispatch']['interface']
                and all(site['dispatch'][k] == inherited[k]
                        for k in ('symbolic_owner', 'resolved_owner', 'resolved_index'))
                and caller in compiled and caller in site['caller_methods']
                and current['selected_methods'].get(str(caller)) == compiled[caller]
                and site['caller_class'] == compiled[caller]['class_id']
                and site['class_sha256'] == compiled[caller]['source_sha256'],
                'Different inherited callback site')
        require(table and table == current['selected_dispatch_tables'].get(key)
                and table['id'] == call['table'] and table['resolved_method'] == target
                and not call['error_rows'] and table['array_target'] is None,
                'Expected the complete retained Java receiver table')
        require(compiled[target]['class_id'] == inherited['resolved_owner']
                and all(compiled[target][k] == call['member'][k] for k in ('name', 'descriptor')),
                'Inherited declaration differs from the compiler request')
        rows = {r['receiver']: r['target'] for r in table['rows'] if not r['error']}
        require(len(rows) == len(table['rows']) and target in rows.values(),
                'Repeated or invalid receiver, or missing inherited method')
        observed, seen = {}, set()
        for group in groups.pop(pos, []):
            uid = group['UID']
            require(uid not in seen and group['site'] == label and group['table'] == table['id']
                    and group['receivers'], 'Unexpected receiver group')
            seen.add(uid)
            for receiver in group['receivers']:
                require(receiver not in observed, 'Repeated callback receiver')
                observed[receiver] = uid
            symbol = f'boom_m{uid}'
            selected = current['selected_methods'].get(str(uid))
            if group['status'] == 'retained':
                require(symbol in old_pending & pending and uid not in compiled and selected is None,
                        'Deferred override lost its diagnostic')
                deferred.add(uid)
            elif group['status'] == 'selected':
                require(selected and selected == previous['selected_methods'].get(str(uid))
                        and symbol not in pending, 'Existing override changed')
            else:
                require(group['status'] in ('request', 'direct') and uid in compiled
                        and selected == compiled[uid] and symbol not in pending,
                        'Missing or mismatched compiled receiver target')
        require(observed == rows, 'Callback receiver groups differ from the retained table')
        positions.append((caller, pc, label))
        sites[label], tables[key] = site, table
    require(positions, 'No inherited callback with a compiled target on an existing table')
    return dict(positions=positions, sites=sites, tables=tables, deferred=sorted(deferred))


def verify(image, symbols, plan, calls):
    """Use call RVAs from the independently verified original bytecode traces."""
    positions = {(uid, pc): label for uid, pc, label in plan['positions']}
    linked = [r for r in calls if (r['caller'], r['PC']) in positions]
    require(len(linked) == len(positions) == len(plan['positions'])
            and all(positions[r['caller'], r['PC']] == r['label'] for r in linked),
            'Missing or changed inherited callback instruction')
    adapters = ADAPTERS.verify(image, symbols, linked, plan['sites'])
    dispatch = DATA.verify_linked(image, symbols, plan['tables'], plan['sites'])
    return dict(verified=True, adapters=adapters, dispatch=dispatch,
                deferred=plan['deferred'], execution_inferred=False)
