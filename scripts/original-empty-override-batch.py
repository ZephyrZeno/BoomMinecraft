"""Select original void methods with a single return in live invokevirtual tables.

Every selected body is compiled as a regular Java method. A receiver using
another implementation keeps its original table entry, including diagnostics.
"""
from collections import defaultdict
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('empty_override_' + name, Path(__file__).with_name('original-' + name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('entry-call-batch')
READERS = _load('int-getter-batch')
require = CALLS.require


def _sites(selection):
    """Index pending targets by their actual table rows, including inherited implementations."""
    pending = set(selection['unprovided_diagnostic_symbols'])
    tables = selection['selected_dispatch_tables']
    labels = defaultdict(list)
    for label, site in selection['selected_dispatch_sites'].items():
        if site['opcode'] != 182 or site['diagnostic'] is not None or not site['descriptor'].endswith(')V'):
            continue
        key = str(site['table'])
        table = tables[key]
        require(label == site['label'] == f"boom_batch_call_{site['caller_class']}_{site['constant']}_182"
                and not site['dispatch']['interface'] and site['caller_methods']
                and table['id'] == site['table'] and table['resolved_method'] == site['resolved_method']
                and not table['interface'] and table['diagnostic'] is None,
                'Inconsistent virtual invocation table')
        labels[key].append(label)

    result = defaultdict(list)
    for key, sites in labels.items():
        seen, targets = set(), defaultdict(list)
        for row in tables[key]['rows']:
            receiver, uid = row['receiver'], row['target']
            require(type(receiver) is int and receiver >= 0 and receiver not in seen,
                    'Ambiguous virtual receiver')
            seen.add(receiver)
            if row['error'] or uid is None or f'boom_m{uid}' not in pending:
                continue
            require(type(uid) is int and uid >= 0 and str(uid) not in selection['selected_methods'],
                    'Invalid pending virtual target')
            targets[uid].append(receiver)
        for uid, receivers in targets.items():
            result[uid].append(dict(table=int(key), sites=sorted(sites), receivers=sorted(receivers)))
    return result


def _matches(item, code):
    return (code and code['bytes'] == b'\xb1' and not code['handlers'] and code['max_stack'] == 0
            and code['max_locals'] >= 1 and item['descriptor'].endswith(')V')
            and not item['name'].startswith('<') and not item['access'] & 0x52a)


def expand(sources, selection, stop, request, limit):
    """Preserve the observed declaration first and fill remaining slots in method ID order."""
    require(type(limit) is int and 1 <= limit <= 4096, 'Invalid method limit')
    target = stop['target']
    uid = target['UID']
    if (limit == 1 or request['direct_method_ids'] != [uid] or request['pending_interface_targets']
            or not target['origin'].get('source_id') or target['origin'].get('generated')
            or target['origin'].get('transformed')):
        return None
    witness = READERS.invocation(stop)
    if witness is None:
        return None
    position, location = witness
    op, host = location['operation'], location['original']
    if not op or op['opcode'] != 182:
        return None
    label = f"boom_batch_call_{host['ClassID']}_{op['operand']['Constant']}_182"
    sites = selection['selected_dispatch_sites']
    anchor = sites.get(label)
    if not anchor or anchor['resolved_method'] != uid:
        return None
    require(not selection['dispatch_rows_pruned'] and not request['calls']
            and not request['deferred_UIDs'] and not request['additional_virtual_ids']
            and request['compiler_requests'] == READERS.REPLAY.requests(stop, request),
            'Expected a single original method and complete dispatch')
    spec = anchor['dispatch']
    if spec['symbolic_owner'] != target['ClassID']:
        return None
    require(spec['resolved_owner'] == target['ClassID']
            and (host['UID'], op['pc']) == (position['UID'], position['PC'])
            and host['UID'] in anchor['caller_methods'] and host['origin']['sha256'] == anchor['class_sha256']
            and location['member'] == dict(owner=target['Class'], name=target['name'],
                                          descriptor=target['descriptor'], interface=False),
            'Observed virtual call differs from the original instruction')

    targets = _sites(selection)
    if not any(label in group['sites'] for group in targets.get(uid, ())):
        return None
    eligible = {}
    for state in selection['selected_classes']:
        cid = state['class_id']
        if state['diagnostic'] or cid >= len(sources.classes):
            continue
        cls = sources.classes[cid]
        if not READERS.same_source(target['origin'], cls['origin']):
            continue
        for index, method in enumerate(cls['method_ids']):
            if method in targets:
                require(cls['id'] == cid and method not in eligible, 'Ambiguous virtual method declaration')
                eligible[method] = cls, index
    if uid not in eligible:
        return None
    roots, evidence = [], []
    for method in [uid, *sorted(eligible.keys() - {uid})]:
        cls, slot = eligible[method]
        item, _, code = CALLS._method(sources, cls, slot, selection['selected_methods'])
        if method == uid:
            require(item == target and slot == spec['resolved_index'], 'Different observed method or slot')
        if not _matches(item, code):
            if method == uid:
                return None
            continue
        groups = sorted(targets[method], key=lambda g: g['table'])
        require(all(sites[name]['descriptor'] == item['descriptor'] for group in groups for name in group['sites']),
                'Virtual method descriptor mismatch')
        roots.append(dict(item, owner=item['Class'], loader=item['origin']['loader']))
        evidence.append(dict(UID=method, dispatch=groups))
        if len(roots) == limit:
            break
    if len(roots) < 2:
        return None
    result = dict(request, original_method_roots=roots, direct_method_ids=[m['UID'] for m in roots],
                  empty_overrides=evidence, observed_override=uid)
    result['compiler_requests'] = READERS.REPLAY.requests(stop, result)
    return result
