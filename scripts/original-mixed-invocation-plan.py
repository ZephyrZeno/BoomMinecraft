"""Check direct and dispatched calls in an original method group.

Resolve from the original class files against the *parent* selection. An
invocation can then address a new method in the same group, even when its
caller also uses previously installed virtual or interface entries.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('mixed_invocations', Path(__file__).with_name(
    'original-retained-invocations-linked.py'))
LINK = module_from_spec(_spec)
_spec.loader.exec_module(LINK)
require = LINK.require


def _local(edge, resolved, methods, imports, *, symbolic_parent=None):
    """Accept only direct edges re-resolved from the original caller and its class hierarchy."""
    target = edge['target']
    owner, slot = resolved
    final = (edge['opcode'] == 182 and 'final_receiver' in edge
             and 'direct_superclass' not in edge and 'superclass_chain' not in edge)
    parent = (edge['opcode'] == 183 and edge.get('direct_superclass') == owner['id']
              and edge['member']['owner'] == owner['name'] and 'superclass_chain' not in edge
              and 'final_receiver' not in edge)
    # _resolve walked the defining loaders and stopped at the first declaration.
    # The constant names the direct parent, the import names the declaring ancestor.
    chain = edge.get('superclass_chain')
    inherited = (edge['opcode'] == 183 and 'final_receiver' not in edge
                 and isinstance(chain, list) and len(chain) >= 2 and len(set(chain)) == len(chain)
                 and chain[0] == edge.get('direct_superclass') and chain[-1] == owner['id']
                 and symbolic_parent is not None and symbolic_parent == edge['member']['owner']
                 and symbolic_parent != owner['name'])
    require((final or parent or inherited) and not edge['member']['interface']
            and not edge['member']['name'].startswith('<') and target in methods
            and edge['defining_class'] == owner['id'] and owner['method_ids'][slot] == target,
            'Expected an original batch-local final receiver or direct superclass call')
    item = methods[target]
    label = f'boom_m{target}'
    require(item['Class'] == owner['id'] and item['declared_slot'] == slot
            and (not inherited or item['access'] & 0x52f in (1, 4))
            and item['Class_SHA256'] == owner['origin']['sha256'] and not item['access'] & 0x50a
            and (item['name'], item['descriptor']) == (edge['member']['name'], edge['member']['descriptor'])
            and label in imports, 'Different local implementation or missing direct import')
    return dict(caller=edge['caller'], PC=edge['PC'], end_PC=edge['PC'] + 3, label=label)


def _inheritance(call, site, binding, table, selected):
    # CALLS.qualify has checked the class hierarchy. For an inherited abstract
    # declaration the implementation must come from a concrete receiver row.
    inherited = call.get('inherited', {})
    if not inherited.get('abstract'):
        LINK.check_inheritance(call, site, binding, table, selected)
        return
    dispatch = binding['dispatch']
    uid = inherited['method']
    require(binding['opcode'] == 182 and not table['interface'] and not site['member']['interface']
            and not inherited['selected'] and inherited['Code_SHA256'] is None and str(uid) not in selected
            and uid == binding['resolved_method'] == table['resolved_method']
            and dispatch['symbolic_owner'] != dispatch['resolved_owner'] == inherited['owner']
            and site.get('inherited') == dict(symbolic_owner=dispatch['symbolic_owner'],
                resolved_owner=inherited['owner'], resolved_index=dispatch['resolved_index'], resolved_method=uid)
            and table['array_target'] != uid and all(r['target'] != uid for r in table['rows']),
            'Abstract declaration used as an implementation or resolved against the wrong owner')


def _tables(previous, current, request, calls):
    positions = {(c['caller'], c['PC']): c for c in calls}
    groups, sites, tables = {}, {}, {}
    members = {(e['caller'], e['PC']): e['member'] for e in request['calls']}
    for row in request['dispatch_sources']:
        key = row['caller'], row['PC']
        call = positions.get(key)
        group = groups.setdefault(key, {})
        require(call and call['label'] == row['site'] and call['table'] == row['table']
                and row['UID'] not in group, 'Unexpected or repeated receiver group')
        group[row['UID']] = row['receivers']
    for site in request['virtual_sites'] + request['verified_interface_calls']:
        pos = site['caller'], site['PC']
        call = positions.pop(pos, None)
        name, key = site['site'], str(site['table'])
        binding = current['selected_dispatch_sites'][name]
        table = current['selected_dispatch_tables'][key]
        require(call and members[pos] == site['member'] and call['label'] == name == binding['label']
                and call['table'] == site['table'] == binding['table'] == table['id']
                and binding['resolved_method'] == table['resolved_method']
                and table['interface'] is site['member']['interface']
                and binding['opcode'] == (185 if table['interface'] else 182)
                and not binding['diagnostic'] and not table['diagnostic'], 'Different dispatch binding')
        for kind, index, value in [('site', name, binding), ('table', key, table)]:
            old = previous['selected_dispatch_' + kind + 's'].get(index)
            require(site[kind + '_selected'] is (old is not None) and (old is None or old == value),
                    'Existing dispatch entry or table changed')
        _inheritance(call, site, binding, table, current['selected_methods'])
        group = site['groups'] if table['interface'] else groups.pop(pos, None)
        require(group is not None, 'Missing receiver group')
        LINK.check_receivers(table, group, site['error_rows'])
        sites[name], tables[key] = binding, table
    require(not positions and not groups and sites, 'Unaccounted dispatch call')
    for kind, used in [('sites', sites), ('tables', tables)]:
        key = 'selected_dispatch_' + kind
        old, new = previous[key], current[key]
        require(new == {**old, **used}, 'Unrelated dispatch addition or removal')
    return sites, tables


def _check_shared(sources, previous, current, request, calls, provided):
    """Replay any new virtual table that borrows stops from an installed interface."""
    if not request['virtual_sites']:
        return
    pending = set(previous.get('unprovided_diagnostic_symbols', ()))
    remaining = set(current.get('unprovided_diagnostic_symbols', ()))
    edges = {(c['caller'], c['PC']): c for c in calls}
    groups = {}
    for row in request['dispatch_sources']:
        groups.setdefault((row['caller'], row['PC']), {})[row['UID']] = row
    cache = None
    for site in request['virtual_sites']:
        pos = site['caller'], site['PC']
        rows = groups[pos]
        shared = site.get('shared_interface')
        if not shared and (site['table_selected'] or not any(
                r.get('status') == 'retained' or
                (str(uid) not in current['selected_methods'] and f'boom_m{uid}' in pending)
                for uid, r in rows.items())):
            continue
        binding = current['selected_dispatch_sites'][site['site']]
        dispatch = binding['dispatch']
        table = current['selected_dispatch_tables'][str(site['table'])]
        require(shared and not site['table_selected'] and site.get('abstract_interface_declaration')
                and edges[pos].get('inherited', {}).get('abstract') and not table['interface']
                and dispatch['receiver_constraint'] == dispatch['symbolic_owner'],
                'Expected a constrained virtual call to an inherited abstract interface method')
        if cache is None:
            virtual = LINK._load('original-direct-virtual-batch')
            cache = virtual.V.I._cache(sources)
        require(cache.table(site['table']) == table, 'Virtual receiver table differs from original dispatch')
        replay = dict(inherited=site['inherited'], table=site['table'], groups=rows)
        retained = virtual._shared_interface_targets(sources, previous, cache, replay, pending)
        require(retained and shared == replay.get('shared_interface'),
                'Changed shared interface receivers or retained targets')
        for uid, row in rows.items():
            symbol = f'boom_m{uid}'
            if row.get('status') == 'retained':
                require(uid in retained, 'Admitted receiver marked as a retained stop')
            if uid in retained and str(uid) not in current['selected_methods']:
                require(row.get('status') == 'retained' and symbol not in provided
                        and symbol in remaining,
                        'Shared interface stop lost its diagnostic')
            else:
                require(str(uid) in current['selected_methods']
                        and (str(uid) not in previous['selected_methods'] or symbol in provided),
                        'Missing implementation for a shared interface receiver')


def _direct_only(previous, current, request, methods):
    """Exclude all pending and emitted dispatch work from a direct group."""
    require(not any(request[k] for k in ('virtual_sites', 'verified_interface_calls', 'dispatch_sources',
                                         'required_interface_sites', 'required_interface_tables',
                                         'additional_virtual_ids'))
            and all(not m['bindings'] for m in methods)
            and all(e['kind'] in ('selected', 'original-code') for e in request['calls'])
            and all(previous[k] == current[k] for k in ('selected_dispatch_sites', 'selected_dispatch_tables')),
            'Unexpected dispatch or binding in direct group')


def plan(sources, previous, current, request, methods, units, provided, *, direct_only=False):
    """Produce input for the existing linked-call verifier, without inferring execution."""
    by_uid = {m['UID']: m for m in methods}
    objects = {u['UID']: u for u in units}
    roots = {r['UID']: r for r in request['original_method_roots']}
    selected = previous['selected_methods']
    require(request['verified'] and not request['execution_inferred'] and not request['deferred_UIDs']
            and not request['dispatch_rows_pruned'] and not previous['dispatch_rows_pruned']
            and not current['dispatch_rows_pruned'] and not request['pending_interface_targets']
            and roots and len(roots) == len(request['original_method_roots']) == len(methods) == len(units)
            and roots.keys() == by_uid.keys() == objects.keys()
            and set(map(str, roots)) == current['selected_methods'].keys() - selected.keys(),
            'Different or incomplete original method group')
    edges = {(e['caller'], e['PC']): e for e in request['calls']}
    require(len(edges) == len(request['calls']), 'Repeated call position')
    local = []
    for uid, method in by_uid.items():
        unit = objects[uid]
        host = sources.classes[method['Class']]
        item, raw, code = LINK.BATCH._method(sources, host, method['declared_slot'], selected)
        require(code and not item['already_selected_Code'] and item['UID'] == uid
                and item['name'] not in ('<init>', '<clinit>') and not item['access'] & 0x508
                and all(roots[uid][k] == v for k, v in item.items())
                and all(method[k] == item[k] for k in ('name', 'descriptor', 'access', 'Code_SHA256'))
                and method['Class_SHA256'] == item['origin']['sha256']
                and code['bytes'] == bytes.fromhex(method['Code_hex'])
                and unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == method['assembly_SHA256'],
                'Changed original caller, Code or object')
        ops = list(LINK.BATCH.IR.stream(code['bytes']))
        require([op['pc'] for op in ops] == method['emitted_PCs'], 'Incomplete original instruction trace')
        for op in ops:
            if not 182 <= op['opcode'] <= 186:
                continue
            edge = edges.pop((uid, op['pc']), None)
            actual, dependency = LINK.BATCH._resolve(sources, selected, item, raw, op)
            require(edge == dict(actual, caller=uid) and op['next'] in method['emitted_PCs'],
                    'Invocation differs from original resolution')
            if dependency is not None:
                require(edge['kind'] == 'original-code', 'Unexpected new direct dependency')
                local.append(_local(edge, dependency, by_uid, unit['imports'],
                                    symbolic_parent=getattr(raw, 'parent', None)))
    require(not edges, 'Extraneous call position')
    direct = LINK.selected_calls(sources, previous, methods, request['calls'], provided)
    if direct_only:
        _direct_only(previous, current, request, methods)
        dispatched, sites, tables = [], {}, {}
    else:
        dispatched = LINK.CALLS.qualify(methods, current, request['calls'], sources=sources)
        sites, tables = _tables(previous, current, request, dispatched)
        _check_shared(sources, previous, current, request, dispatched, provided)
    calls = sorted(direct + local + dispatched, key=lambda c: (c['caller'], c['PC']))
    require(len(calls) == len(request['calls']) == len({(c['caller'], c['PC']) for c in calls}),
            'Incomplete original call positions')
    for uid, unit in objects.items():
        labels = {c['label'] for c in calls if c['caller'] == uid}
        imports = {n for n in unit['imports'] if n.startswith('boom_batch_call_')
                   or (n.startswith('boom_m') and n[6:].isdigit())}
        require(labels == imports, 'Different object call imports')
    return dict(ordinary=sorted(by_uid), sites=sites, tables=tables, native_declarations={},
                calls=calls, local_calls=local, execution_inferred=False)
