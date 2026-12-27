"""Plan original Java methods without expanding every implementation of a retained interface."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'direct_virtual', Path(__file__).with_name('original-direct-virtual-batch.py'))
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)


def interface_calls(sources, selection, plan):
    """Validate every invokeinterface instruction, including calls needing new tables."""
    Q.require(plan['verified'] and not plan['deferred_UIDs'] and plan['dispatch_rows_pruned'] is False
              and selection['dispatch_rows_pruned'] is False, 'Incomplete original method batch')
    expected = {}
    for row in plan['calls']:
        if row['opcode'] == 185:
            key = (row['caller'], row['PC'])
            private = row.get('private_interface') is True and row['kind'] in ('original-code', 'selected')
            Q.require(key not in expected and (private or row['kind'] in ('interface-dispatch', 'object-get-class')),
                      'Ambiguous interface call')
            expected[key] = row
    cache = Q.V.I._cache(sources)
    found = []
    for caller in plan['original_method_roots']:
        cls = sources.lookup(caller['loader'], caller['owner'])
        raw = sources.raw(cls)
        method = raw.methods[cls['method_ids'].index(caller['UID'])]
        for op in Q.B.IR.stream(raw.code(method)['bytes']):
            if op['opcode'] != 185:
                continue
            edge = expected.pop((caller['UID'], op['pc']), None)
            Q.require(edge is not None and edge['constant'] == op['operand']['Interface']['constant'],
                      'Missing source invokeinterface instruction')
            # A private instance invocation and Object.getClass have no virtual table.
            resolved, _ = Q.B._resolve(sources, selection['selected_methods'], caller, raw, op)
            if resolved.get('private_interface') or edge.get('private_interface'):
                Q.require(resolved.get('private_interface') and edge == dict(resolved, caller=caller['UID']),
                          'Different private interface binding')
                continue
            if edge['kind'] == 'object-get-class':
                Q.require(edge == dict(resolved, caller=caller['UID']), 'Different Object.getClass binding')
                continue
            # Recheck the original member, receiver constraint, all caller PCs and complete
            # table against the source cache, including non-callable and exception rows.
            site = Q.J._interface_site(sources, selection, cache, caller, raw, op)
            Q.require(site['member'] == edge['member'] and site['caller'] == edge['caller']
                      and site['PC'] == edge['PC'], 'Different interface source')
            found.append(site)
    Q.require(not expected, 'Interface edge without original bytecode')
    return found


def retained_calls(sources, selection, plan):
    """Return every validated invokeinterface site, or None if a new table must be built."""
    calls = interface_calls(sources, selection, plan)
    return calls if all(site['table_selected'] for site in calls) else None


def partition(sources, selection, stop, *, max_methods=512, follow_inherited=True,
              reuse_virtual_tables=False, include_interfaces=False, reuse_interface_tables=False,
              extra_roots=(), follow_final_calls=False, follow_retained=()):
    """Prepare Code first and record separate work for new interface tables.

    A table can have more implementations than a single compilation batch.
    Keep every caller, receiver and exception row. A target ID alone does not
    establish whether the target has Java Code or requires a native provider.
    """
    plan = Q.discover(sources, selection, stop, max_methods=max_methods, follow_new_tables=True,
                      follow_inherited=follow_inherited, reuse_virtual_tables=reuse_virtual_tables,
                      include_interfaces=include_interfaces, reuse_interface_tables=reuse_interface_tables,
                      extra_roots=extra_roots, follow_final_calls=follow_final_calls,
                      follow_retained=follow_retained)
    calls = interface_calls(sources, selection, plan)
    tables = {}
    scheduled = {m['UID'] for m in plan['original_method_roots']}
    for site in calls:
        if site['table_selected']:
            continue
        Q.require(not site['site_selected'], 'Installed interface call without its table')
        tid = site['table']
        data = dict(groups=site['groups'], error_rows=site['error_rows'])
        Q.require(tables.setdefault(tid, data) == data, 'Inconsistent interface receiver inventory')
    targets = {uid for data in tables.values() for uid in data['groups']
               if uid not in scheduled and str(uid) not in selection['selected_methods']}
    return dict(plan, verified_interface_calls=calls,
                required_interface_sites=sorted({s['site'] for s in calls if not s['site_selected']}),
                required_interface_tables=sorted(tables),
                pending_interface_targets=sorted(targets), link_ready=False)


def discover(sources, selection, stop, *, max_methods=512):
    """Prefer installed interface tables. A missing site still needs its own adapter."""
    plan = Q.discover(sources, selection, stop, max_methods=max_methods, follow_new_tables=True)
    calls = retained_calls(sources, selection, plan)
    if calls is None:
        return Q.discover(sources, selection, stop, max_methods=max_methods,
                          include_interfaces=True, follow_new_tables=True)
    return dict(plan, verified_interface_calls=calls,
                required_interface_sites=sorted({site['site'] for site in calls if not site['site_selected']}))
