"""Plan original Java methods without expanding every implementation of a retained interface."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'direct_virtual', Path(__file__).with_name('original-direct-virtual-batch.py'))
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)


def retained_calls(sources, selection, plan):
    """Return every validated invokeinterface site, or None if a new table must be built."""
    Q.require(plan['verified'] and not plan['deferred_UIDs'] and plan['dispatch_rows_pruned'] is False
              and selection['dispatch_rows_pruned'] is False, 'Incomplete original method batch')
    expected = {}
    for row in plan['calls']:
        if row['opcode'] == 185:
            key = (row['caller'], row['PC'])
            Q.require(key not in expected and row['kind'] == 'interface-dispatch', 'Ambiguous interface call')
            expected[key] = row
    cache = Q.V.I._cache(sources)
    found = []
    missing_table = False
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
            # Recheck the original member, receiver constraint, all caller PCs and complete
            # table against the source cache, including non-callable and exception rows.
            site = Q.J._interface_site(sources, selection, cache, caller, raw, op)
            Q.require(site['member'] == edge['member'] and site['caller'] == edge['caller']
                      and site['PC'] == edge['PC'], 'Different interface source')
            if not site['table_selected']:
                missing_table = True
            found.append(site)
    Q.require(not expected, 'Interface edge without original bytecode')
    return None if missing_table else found


def discover(sources, selection, stop, *, max_methods=512):
    """Prefer installed interface tables. A missing site still needs its own adapter."""
    plan = Q.discover(sources, selection, stop, max_methods=max_methods, follow_new_tables=True)
    calls = retained_calls(sources, selection, plan)
    if calls is None:
        return Q.discover(sources, selection, stop, max_methods=max_methods,
                          include_interfaces=True, follow_new_tables=True)
    return dict(plan, verified_interface_calls=calls,
                required_interface_sites=sorted({site['site'] for site in calls if not site['site_selected']}))
