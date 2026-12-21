"""Bind package-private field readers to their original virtual calls and linked loads."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'virtual_getter', Path(__file__).with_name('original-int-getter-linked.py'))
GETTER = importlib.util.module_from_spec(spec)
spec.loader.exec_module(GETTER)
require = GETTER.require


def project(sources, selection, readers, calls, layouts, maps):
    """Match declaring receivers in one scan of each installed table, including shared sites."""
    require(readers and selection['dispatch_rows_pruned'] is False, 'Expected an unpruned reader batch')
    by_uid = {m['UID']: m for m in readers}
    require(len(by_uid) == len(readers), 'Duplicate reader method')
    by_table, positions = {}, set()
    for call in calls:
        position = call['caller'], call['PC']
        require(position not in positions, 'Duplicate invocation position')
        positions.add(position)
        if call['kind'] != 'virtual-dispatch':
            continue
        site = selection['selected_dispatch_sites'][call['label']]
        by_table.setdefault(str(site['table']), []).append((call, site))
    plans = {}
    for key, parents in by_table.items():
        table = selection['selected_dispatch_tables'][key]
        seen = set()
        for row in table['rows']:
            cid, uid = row['receiver'], row['target']
            require(type(cid) is int and cid >= 0 and cid not in seen
                    and (uid is None) == bool(row['error']), 'Invalid or duplicate virtual receiver')
            seen.add(cid)
            if uid not in by_uid or by_uid[uid]['Class'] != cid:
                continue
            method = by_uid[uid]
            raw = sources.raw(sources.classes[cid])
            for call, site in parents:
                plan = GETTER.project_package_virtual(method, raw, layouts[cid], maps, sources=sources,
                                                      call=call, site=site, table=table)
                require(plans.setdefault(uid, plan) == plan, 'Inconsistent reader across virtual calls')
    require(plans.keys() == by_uid.keys(), 'Missing declaring receiver for a field reader')
    return [dict(UID=uid, plan=plans[uid]) for uid in by_uid]


def verify(image, symbols, materialized, assembly, sources, readers, plans):
    """Check the actual getter for every reader, preserving all packed layout rows."""
    require(readers and len(readers) == len(plans) == len({m['UID'] for m in readers}),
            'Expected exactly one plan per reader')
    results = []
    for method, entry in zip(readers, plans, strict=True):
        uid, plan = method['UID'], entry['plan']
        require(uid == entry['UID'] == plan['site']['caller'] and plan['owner'] == method['Class']
                and plan['code'] == method['Code_SHA256'] and not method['access'] & 7,
                'Reader does not match its projected plan')
        result = GETTER.verify(image, symbols, materialized, method, assembly, plan, sources=sources)
        require(result['UID'] == uid and result['verified'] and not result['execution_inferred']
                and result['call']['call_RVA'] < result['load_RVA'] < result['return_RVA'],
                'Invalid linked reader sequence')
        results.append(result)
    require(len({r['call']['call_RVA'] for r in results}) == len(readers), 'Aliased linked reader call')
    return results
