"""Plan original methods reachable through installed, unmodified invokevirtual tables.

Start at a verified declaration. Other methods in its package tree are
speculative compilation requests. Class states, selected direct dependencies
and a source-backed caller are required before requesting machine code.
"""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'dispatch_candidates', Path(__file__).with_name('original-virtual-receiver-batch.py'))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
B, require = V.V.CALLS, V.require


def _original_site(sources, selection, cache, site, caller):
    selected = selection['selected_methods']
    cls = sources.classes[site['caller_class']]
    require(cls['method_ids'].count(caller) == 1, 'Incorrect original caller')
    method, raw, body = B._method(sources, cls, cls['method_ids'].index(caller), selected)
    require(body and method['already_selected_Code'], 'Missing selected caller Code')
    call = next((op for op in B.IR.stream(body['bytes'])
                 if op['opcode'] == 182 and op['operand']['Constant'] == site['constant']), None)
    require(call, 'Expected invokevirtual in original caller')
    proof = V._site(sources, selection, cache, method, raw, call)
    require(proof['site_selected'] and proof['table_selected'] and proof['site'] == site['label'],
            'Expected original installed site and table')
    return proof


def discover(sources, selection, observed, *, max_methods=128):
    """Collect each ready declaration or override once without changing dispatch."""
    require(type(max_methods) is int and max_methods > 0, 'Positive method limit required')
    require(observed['verified'] is True and observed['source_only'] is True
            and observed['incoming_invocations'] and not observed['execution_inferred']
            and not observed['receiver_pruning'] and not observed['direct_call_substitution']
            and selection['dispatch_rows_pruned'] is False, 'Original virtual plan required')
    anchor = observed['original_method_roots'][0]
    first = anchor['UID']
    require(anchor['ClassID'] == observed['owner_id'] and type(first) is int and first >= 0,
            'Wrong observed declaration')
    package = anchor['Class'].rpartition('/')[0]
    require(package, 'Expected a named package')
    prefix = package + '/'
    loader = anchor['origin']['loader']
    selected = selection['selected_methods']
    pending = set(selection['unprovided_diagnostic_symbols'])
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    require(len(states) == len(selection['selected_classes']), 'Duplicate Class state')

    def related(cls):
        return (cls['name'].startswith(prefix) and cls['origin']['loader'] == loader
                and not cls['origin'].get('generated'))

    # Index one installed witness per possible target. A witness is validated
    # against the original cache and caller Code before it can justify a request.
    incoming = {}
    for label, site in sorted(selection['selected_dispatch_sites'].items()):
        if site['opcode'] != 182 or site['diagnostic']:
            continue
        d = site['dispatch']
        if (d['interface'] or d['symbolic_owner'] != d['resolved_owner']
                or not related(sources.classes[d['resolved_owner']])
                or sources.classes[site['caller_class']]['origin'].get('generated')):
            continue
        caller = next((u for u in site['caller_methods'] if str(u) in selected), None)
        if caller is None:
            continue
        table = selection['selected_dispatch_tables'][str(site['table'])]
        require(label == site['label'] and site['table'] == table['id'], 'Invalid installed table')
        for row in table['rows']:
            if row['target'] is not None and not row['error']:
                incoming.setdefault(row['target'], (label, caller))

    slots = {}
    for cid, digest in states.items():
        cls = sources.classes[cid]
        if not related(cls):
            continue
        for slot, uid in enumerate(cls['method_ids']):
            if uid in incoming and f'boom_m{uid}' in pending:
                require(uid not in slots and str(uid) not in selected and cls['id'] == cid
                        and cls['origin']['sha256'] == digest, 'Invalid pending method identity')
                slots[uid] = cls, slot
    require(first in slots, 'Missing original target')
    cache = V.I._cache(sources)
    roots, sites, witnesses = [], {}, []
    for uid in [first] + sorted(slots.keys() - {first}):
        if len(roots) == max_methods:
            break
        cls, slot = slots[uid]
        item, _, code = B._method(sources, cls, slot, selected)
        if (not code or code['handlers'] or item['access'] & 0x50a
                or item['name'] in ('<init>', '<clinit>')):
            require(uid != first, 'Observed method is not an ordinary virtual method')
            continue
        trial = B.discover_roots(sources, selection, [item], max_methods=1)
        if trial['deferred_UIDs'] or any(edge['kind'] != 'selected' for edge in trial['calls']):
            require(uid != first, 'Outstanding dependencies of observed method')
            continue
        if uid == first:
            require(trial['original_method_roots'][0] == anchor, 'Observed Code identity changed')
        label, caller = incoming[uid]
        if label not in sites:
            site = selection['selected_dispatch_sites'][label]
            sites[label] = _original_site(sources, selection, cache, site, caller)
        witness = sites[label]
        member = witness['member']
        require(witness['groups'].get(uid) and item['name'] == member['name']
                and item['descriptor'] == member['descriptor'], 'Invalid virtual implementation')
        roots.append(item)
        witnesses.append(dict(UID=uid, label=label, caller=caller, PC=witness['PC'],
                              table=witness['table'], receivers=witness['groups'][uid]))
    plan = B.discover_roots(sources, selection, roots)
    require(len(plan['original_method_roots']) == len(roots) and not plan['deferred_UIDs']
            and all(e['kind'] == 'selected' for e in plan['calls']), 'Open dependency in final batch')
    return dict(plan, observed_uid=first, witnesses=witnesses, receiver_pruning=False,
                direct_call_substitution=False, execution_inferred=False)
