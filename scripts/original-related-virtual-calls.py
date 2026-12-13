"""Expand virtual call discovery to other selected methods of the caller class.

The observed invocation anchors the symbolic owner. Only already installed
sites on that owner can contribute additional implementations. This is a
compiler request list. It never specializes or rewrites a receiver table.
"""
from pathlib import Path
import importlib.util


path = Path(__file__).with_name('original-virtual-receiver-batch.py')
spec = importlib.util.spec_from_file_location('related_virtual_calls', path)
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
C, require = V.V.CALLS, V.require


def discover(sources, selection, stop):
    """Include pending implementations at related, source-verified invokevirtual sites."""
    base = V.discover(sources, selection, stop)
    roots = {row['UID']: row for row in base['original_method_roots']}
    selected = selection['selected_methods']
    caller = stop['caller']['original']
    host = sources.lookup(caller['origin']['loader'], caller['Class'])
    anchor = base['sites'][0]
    owner = anchor['member']['owner']
    known = {(s['caller'], s['PC']) for s in base['sites']}
    cache = V.I._cache(sources)
    sites = []
    for slot, uid in enumerate(host['method_ids']):
        if str(uid) not in selected:
            continue
        method, raw, code = C._method(sources, host, slot, selected)
        require(code is not None, 'Selected caller lacks original Code')
        for op in C.IR.stream(code['bytes']):
            if op['opcode'] != 182 or (uid, op['pc']) in known:
                continue
            if raw.member(op['operand']['Constant'])['owner'] != owner:
                continue
            edge, _ = C._resolve(sources, selected, method, raw, op)
            if edge['kind'] != 'virtual-dispatch':
                continue
            site = V._site(sources, selection, cache, method, raw, op)
            require(site['site_selected'] and site['table_selected'],
                    'Related virtual call is absent from the installed selection')
            sites.append(site)

    wanted = {uid for site in sites for uid in site['groups']}
    methods = {}
    if wanted:
        for cls in sources.classes:
            for slot, uid in enumerate(cls['method_ids']):
                if uid in wanted:
                    require(uid not in methods, 'Ambiguous related implementation')
                    item, _, code = C._method(sources, cls, slot, selected)
                    methods[uid] = item, code
        require(methods.keys() == wanted, 'Missing related implementation')

    rows = []
    for site in sites:
        member = site['member']
        for uid, receivers in site.pop('groups').items():
            item, code = methods[uid]
            require(item['name'] == member['name'] and item['descriptor'] == member['descriptor']
                    and not item['access'] & 0x40a, 'Invalid related virtual implementation')
            if item['already_selected_Code']:
                status = 'selected'
            elif code is None:
                status = 'native'
            else:
                status = 'request'
                request = dict(item, loader=item['origin']['loader'], owner=item['Class'])
                require(roots.setdefault(uid, request) == request, 'Inconsistent method identity')
            rows.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'],
                             table=site['table'], UID=uid, receivers=receivers, status=status))
    return dict(base, original_method_roots=list(roots.values()),
                sites=base['sites'] + sites, dispatch_sources=base['dispatch_sources'] + rows,
                observed_batch=base, related_site_count=len(sites))
