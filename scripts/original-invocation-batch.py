"""Discover Java bodies across nested virtual, interface and direct calls.

Follow an observed virtual or interface invocation through the original Code.
Retain each receiver and error row, even when multiple receivers share a body.
The resulting queue schedules compiler work and leaves runtime dispatch intact.
"""
from collections import deque
import importlib.util
from pathlib import Path


path = Path(__file__).with_name('original-virtual-receiver-batch.py')
spec = importlib.util.spec_from_file_location('nested_dispatch', path)
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
C, require = V.V.CALLS, V.require


def _interface_operand(op, code, descriptor):
    operand = op['operand']['Interface']
    args = C.IR.descriptor(descriptor)['parameters']
    slots = 1 + sum(2 if arg in ('Long', 'Double') else 1 for arg in args)
    require(operand['count'] == slots and code[op['pc'] + 4] == 0,
            'Interface argument slot count or reserved byte differs')
    return operand['constant']


def _interface_site(sources, selection, cache, caller, raw, op):
    cp = op['operand']['Interface']['constant']
    member = raw.member(cp)
    label = f"boom_batch_call_{caller['ClassID']}_{cp}_185"
    site = cache.site(label)
    require(member['interface'] and site['label'] == label and site['opcode'] == 185
            and site['caller_class'] == caller['ClassID'] and site['constant'] == cp
            and site['class_sha256'] == caller['origin']['sha256']
            and site['descriptor'] == member['descriptor'] and site['diagnostic'] is None,
            'Unexpected interface invocation')
    callers = site['caller_methods']
    host = sources.lookup(caller['origin']['loader'], caller['Class'])
    require(caller['UID'] in callers and len(set(callers)) == len(callers),
            'Missing or duplicate interface caller')
    for uid in callers:
        require(host['method_ids'].count(uid) == 1, 'Interface caller belongs to another class')
        _, _, body = C._method(sources, host, host['method_ids'].index(uid),
                               selection['selected_methods'])
        matches = [ins for ins in C.IR.stream(body['bytes']) if ins['opcode'] == 185
                   and ins['operand']['Interface']['constant'] == cp] if body else []
        require(matches and (uid != caller['UID'] or op in matches),
                'Interface call missing from original Code')
        for ins in matches:
            _interface_operand(ins, body['bytes'], member['descriptor'])
    owner = sources.lookup(caller['origin']['loader'], member['owner'])
    dispatch = site['dispatch']
    require(owner and owner['access'] & 0x200 and dispatch['interface']
            and owner['id'] == dispatch['symbolic_owner'] == dispatch['resolved_owner'],
            'Direct interface declaration required')
    slot = dispatch['resolved_index']
    require(type(slot) is int and 0 <= slot < len(owner['method_ids'])
            and owner['method_ids'][slot] == site['resolved_method'], 'Interface slot differs')
    declaration = sources.raw(owner).methods[slot]
    require(declaration['name'] == member['name'] and declaration['descriptor'] == member['descriptor']
            and declaration['access'] & 1 and not declaration['access'] & 0xA,
            'Interface declaration differs')
    table = cache.table(site['table'])
    require(table['id'] == site['table'] and table['interface']
            and table['resolved_method'] == site['resolved_method'] and table['diagnostic'] is None
            and table['array_target'] is None, 'Unexpected interface table')
    prior = selection['selected_dispatch_sites'].get(label)
    retained = selection['selected_dispatch_tables'].get(str(site['table']))
    require((prior is None or (prior == site and retained is not None))
            and (retained is None or retained == table), 'Retained interface dispatch differs')
    groups = {}
    for receiver, uid in V.V._receivers(table).items():
        if uid is not None:
            groups.setdefault(uid, []).append(receiver)
    return dict(caller=caller['UID'], PC=op['pc'], site=label, table=site['table'],
                member=member, site_selected=prior is not None, table_selected=retained is not None,
                groups=groups, error_rows=[r for r in table['rows'] if r['target'] is None])


def discover(sources, selection, stop, *, max_methods):
    """Collect each unselected body once and report any work beyond the batch limit."""
    require(type(max_methods) is int and max_methods > 0, 'Positive batch size required')
    require(stop.get('verified') is True and stop.get('next_is_original_Java_Code_gap') is True
            and selection['dispatch_rows_pruned'] is False, 'Verified unpruned Java stop required')
    selected = selection['selected_methods']
    host, target = stop['caller']['original'], stop['target']
    ctx = stop['original_Context']
    _, _, outer, body = V.V._original(sources, host, selected)
    V.V._original(sources, target, selected)
    uid = target['UID']
    require(host['UID'] == ctx['UID'] and host['already_selected_Code']
            and not target['already_selected_Code'] and type(uid) is int and uid >= 0
            and stop['diagnostic']['canonical_symbol'] == f'boom_m{uid}', 'Wrong original stop')
    observed = next((op for op in C.IR.stream(body['bytes']) if op['pc'] == ctx['PC']), None)
    require(observed and observed == stop['caller']['operation'] and observed['opcode'] in (182, 185),
            'Expected exact original virtual or interface call')
    cache = V.I._cache(sources)
    owners = {}
    for cls in sources.classes:
        for index, mid in enumerate(cls['method_ids']):
            require(mid not in owners, 'Ambiguous original method identity')
            owners[mid] = (cls, index)
    pending, seen = deque(), set()
    roots, calls, sites, evidence = [], [], [], []

    def schedule(mid):
        if mid not in seen:
            seen.add(mid)
            pending.append(mid)

    def dispatch(caller, raw, op, *, first=False):
        resolve = _interface_site if op['opcode'] == 185 else V._site
        site = resolve(sources, selection, cache, caller, raw, op)
        groups = site.pop('groups')
        sites.append(site)
        member = site['member']
        if first:
            require(site['site_selected'] and member == stop['caller']['member'] and uid in groups,
                    'Unknown observed dispatch target')
            schedule(uid)
        for mid, receivers in groups.items():
            require(mid in owners, 'Missing original implementation')
            item, _, code = C._method(sources, *owners[mid], selected)
            require(item['name'] == member['name'] and item['descriptor'] == member['descriptor']
                    and not item['access'] & 0x40a and (op['opcode'] != 185 or item['access'] & 1),
                    'Invalid instance implementation')
            status = 'selected' if item['already_selected_Code'] else 'native' if code is None else 'request'
            if status == 'request':
                schedule(mid)
            evidence.append(dict(caller=caller['UID'], PC=op['pc'], site=site['site'],
                                 table=site['table'], UID=mid, receivers=receivers, status=status))

    dispatch(host, outer, observed, first=True)
    while pending and len(roots) < max_methods:
        mid = pending.popleft()
        item, raw, code = C._method(sources, *owners[mid], selected)
        require(code and not item['already_selected_Code'], 'Unexpected compiler request')
        roots.append(dict(item, loader=item['origin']['loader'], owner=item['Class']))
        for op in C.IR.stream(code['bytes']):
            if op['opcode'] not in (182, 183, 184, 185, 186):
                continue
            edge, direct = C._resolve(sources, selected, item, raw, op)
            calls.append(dict(edge, caller=mid))
            if direct is not None:
                require(owners.get(edge['target']) == direct, 'Direct method owner differs')
                schedule(edge['target'])
            elif edge['kind'] in ('interface-dispatch', 'virtual-dispatch'):
                dispatch(item, raw, op)
    return dict(verified=True, original_method_roots=roots, calls=calls, sites=sites,
                dispatch_sources=evidence, deferred_UIDs=list(pending), source_only=True,
                compiled=False, linked=False, executed=False, actual_graph_installed=False,
                full_game_ready=False)
