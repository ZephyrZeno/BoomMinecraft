"""Collect original implementations at a verified invokeinterface stop.

Keep the complete receiver table, including failures and inherited
implementations. Candidate methods are compilation requests only. The
runtime must continue to dispatch on the actual receiver.
"""
import importlib.util
from pathlib import Path


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('interface_entry_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


V = _load('original-entry-dispatch-batch')
D = _load('original-dispatch-data-source')
require = V.require


def _cache(sources):
    contract = sources.summary['dispatch']
    D.A.checked(contract['index'])
    return D.D.Dispatch(contract, D.B.Sources())


def discover(sources, selection, stop):
    """Check the exact caller and cache before enumerating distinct Code bodies."""
    require(stop.get('verified') is True and stop.get('next_is_original_Java_Code_gap') is True
            and selection['dispatch_rows_pruned'] is False, 'Unpruned original stop required')
    selected = selection['selected_methods']
    target, context = stop['target'], stop['original_Context']
    uid = target['UID']
    require(type(uid) is int and uid >= 0 and stop['diagnostic']['canonical_symbol'] == f'boom_m{uid}'
            and not target['already_selected_Code'], 'Unexpected interface diagnostic')
    caller = stop['caller']['original']
    host, _, raw, body = V._original(sources, caller, selected)
    require(caller['UID'] == context['UID'] and caller['already_selected_Code'], 'Wrong original caller')
    op = next((row for row in V.CALLS.IR.stream(body['bytes']) if row['pc'] == context['PC']), None)
    require(op and op == stop['caller']['operation'] and op['opcode'] == 185, 'Expected invokeinterface')
    cp = op['operand']['Interface']['constant']
    member = raw.member(cp)
    signature = member['name'], member['descriptor']
    require(member == stop['caller']['member'] and member['interface']
            and signature == (target['name'], target['descriptor']), 'Interface signature differs')
    label = f"boom_batch_call_{host['id']}_{cp}_185"
    cache = _cache(sources)
    site = selection['selected_dispatch_sites'][label]
    require(site == cache.site(label) and site['label'] == label and site['caller_class'] == host['id']
            and site['class_sha256'] == host['origin']['sha256'] and site['opcode'] == 185
            and site['constant'] == cp and site['caller_methods'].count(caller['UID']) == 1
            and site['descriptor'] == signature[1] and site['diagnostic'] is None, 'Interface site differs')
    owner = sources.lookup(host['origin']['loader'], member['owner'])
    dispatch = site['dispatch']
    require(owner and owner['id'] == dispatch['symbolic_owner'] and owner['access'] & 0x200
            and dispatch['interface'], 'Wrong interface owner')
    table = selection['selected_dispatch_tables'][str(site['table'])]
    require(table == cache.table(site['table']) and table['id'] == site['table'] and table['interface']
            and table['resolved_method'] == site['resolved_method'] and table['diagnostic'] is None
            and table['array_target'] is None, 'Incomplete or unexpected interface table')
    receivers = V._receivers(table)
    grouped = {}
    for cid, method in receivers.items():
        if method is not None:
            grouped.setdefault(method, []).append(cid)
    require(uid in grouped, 'Observed method is absent from the interface table')
    owners = {}
    for cls in sources.classes:
        for slot, method in enumerate(cls['method_ids']):
            if method in grouped:
                require(method not in owners, 'Ambiguous implementation identity')
                owners[method] = cls, slot
    require(owners.keys() == grouped.keys(), 'Missing original implementation')
    roots, evidence = [], []
    for method in [uid, *(mid for mid in grouped if mid != uid)]:
        cls, slot = owners[method]
        item, _, code = V.CALLS._method(sources, cls, slot, selected)
        require((item['name'], item['descriptor']) == signature and item['access'] & 1
                and not item['access'] & 0x40a, 'Expected public instance implementation')
        if method == uid:
            require(item == target and code is not None, 'Wrong observed implementation')
        status = 'request'
        if item['already_selected_Code']:
            status = 'selected'
        elif code is None:
            status = 'native'
        else:
            roots.append(dict(item, loader=item['origin']['loader'], owner=item['Class']))
        evidence.append(dict(site=label, table=site['table'], UID=method,
                             receivers=grouped[method], status=status))
    return dict(verified=True, original_method_roots=roots, dispatch_sources=evidence,
                error_rows=[r for r in table['rows'] if r['target'] is None],
                source_only=True, compiled=False, linked=False, executed=False, full_game_ready=False)
