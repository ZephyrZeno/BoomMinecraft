"""Group pending JNA Pointer constructors that can reuse an installed read() table."""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'constructor_diagnostics', Path(__file__).with_name('original-entry-diagnostic-batch.py'))
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
Q = D.BATCH.Q
B, require = Q.B, Q.require
SIGNATURE = '(Lcom/sun/jna/Pointer;)V'
STRUCTURE = 'com/sun/jna/Structure'
UNION = 'com/sun/jna/Union'


def operands(item, raw, code):
    """Recognize the exact Pointer forwarding body, including both original Methodrefs."""
    if (item['name'] != '<init>' or item['descriptor'] != SIGNATURE or item['access'] & 0x52a
            or item['already_selected_Code'] or raw.parent not in (STRUCTURE, UNION)
            or not code or code['handlers']):
        return None
    data = code['bytes']
    if (len(data) != 10 or data[:3] != b'\x2a\x2b\xb7' or data[5:7] != b'\x2a\xb6'
            or data[9] != 177 or any(m['name'] == 'read' and m['descriptor'] == '()V' for m in raw.methods)):
        return None
    parent = int.from_bytes(data[3:5], 'big')
    read = int.from_bytes(data[7:9], 'big')
    if (parent == read or not all(0 < cp < len(raw.cp) and raw.cp[cp] and raw.cp[cp][0] == 10
                                  for cp in (parent, read))):
        return None
    if raw.member(parent) != dict(owner=raw.parent, name='<init>', descriptor=SIGNATURE, interface=False):
        return None
    if raw.member(read) != dict(owner=raw.name, name='read', descriptor='()V', interface=False):
        return None
    return parent, read


def members(sources, selection, pending, table):
    """Separate unsupported shapes from inconsistent pending or original method identities."""
    selected = selection['selected_methods']
    receivers = {r['receiver']: r for r in table['rows']}
    require(len(receivers) == len(table['rows']), 'Duplicate receiver in the original read table')
    found, skipped = {}, {}
    for row in pending['rows']:
        if row['descriptor'] != SIGNATURE:
            continue
        uid, cid = row['UID'], row['Class']
        require(uid not in found and uid not in skipped and row['symbol'] == f'boom_m{uid}'
                and not row['Java_implementation_supplied'] and str(uid) not in selected,
                'Stale or duplicate pending constructor')
        cls = sources.classes[cid]
        require(cls['id'] == cid and cls['method_ids'].count(uid) == 1, 'Wrong pending class or method')
        item, raw, code = B._method(sources, cls, cls['method_ids'].index(uid), selected)
        require(item['origin']['sha256'] == row['original_Class_SHA256']
                and item['Code_SHA256'] == row['original_Code_SHA256']
                and item['name'] == '<init>' and item['descriptor'] == SIGNATURE, 'Constructor identity changed')
        pair = operands(item, raw, code)
        if not pair:
            skipped[uid] = 'different-body'
            continue
        dest = receivers.get(cid)
        if not dest or dest['error'] or dest['target'] != table['resolved_method']:
            skipped[uid] = 'different-read-target'
            continue
        label = f'boom_batch_call_{cid}_{pair[1]}_182'
        if label in selection['selected_dispatch_sites']:
            skipped[uid] = 'existing-site'
            continue
        edge, _ = B._resolve(sources, selected, item, raw, dict(pc=2, opcode=183, operand=dict(Constant=pair[0])))
        if edge['kind'] != 'selected':
            skipped[uid] = 'unavailable-parent'
            continue
        found[uid] = item
    return found, skipped


def prepare(sources, selection, stop, pending, observed):
    """Retain every dispatch row. Only the first constructor was observed at startup."""
    target = stop['target']
    uid = target['UID']
    require(selection['dispatch_rows_pruned'] is False and pending['verified'] and pending['diagnostic_only']
            and stop['constructor_candidate']['from_retained_class_context']
            and stop['constructor_candidate']['pending']['UID'] == uid
            and stop['constructor_candidate']['pending'] in pending['rows'], 'Missing retained constructor evidence')
    require(observed['verified'] and observed['direct_method_ids'] == [uid]
            and not observed['dispatch_rows_pruned'] and not observed['deferred_UIDs']
            and all(stop[k] == observed[k] for k in ('actual_build', 'actual_PE'))
            and observed['entry'] == stop['actual_observation'], 'Different startup observation')
    initial = [site for site in observed['virtual_sites'] if site['caller'] == uid]
    require(len(initial) == 1 and initial[0]['table_selected'] and not initial[0]['site_selected'],
            'Expected an installed read table and one missing call site')
    tid = initial[0]['table']
    table = selection['selected_dispatch_tables'][str(tid)]
    read = selection['selected_methods'][str(table['resolved_method'])]
    cls = sources.classes[read['class_id']]
    require(table['id'] == tid and not table['interface'] and cls['name'] == STRUCTURE
            and read['source_sha256'] == cls['origin']['sha256']
            and (read['name'], read['descriptor']) == ('read', '()V'), 'Different inherited read method')
    found, skipped = members(sources, selection, pending, table)
    require(found.get(uid) == target, 'Observed constructor does not belong to the batch')
    ids = [uid, *sorted(set(found) - {uid})]
    batch = B.discover_roots(sources, selection, [found[i] for i in ids], max_methods=4096)
    roots = batch['original_method_roots']
    require([r['UID'] for r in roots] == ids and not batch['deferred_UIDs']
            and [(c['caller'], c['PC'], c['kind']) for c in batch['calls']] ==
                [(i, pc, kind) for i in ids for pc, kind in ((2, 'selected'), (6, 'inherited-or-special-resolution'))],
            'Unexpected dependency or missing constructor body')
    sites, methods = Q._dispatch_layer(sources, selection, Q.V.I._cache(sources), roots, False, True)
    require([s['caller'] for s in sites] == ids, 'Each constructor must supply one virtual call')
    evidence = []
    for site in sites:
        require(site['table_selected'] and site['table'] == tid and not site['site_selected']
                and site['PC'] == 6 and site['inherited']['resolved_owner'] == read['class_id']
                and site['inherited']['resolved_method'] == table['resolved_method'],
                'Constructor does not inherit the same read implementation')
        for ident, receivers in site.pop('groups').items():
            method, _ = methods[ident]
            require((method['name'], method['descriptor']) == ('read', '()V'), 'Incompatible read override')
            evidence.append(dict(caller=site['caller'], PC=6, site=site['site'], table=tid, UID=ident,
                                 receivers=receivers, status='selected' if method['already_selected_Code'] else 'retained'))
    require(sites[0] == initial[0], 'Observed call site changed during batch discovery')
    batch.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                 direct_method_ids=ids, observed_method_id=uid, additional_constructor_ids=ids[1:],
                 skipped_constructors=skipped, additional_virtual_ids=[], virtual_sites=sites,
                 dispatch_sources=evidence, dispatch_rows_pruned=False, actual_graph_installed=False,
                 execution_inferred=False, verified_interface_calls=[], required_interface_sites=[],
                 required_interface_tables=[], pending_interface_targets=[], link_ready=False)
    batch['compiler_requests'] = D.REPLAY.requests(stop, batch)
    return batch
