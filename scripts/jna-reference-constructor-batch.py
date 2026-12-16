"""Collect original JNA ByReference constructors and their full virtual call graph.

A retained constructor diagnostic selects the first class. Other pending sibling
constructors are compiler inputs only. A shared dispatch table can still have
unselected implementations, including Pointer$Opaque overrides.
"""
import importlib.util
from pathlib import Path


_spec = importlib.util.spec_from_file_location(
    'reference_dispatch', Path(__file__).with_name('original-direct-virtual-batch.py'))
DISPATCH = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(DISPATCH)
CODE, require = DISPATCH.B, DISPATCH.require
PARENT = 'com/sun/jna/ptr/ByReference'
PACKAGE = PARENT.rpartition('/')[0]


def _constructor(sources, row, directory, available, disabled, states, selected):
    uid, cid, slot = row['UID'], row['Class'], row['slot']
    cls = sources.classes[cid]
    require(uid in available and uid in directory and not row['Java_implementation_supplied']
            and row['symbol'] == f'boom_m{uid}' and str(uid) not in selected and cls['id'] == cid
            and type(slot) is int and 0 <= slot < len(cls['method_ids']) and cls['method_ids'][slot] == uid,
            'Missing pending constructor or stale declaration')
    index, record = directory[uid]
    item, raw, body = CODE._method(sources, cls, slot, selected)
    require(index not in disabled and record['available'] and record['target_emitted']
            and record['owner'] == cid and item['name'] == '<init>' and not item['access'] & 0x508
            and body and raw.parent == PARENT and item['descriptor'] == row['descriptor'] == record['descriptor']
            and states[cid] == item['origin']['sha256'] == row['original_Class_SHA256'] == record['source_sha256']
            and item['Code_SHA256'] == row['original_Code_SHA256'] == record['code_sha256'],
            'ByReference constructor disagrees with the original class or reflection directory')
    return item, index


def _expand(sources, selection, seeds, limit):
    """Follow each direct method and virtual implementation once, preserving every receiver."""
    cache = DISPATCH.V.I._cache(sources)
    roots = {m['UID']: m for m in seeds}
    require(roots and len(seeds) == len(roots), 'Distinct constructor roots required')
    scanned, sites, evidence = set(), [], []
    while True:
        batch = CODE.discover_roots(sources, selection, list(roots.values()), max_methods=limit)
        require(not batch['deferred_UIDs'], 'Incomplete ByReference dependency batch')
        current = {item['UID']: item for item in batch['original_method_roots']}
        require(scanned <= current.keys() and roots.keys() <= current.keys()
                and len(current) == len(batch['original_method_roots']), 'Lost original method')
        if not scanned:
            direct = list(current)
        callers = [method for uid, method in current.items() if uid not in scanned]
        layer, bodies = DISPATCH._dispatch_layer(sources, selection, cache, callers, False, True)
        scanned.update(current)
        for site in layer:
            require('retained_object_table' not in site and not site['member']['interface'],
                    'Expected complete class dispatch')
            groups = site['groups']
            for uid, receivers in groups.items():
                item, code = bodies[uid]
                require(receivers and item['UID'] == uid and code and not item['access'] & 0x50a
                        and (item['name'], item['descriptor']) ==
                            (site['member']['name'], site['member']['descriptor']),
                        'Incompatible original receiver implementation')
                if not item['already_selected_Code'] and uid not in current:
                    require(roots.setdefault(uid, item) == item, 'Conflicting receiver method identity')
                evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'], table=site['table'],
                                     UID=uid, receivers=receivers,
                                     status='selected' if item['already_selected_Code'] else 'request'))
            sites.append(site)
        if roots.keys() <= scanned:
            break
    calls = batch['calls']
    virtual = [(r['caller'], r['PC'], r['member']) for r in calls
               if r['opcode'] == 182 and r['kind'] in ('virtual-dispatch', 'inherited-or-special-resolution')]
    seen = {(site['caller'], site['PC']): site['member'] for site in sites}
    require(len(seen) == len(sites) == len(virtual) and all(seen.get((uid, pc)) == member
            for uid, pc, member in virtual) and all(r['kind'] in ('selected', 'original-code') or
            (r['caller'], r['PC']) in seen for r in calls), 'Unresolved or ambiguous ByReference call')
    batch.update(direct_method_ids=direct, additional_virtual_ids=[uid for uid in current if uid not in direct],
                 virtual_sites=sites, dispatch_sources=evidence, dispatch_rows_pruned=False,
                 actual_graph_installed=False, execution_inferred=False)
    return batch


def prepare(sources, selection, pending, directory, update, stop, *, limit=512):
    """Check original constructors against both reflection and bytecode before grouping siblings."""
    require(type(limit) is int and 0 < limit <= 4096 and selection['dispatch_rows_pruned'] is False
            and stop['verified'] and stop['constructor_pending'] and stop['next_is_original_Java_Code_gap']
            and pending['verified'] and pending['diagnostic_only'] and pending['provided_Java_methods'] == 0
            and pending['Context_kind'] == 20 and pending['Context_PC'] == 0
            and pending['Context_UID_from_original_declaration'] and update['verified'],
            'Expected an unpruned build with pending original constructor diagnostics')
    target = stop['target']
    first = target['UID']
    require(target['name'] == '<init>' and target['descriptor'] == '()V' and stop['failures']
            and all((r['kind'], r['PC'], r['UID']) == (20, 0, first) for r in stop['failures']),
            'Retained failure must identify the default constructor')
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    records = {r['method']: (i, r) for i, r in enumerate(directory['records'])}
    rows = {r['UID']: r for r in pending['rows']}
    require(len(records) == len(directory['records']) and len(rows) == len(pending['rows']),
            'Duplicate constructor identity')
    available = set(update['pending_method_UIDs'])
    disabled = set(update['retained_disabled_indices'])
    selected = selection['selected_methods']
    seeds, slots = {}, {}
    loader = target['origin']['loader']
    base = sources.lookup(loader, PARENT)
    require(base and base['origin']['loader'] == loader and base['id'] in states
            and states[base['id']] == base['origin']['sha256'], 'Expected the installed ByReference parent')
    for uid, row in rows.items():
        if row['Class'] not in states or row['descriptor'] != '()V':
            continue
        cls = sources.classes[row['Class']]
        if (cls['origin']['loader'] != loader or cls['name'].rpartition('/')[0] != PACKAGE
                or cls['superclass'] != PARENT):
            continue
        seeds[uid], slots[uid] = _constructor(sources, row, records, available, disabled, states, selected)
    require(seeds.get(first) == target and slots[first] == stop['slot'], 'Wrong observed ByReference slot')
    seed_ids = [first, *sorted(seeds.keys() - {first})]
    batch = _expand(sources, selection, [seeds[uid] for uid in seed_ids], limit)
    for method in batch['original_method_roots']:
        uid = method['UID']
        require(method['origin']['loader'] == loader and states.get(method['ClassID']) == method['origin']['sha256'],
                'Additional class state required for the reference batch')
        if method['name'] == '<init>' and uid not in seeds:
            require(uid in rows and rows[uid]['Class'] in states, 'Dependent constructor has no pending slot')
            item, slots[uid] = _constructor(sources, rows[uid], records, available, disabled, states, selected)
            require(method == dict(item, owner=item['Class'], loader=loader), 'Different dependent constructor')
    batch.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                 observed_method_id=first, sibling_default_ids=seed_ids[1:], constructor_slots=slots)
    return batch
