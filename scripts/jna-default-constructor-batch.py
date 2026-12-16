"""Find closed chains of original JNA default and pointer constructors.

The seed comes from the class initialization report and the pending CINV slot.
Peers are speculative compiler inputs only. Calls to read or setType must keep
their complete virtual tables, including overrides on other receivers.
"""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'pointer_constructors', Path(__file__).with_name('jna-pointer-constructor-batch.py'))
POINTER = importlib.util.module_from_spec(spec)
spec.loader.exec_module(POINTER)
B, Q, require = POINTER.B, POINTER.Q, POINTER.require
DEFAULT = '()V'
SET_TYPE = '(Ljava/lang/String;)V'


def _constant(raw, index, tag):
    return 0 < index < len(raw.cp) and raw.cp[index] and raw.cp[index][0] == tag


def _inherited(raw, index, name, descriptor):
    return (_constant(raw, index, 10) and raw.member(index) == dict(
        owner=raw.name, name=name, descriptor=descriptor, interface=False)
        and not any(m['name'] == name and m['descriptor'] == descriptor for m in raw.methods))


def _union_calls(raw, data):
    """Require the original setType(field) followed by read(), in that order."""
    if (raw.parent != POINTER.UNION or data[5:7] != b'\x2a\x12' or data[8] != 182
            or data[11:13] != b'\x2a\xb6' or not _constant(raw, data[7], 8)):
        return None
    field = raw.text(raw.cp[data[7]][1])
    if not any(f['name'] == field and not f['access'] & 8 for f in raw.fields):
        return None
    setter, read = (int.from_bytes(data[i:i+2], 'big') for i in (9, 13))
    if _inherited(raw, setter, 'setType', SET_TYPE) and _inherited(raw, read, 'read', DEFAULT):
        return setter, read
    return None


def shape(raw, code, descriptor=DEFAULT):
    """Identify the parent Methodref and the inherited calls after construction."""
    if not code or code['handlers']:
        return None
    data = code['bytes']
    if descriptor == POINTER.SIGNATURE:
        if len(data) not in (6, 16) or data[:3] != b'\x2a\x2b\xb7' or data[-1] != 177:
            return None
        parent = int.from_bytes(data[3:5], 'big')
        if not _constant(raw, parent, 10) or raw.member(parent) != dict(
                owner=raw.parent, name='<init>', descriptor=descriptor, interface=False):
            return None
        if len(data) == 6:
            return parent, None
        calls = _union_calls(raw, data)
        return (parent, calls) if calls else None
    if descriptor != DEFAULT or len(data) not in (5, 9, 11) or data[:2] != b'\x2a\xb7' or data[-1] != 177:
        return None
    parent = int.from_bytes(data[2:4], 'big')
    if not _constant(raw, parent, 10) or raw.member(parent) != dict(
            owner=raw.parent, name='<init>', descriptor=DEFAULT, interface=False):
        return None
    if len(data) == 5:
        return parent, None
    if len(data) == 9:
        if data[4:6] != b'\x2a\xb6':
            return None
        name, desc = 'read', DEFAULT
    else:
        if data[4:6] != b'\x2a\x12' or not _constant(raw, data[6], 8) or data[7] != 182:
            return None
        name, desc = 'setType', SET_TYPE
    index = int.from_bytes(data[-3:-1], 'big')
    if not _inherited(raw, index, name, desc):
        return None
    return parent, index


def closed_order(seed, parents, selected, limit):
    """Admit whole paths ending at an existing implementation, never isolated children."""
    require(type(limit) is int and 0 < limit <= 4096 and seed in parents, 'Invalid seed or batch limit')
    require(not parents.keys() & selected, 'Selected constructor in pending batch')
    order, included = [], set()
    for start in [seed, *sorted(parents.keys() - {seed})]:
        chain = {}
        uid = start
        while uid in parents and uid not in included:
            require(uid not in chain, 'Cyclic constructor chain')
            chain[uid] = None
            uid = parents[uid]
        if (uid in selected or uid in included) and len(order) + len(chain) <= limit:
            order.extend(chain)
            included.update(chain)
        require(seed in included, 'Observed constructor requires the general selector')
        if len(order) == limit:
            break
    return order


def prepare(sources, selection, pending, directory, update, stop, *, limit=4096):
    """Cross-check original declarations, pending slots and the full dependency closure."""
    require(stop['verified'] and stop['constructor_pending'] and stop['next_is_original_Java_Code_gap']
            and selection['dispatch_rows_pruned'] is False and pending['verified']
            and pending['diagnostic_only'] and pending['provided_Java_methods'] == 0 and update['verified'],
            'Expected a pending constructor in an unpruned original build')
    seed = stop['target']
    uid = seed['UID']
    require(stop['failures'] and all(r['kind'] == 20 and r['PC'] == 0 and r['UID'] == uid
                                    for r in stop['failures']), 'Constructor and retained failure differ')
    selected = selection['selected_methods']
    states = {c['class_id']: c['source_sha256'] for c in selection['selected_classes']}
    descriptor = seed['descriptor']
    require(descriptor in (DEFAULT, POINTER.SIGNATURE) and len(states) == len(selection['selected_classes']),
            'Expected one original constructor family')
    pointer_id = None
    if descriptor == POINTER.SIGNATURE:
        pointer = sources.lookup(seed['origin']['loader'], 'com/sun/jna/Pointer')
        require(pointer and pointer['origin']['loader'] == seed['origin']['loader']
                and not pointer['origin'].get('generated')
                and states.get(pointer['id']) == pointer['origin']['sha256'], 'Missing original Pointer class')
        pointer_id = pointer['id']
    super_pc = 2 if pointer_id is not None else 1
    bank = {row['method']: (i, row) for i, row in enumerate(directory['records'])}
    require(len(bank) == len(directory['records']) and bank[uid][0] == stop['slot'],
            'Missing or ambiguous original constructor slot')
    available = set(update['pending_method_UIDs'])
    disabled = set(update['retained_disabled_indices'])
    items, parents, tails, skipped = {}, {}, {}, {}
    seen = set()
    for row in pending['rows']:
        cid, ident = row['Class'], row['UID']
        if cid not in states or row['descriptor'] != descriptor:
            continue
        cls = sources.classes[cid]
        if (not cls['name'].startswith('com/sun/jna/')
                or cls['origin']['loader'] != seed['origin']['loader']):
            continue
        require(ident not in seen and ident in bank and ident in available
                and row['symbol'] == f'boom_m{ident}' and not row['Java_implementation_supplied']
                and str(ident) not in selected, 'Stale pending constructor')
        seen.add(ident)
        index, record = bank[ident]
        if index in disabled:
            skipped[ident] = 'disabled-slot'
            continue
        slot = row['slot']
        require(cls['id'] == cid and type(slot) is int and 0 <= slot < len(cls['method_ids'])
                and cls['method_ids'][slot] == ident, 'Wrong constructor declaration slot')
        item, raw, code = B._method(sources, cls, slot, selected)
        require(record['owner'] == cid and record['available'] and record['target_emitted']
                and record['descriptor'] == item['descriptor'] == descriptor and item['name'] == '<init>'
                and not item['access'] & 0x508 and item['origin']['sha256'] == states[cid]
                == row['original_Class_SHA256'] == record['source_sha256']
                and item['Code_SHA256'] == row['original_Code_SHA256'] == record['code_sha256'],
                'Constructor and original directory disagree')
        if pointer_id is not None:
            require(record['slot'] == slot and record['parameters'] == [dict(type_id=pointer_id, kind=8)],
                    'Pointer slot or reflection parameter differs')
        parts = shape(raw, code, descriptor)
        if not parts:
            skipped[ident] = 'different-body'
            continue
        parent, tail = parts
        edge, _ = B._resolve(sources, selected, item, raw, dict(pc=super_pc, opcode=183, operand=dict(Constant=parent)))
        if edge['kind'] not in ('selected', 'original-code'):
            skipped[ident] = 'unsupported-parent'
            continue
        if tail is not None:
            indices = tail if isinstance(tail, tuple) else (tail,)
            labels = tuple(f'boom_batch_call_{cid}_{i}_182' for i in indices)
            if descriptor == DEFAULT and any(s in selection['selected_dispatch_sites'] for s in labels):
                skipped[ident] = 'existing-site'
                continue
            tails[ident] = labels
        items[ident], parents[ident] = item, edge['target']
    require(items.get(uid) == seed, 'Observed constructor differs from original')
    ids = closed_order(uid, parents, set(map(int, selected)), limit)
    for ident in items.keys() - set(ids):
        skipped[ident] = 'outside-closure-or-limit'
    batch = B.discover_roots(sources, selection, [items[i] for i in ids], max_methods=limit)
    roots, calls = batch['original_method_roots'], batch['calls']
    expected = {i: parents[i] for i in ids}
    direct = [edge for edge in calls if edge['opcode'] == 183]
    require([r['UID'] for r in roots] == ids and not batch['deferred_UIDs']
            and len(direct) == len(ids) and {r['caller']: r['target'] for r in direct} == expected
            and all(r['PC'] == super_pc and r['member']['name'] == '<init>'
                    and r['member']['descriptor'] == descriptor for r in direct),
            'Constructor dependency closure changed')
    virtual = [m for m in roots if m['UID'] in tails]
    sites = []
    if virtual:
        sites, _ = Q._dispatch_layer(sources, selection, Q.V.I._cache(sources), virtual, False, True)
    require([(s['caller'], s['site']) for s in sites] ==
            [(m['UID'], label) for m in virtual for label in tails[m['UID']]]
            and len(calls) == len(sites) + len(direct), 'Missing inherited call')
    for site in sites:
        inherited = site['inherited']
        target = inherited['resolved_method']
        require(site['table_selected'] and (pointer_id is not None or not site['site_selected'])
                and str(target) in selected, 'Expected retained inherited dispatch')
        if pointer_id is not None:
            owner = {8: POINTER.UNION, 12: POINTER.STRUCTURE}.get(site['PC'])
            receiver = items[site['caller']]['ClassID']
            require(sources.classes[inherited['resolved_owner']]['name'] == owner
                    and inherited['symbolic_owner'] == receiver and receiver in site['groups'].get(target, ())
                    and site['site_selected'] == (site['site'] in selection['selected_dispatch_sites']),
                    'Wrong union receiver or inherited method')
    batch.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                 observed_method_id=uid, direct_method_ids=ids, additional_constructor_ids=ids[1:],
                 direct_targets=expected, skipped_constructors=skipped, virtual_sites=sites,
                 dispatch_rows_pruned=False, actual_graph_installed=False, execution_inferred=False)
    if pointer_id is not None:
        batch['pointer_class_id'] = pointer_id
    return batch
