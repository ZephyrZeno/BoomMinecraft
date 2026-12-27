"""Expand an observed array length or two-field reader into original methods from the same archive.

Only the first method was observed. Other entries are read-only candidates from
existing unpruned dispatch tables. All still need the regular compiler, import
resolution, field layout, method directory and linked image checks.
"""
from collections import defaultdict
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('dispatch_readers_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-entry-call-batch')
READERS = _load('original-int-getter-batch')
require = CALLS.require

# Constants without a pool lookup, aload_0, array loads, stack operations,
# arithmetic, conversions, comparisons and branches, getfield and arraylength.
_READ = frozenset((*range(18), 42, *range(46, 54), *range(87, 132), *range(133, 168),
                   180, 190, 198, 199))


def _reader(item, code):
    shape = READERS.GETTER.shape(item['descriptor'])
    if (not shape or item['access'] & 0x52a or item['name'].startswith('<')
            or not code or code['handlers'] or code['max_locals'] != 1):
        return False
    ops = [op['opcode'] for op in CALLS.IR.stream(code['bytes'])]
    return bool(ops and ops[-1] == shape.opcode
                and all(op in _READ or op == shape.opcode for op in ops))


def array_field(raw, code):
    """Recognize exactly aload_0, getfield, arraylength, ireturn on a declared array."""
    if not code or code['max_stack'] != 1:
        return None
    body = code['bytes']
    if len(body) != 6 or body[:2] != b'\x2a\xb4' or body[4:] != b'\xbe\xac':
        return None
    ref = raw.member(int.from_bytes(body[2:4], 'big'))
    if (ref['owner'] != raw.name or 'interface' in ref or not ref['descriptor'].startswith('[')
            or READERS.GETTER.shape('()' + ref['descriptor']) is None):
        return None
    declared = [f for f in raw.fields if (f['name'], f['descriptor']) == (ref['name'], ref['descriptor'])]
    if len(declared) != 1 or declared[0]['access'] & 0x48:
        return None
    return ref


# Keep this exact-return policy separate from the single-field getter
# recognizer. Here the installed virtual call may name a subclass.
_RETURNS = {**dict.fromkeys('ZBCSI', (172, 1)), 'J': (173, 2), 'F': (174, 1), 'D': (175, 2)}


def _return_shape(descriptor):
    if not descriptor.startswith('()'):
        return None
    shape = READERS.GETTER.shape(descriptor)
    if shape and shape.reference:
        return 176, 1
    return _RETURNS.get(descriptor[2:])


def _field_path(sources, states, cls, raw, item, code):
    """Only accept this.f or this.f.g with exact declared instance fields."""
    shape = _return_shape(item['descriptor'])
    if (not shape or item['access'] & 7 != 1 or item['access'] & 0x528 or not code
            or code['handlers'] or code['max_locals'] != 1 or code['max_stack'] != shape[1]):
        return None
    body = code['bytes']
    if (len(body) not in (5, 8) or body[:2] != b'\x2a\xb4'
            or len(body) == 8 and body[4] != 180 or body[-1] != shape[0]):
        return None
    path = []
    owner = raw
    for pc in range(1, len(body) - 1, 3):
        ref = raw.member(int.from_bytes(body[pc + 1:pc + 3], 'big'))
        if 'interface' in ref or ref['owner'] != owner.name:
            return None
        fields = [f for f in owner.fields if (f['name'], f['descriptor']) == (ref['name'], ref['descriptor'])]
        if len(fields) != 1 or fields[0]['access'] & 0x48:
            return None
        if owner.name != cls['name']:
            same_package = owner.name.rpartition('/')[0] == cls['name'].rpartition('/')[0]
            if fields[0]['access'] & 2 or not same_package and not (owner.access & fields[0]['access'] & 1):
                return None
        path.append(ref)
        if pc == 1 and len(body) == 8:
            desc = ref['descriptor']
            if not desc.startswith('L') or not READERS.GETTER.shape('()' + desc):
                return None
            peer = sources.lookup(cls['origin']['loader'], desc[1:-1])
            if (not peer or peer['id'] not in states or peer['name'] != desc[1:-1]
                    or not READERS.same_source(cls['origin'], peer['origin'])):
                return None
            owner = sources.raw(peer)
            require(owner.name == peer['name'] and owner.access == peer['access']
                    and states[peer['id']]['source_sha256'] == peer['origin']['sha256'],
                    'Changed field path class')
    if path[-1]['descriptor'] == item['descriptor'][2:]:
        return path


def _anchor(sources, selection, stop):
    witness = READERS.invocation(stop)
    if not witness:
        return None
    position, location = witness
    op, host = location['operation'], location['original']
    if not op or op['opcode'] not in (182, 185):
        return None
    interface = op['opcode'] == 185
    cp = op['operand']['Interface']['constant'] if interface else op['operand']['Constant']
    label = f"boom_batch_call_{host['ClassID']}_{cp}_{op['opcode']}"
    site = selection['selected_dispatch_sites'].get(label)
    if not site:
        return None
    caller = selection['selected_methods'].get(str(host['UID']))
    target = stop['target']
    owner = sources.classes[site['dispatch']['symbolic_owner']]
    require((host['UID'], op['pc']) == (position['UID'], position['PC'])
            and op['next'] == op['pc'] + (5 if interface else 3) and caller
            and site['caller_class'] == host['ClassID'] == caller['class_id']
            and site['class_sha256'] == host['origin']['sha256'] == caller['source_sha256']
            and host['Code_SHA256'] == caller['code_sha256'] and host['UID'] in site['caller_methods']
            and site['opcode'] == op['opcode'] and site['constant'] == cp and site['descriptor'] == target['descriptor']
            and location['member'] == dict(owner=owner['name'], name=target['name'],
                                           descriptor=target['descriptor'], interface=interface),
            'Changed original reader invocation')
    # The symbolic owner may inherit the declaration. The table determines
    # which implementation is missing on this path.
    return label


def _targets(selection, *, field_paths=False):
    """Record all sites and all matching receivers, preserving the original tables."""
    labels = defaultdict(list)
    tables = selection['selected_dispatch_tables']
    pending = set(selection['unprovided_diagnostic_symbols'])
    for label, site in selection['selected_dispatch_sites'].items():
        opcode = site['opcode']
        if opcode not in (182, 185) or site['diagnostic'] is not None:
            continue
        if field_paths:
            if opcode != 182 or not _return_shape(site['descriptor']):
                continue
            callers = [selection['selected_methods'].get(str(uid)) for uid in site['caller_methods']]
            if not any(m and m['class_id'] == site['caller_class'] and m['source_sha256'] == site['class_sha256']
                       for m in callers):
                continue
        elif READERS.GETTER.shape(site['descriptor']) is None:
            continue
        key = str(site['table'])
        table = tables[key]
        require(label == site['label'] == f"boom_batch_call_{site['caller_class']}_{site['constant']}_{opcode}"
                and site['caller_methods'] and table['id'] == site['table']
                and table['interface'] == site['dispatch']['interface'] == (opcode == 185)
                and table['diagnostic'] is None and table['resolved_method'] == site['resolved_method'],
                'Different selected dispatch table')
        labels[key].append(label)
    result = defaultdict(list)
    for key, names in labels.items():
        seen, targets = set(), defaultdict(list)
        for row in tables[key]['rows']:
            cid, uid = row['receiver'], row['target']
            require(type(cid) is int and cid >= 0 and cid not in seen, 'Repeated reader receiver')
            seen.add(cid)
            if row['error'] or uid is None or f'boom_m{uid}' not in pending:
                continue
            require(type(uid) is int and uid >= 0 and str(uid) not in selection['selected_methods'],
                    'Conflicting reader readiness')
            targets[uid].append(cid)
        ordered = sorted(names)
        for uid, receivers in targets.items():
            result[uid].append(dict(table=int(key), sites=ordered, receivers=sorted(receivers)))
    return result


def expand(sources, selection, stop, request, limit):
    """Keep the observed method first, then fill the remaining budget in method ID order."""
    require(type(limit) is int and 1 <= limit <= 4096, 'Invalid reader batch size')
    target = stop['target']
    first = target['UID']
    field_paths = target['Code_length'] == 8 and _return_shape(target['descriptor']) is not None
    array_length = target['Code_length'] == 6 and target['descriptor'] == '()I'
    if (limit == 1 or not (array_length or field_paths)
            or request['direct_method_ids'] != [first] or request['pending_interface_targets']
            or not target['origin'].get('source_id') or target['origin'].get('generated')
            or target['origin'].get('transformed')):
        return None
    require(not selection['dispatch_rows_pruned'] and not request['calls']
            and not request['deferred_UIDs'] and not request['additional_virtual_ids']
            and not request['execution_inferred'] and not stop['direct_caller_inferred']
            and stop['diagnostic']['canonical_symbol'] == f'boom_m{first}'
            and request['compiler_requests'] == READERS.REPLAY.requests(stop, request),
            'Expected a single pending instance method')
    label = _anchor(sources, selection, stop)
    if label is None:
        return None
    targets = _targets(selection, field_paths=field_paths)
    if not any(label in group['sites'] for group in targets.get(first, ())):
        return None
    eligible, states = {}, {}
    for state in selection['selected_classes']:
        cid = state['class_id']
        if state['diagnostic'] or cid >= len(sources.classes):
            continue
        cls = sources.classes[cid]
        if not READERS.same_source(target['origin'], cls['origin']):
            continue
        states[cid] = state
        for slot, uid in enumerate(cls['method_ids']):
            if uid in targets:
                require(cls['id'] == cid and state['source_sha256'] == cls['origin']['sha256']
                        and uid not in eligible, 'Ambiguous or changed reader owner')
                eligible[uid] = cls, slot
    if first not in eligible:
        return None

    roots, evidence = [], []
    sites = selection['selected_dispatch_sites']
    for uid in [first, *sorted(eligible.keys() - {first})]:
        cls, slot = eligible[uid]
        item, raw, code = CALLS._method(sources, cls, slot, selection['selected_methods'])
        if uid == first:
            require(item == target, 'Observed reader changed')
        if field_paths:
            path = _field_path(sources, states, cls, raw, item, code)
            if not path:
                if uid == first:
                    return None
                continue
        elif not _reader(item, code):
            if uid == first:
                return None
            continue
        elif uid == first:
            field = array_field(raw, code)
            if field is None:
                return None
        groups = sorted(targets[uid], key=lambda g: g['table'])
        require(all(sites[name]['descriptor'] == item['descriptor'] for g in groups for name in g['sites']),
                'Reader descriptor differs across dispatch sites')
        roots.append(dict(item, owner=item['Class'], loader=item['origin']['loader']))
        evidence.append(dict(UID=uid, dispatch=groups))
        if field_paths:
            evidence[-1]['fields'] = path
        if len(roots) == limit:
            break
    if len(roots) < 2:
        return None
    require(roots[:1] == request['original_method_roots'], 'Observed root changed')
    ids = [r['UID'] for r in roots]
    batch = dict(request, original_method_roots=roots, direct_method_ids=ids, additional_leaf_ids=ids[1:],
                 observed_reader=first, reader_dispatch=evidence)
    if array_length:
        batch['array_field'] = field
    batch['compiler_requests'] = READERS.REPLAY.requests(stop, batch)
    return batch
