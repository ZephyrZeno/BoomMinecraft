"""Group int, long and reference field readers reached from a selected Java caller.

Only the original diagnostic is a runtime observation. Additional roots are
discovered from selected callers, original class bytes and intact dispatch rows.
The group keeps the observed dispatch kind. A virtual reader must be declared
directly on the symbolic receiver. No table or field layout is rewritten here.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'getter_batch_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPLAY = _load('original-entry-replay')
IR = _load('verify-translation-ir')
GETTER = _load('original-field-getter-source')
require = REPLAY.require


def _target(selection, label, site, cid, opcode):
    interface = opcode == 185
    dispatch = site['dispatch']
    if (site['label'] != label or label != f"boom_batch_call_{site['caller_class']}_{site['constant']}_{opcode}"
            or site['diagnostic'] is not None or GETTER.shape(site['descriptor']) is None
            or site['opcode'] != opcode or dispatch['interface'] is not interface):
        return None
    if not interface and (dispatch['symbolic_owner'] != cid or dispatch.get('resolved_owner') != cid
                          or dispatch.get('receiver_constraint') != cid):
        return None
    table = selection['selected_dispatch_tables'][str(site['table'])]
    require(table['id'] == site['table'] and table['interface'] is interface and table['diagnostic'] is None
            and table['resolved_method'] == site['resolved_method'], 'Different selected dispatch table')
    hits = [row for row in table['rows'] if row['receiver'] == cid]
    require(len(hits) <= 1, 'Duplicate receiver in selected table')
    if hits and not hits[0]['error']:
        require(interface or hits[0]['target'] == site['resolved_method'], 'Different virtual declaration')
        return hits[0]['target']
    return None


def same_source(origin, peer):
    return (origin.get('source_id') and origin['source_id'] == peer.get('source_id')
            and origin['loader'] == peer['loader']
            and not any(o.get('generated') or o.get('transformed') for o in (origin, peer)))


def invocation(stop):
    """Use the deepest unambiguous initializer instruction without changing the outer Main report."""
    if not stop.get('failures'):
        return stop['original_Context'], stop['context_location']
    witness = _load('original-initializer-dispatch')._location(stop)
    if witness is None:
        return None
    position, location, _ = witness
    host, op = location['original'], location['operation']
    require(host['already_selected_Code'] and op and (host['UID'], op['pc']) == (position['UID'], position['PC']),
            'Initializer and getter instruction disagree')
    return position, location


def _peers(selection, classes, cid, anchor):
    """Consider only pending direct implementations with an existing layout from the same input."""
    states = {row['class_id']: row for row in selection.get('selected_classes', ())}
    pending = set(selection.get('unprovided_diagnostic_symbols', ()))
    table = selection['selected_dispatch_tables'][str(anchor['table'])]
    ids = set()
    candidates = []
    for row in table['rows']:
        receiver, target = row['receiver'], row['target']
        require(type(receiver) is int and receiver >= 0 and receiver not in ids,
                'Ambiguous interface receiver')
        ids.add(receiver)
        state = states.get(receiver)
        if (receiver == cid or row['error'] or target is None or receiver >= len(classes)
                or not state or state['diagnostic'] or str(target) in selection['selected_methods']
                or f'boom_m{target}' not in pending):
            continue
        peer = classes[receiver]
        if (same_source(classes[cid]['origin'], peer['origin']) and target in peer['method_ids']):
            candidates.append(receiver)
    return sorted(candidates)


def virtual_scopes(readers, caller, pc):
    """Recover the allowed virtual owners from contiguous, typed calls in the traced method."""
    anchor = readers[0]['root']
    owners = {r['root']['ClassID'] for r in readers}
    if len(owners) == 1:
        return owners
    by_pc = {}
    for reader in readers:
        for site in reader['sites']:
            if site['caller'] == caller:
                for at in site['PCs']:
                    require(at not in by_pc, 'Ambiguous virtual reader instruction')
                    by_pc[at] = reader['root']
    require(by_pc.get(pc) == anchor, 'Missing virtual reader anchor')
    covered = {anchor['UID']}
    previous = anchor
    while pc + 3 in by_pc:
        pc += 3
        current = by_pc[pc]
        if previous['descriptor'] != '()L' + current['Class'] + ';':
            break
        require(same_source(anchor['origin'], current['origin']), 'Different chained reader source')
        covered.add(current['UID'])
        previous = current
    require(all(r['root']['ClassID'] == anchor['ClassID'] or r['root']['UID'] in covered for r in readers),
            'Unrelated virtual reader')
    return owners


def expand(stop, request, selection, classes, read_class, *, max_methods=512, peer_classes=()):
    """Expand a leaf. Pass None for automatic peer discovery, or explicit interface peer IDs."""
    require(request['compiler_requests'] == REPLAY.requests(stop, request)
            and not selection['dispatch_rows_pruned'] and not request['execution_inferred']
            and len(request['original_method_roots']) == 1 and not request['calls']
            and not request['pending_interface_targets'] and not request['additional_virtual_ids']
            and type(max_methods) is int and 1 <= max_methods <= 4096,
            'Expected one uncompiled leaf and complete selected dispatch')
    first = stop['target']
    uid, cid = first['UID'], first['ClassID']
    require(request['direct_method_ids'] == [uid] and str(uid) not in selection['selected_methods'],
            'Expected the missing method as the sole direct request')
    witness = invocation(stop)
    require(witness is not None, 'Expected an unambiguous getter location')
    position, loc = witness
    origin = loc['original']
    caller = origin['ClassID']
    op = loc['operation']
    opcode = op['opcode']
    require(opcode in (182, 185) and (opcode == 182 or op['operand']['Interface']['count'] == 1)
            and op['pc'] == position['PC'] and origin['UID'] == position['UID'],
            'Expected the observed virtual or interface instruction')
    constant = op['operand']['Constant'] if opcode == 182 else op['operand']['Interface']['constant']
    observed = f'boom_batch_call_{caller}_{constant}_{opcode}'
    sites = selection['selected_dispatch_sites']
    anchor = sites.get(observed)
    require(anchor and origin['UID'] in anchor['caller_methods']
            and _target(selection, observed, anchor, cid, opcode) == uid,
            'The observed table does not select the missing method for the declaring class')

    def read(index):
        cls = classes[index]
        data = read_class(cls)
        require(cls['id'] == index and not cls['origin'].get('generated')
                and sha256(data).hexdigest() == cls['origin']['sha256'], 'Original class identity differs')
        raw = IR.Source(data)
        require(raw.name == cls['name'] and len(raw.methods) == len(cls['method_ids'])
                and len(set(cls['method_ids'])) == len(raw.methods), 'Original class declarations differ')
        return cls, raw, dict(zip(cls['method_ids'], raw.methods))

    cls, raw, declarations = read(cid)
    host, source, callers = read(caller)
    require(cls['name'] == first['Class'] and cls['origin'] == first['origin']
            and host['origin'] == origin['origin'], 'Diagnostic and class identities differ')
    scope = anchor['dispatch']['symbolic_owner']
    eligible = {}

    def collect(receiver, cls, raw, declarations, label, site):
        target = _target(selection, label, site, receiver, opcode)
        if target not in declarations or str(target) in selection['selected_methods']:
            return
        method = declarations[target]
        if opcode == 182:
            index = site['dispatch'].get('resolved_index')
            require(type(index) is int and 0 <= index < len(cls['method_ids'])
                    and cls['method_ids'][index] == target, 'Different virtual method slot')
        require(site['descriptor'] == method['descriptor'], 'Call and reader return types differ')
        reader = GETTER.reader(raw, method)
        if reader is None:
            return
        field, body = reader
        owner = classes[site['dispatch']['symbolic_owner']]['name']
        require(site['class_sha256'] == host['origin']['sha256'] and source.member(site['constant']) ==
                dict(owner=owner, name=method['name'], descriptor=method['descriptor'], interface=opcode == 185),
                'Original member or caller class differs')
        operand = (dict(Constant=site['constant']) if opcode == 182
                   else dict(Interface=dict(constant=site['constant'], count=1)))
        evidence = []
        for caller_id in site['caller_methods']:
            selected = selection['selected_methods'].get(str(caller_id))
            if not selected:
                continue
            code = source.code(callers[caller_id])['bytes']
            require(selected['class_id'] == caller and selected['source_sha256'] == site['class_sha256']
                    and selected['code_sha256'] == sha256(code).hexdigest(), 'Selected caller identity differs')
            pcs = [i['pc'] for i in IR.stream(code) if i['opcode'] == opcode and i['operand'] == operand]
            require(pcs, 'Selected caller does not use the specified member')
            evidence.append(dict(caller=caller_id, PCs=pcs, label=label, table=site['table']))
        if not evidence:
            return
        root = dict(UID=target, ClassID=receiver, Class=cls['name'], origin=cls['origin'], name=method['name'],
                    descriptor=method['descriptor'], access=method['access'], Code_length=len(body), Code_SHA256=sha256(body).hexdigest(),
                    already_selected_Code=False, loader=cls['origin']['loader'], owner=cls['name'])
        row = eligible.setdefault(target, dict(root=root, field=field, sites=[]))
        require(row['root'] == root and row['field'] == field, 'Conflicting getter declarations')
        row['sites'].extend(evidence)

    related = [(label, site) for label, site in sites.items()
               if site['caller_class'] == caller and site['opcode'] == opcode
               and GETTER.shape(site['descriptor']) is not None and site['dispatch']['symbolic_owner'] == scope]
    for label, site in related:
        collect(cid, cls, raw, declarations, label, site)
    require(uid in eligible and eligible[uid]['root'] == request['original_method_roots'][0]
            and any(e['caller'] == origin['UID'] and e['label'] == observed and op['pc'] in e['PCs']
                    for e in eligible[uid]['sites']), 'Missing original field getter or observed caller')
    ids = [uid, *sorted(set(eligible) - {uid})][:max_methods]
    if opcode == 182 and len(ids) < max_methods and first['descriptor'].startswith('()L'):
        # Follow only adjacent no-argument calls. A checkcast, store, branch or
        # intervening stack operation ends the proof that the result is the receiver.
        states = {row['class_id']: row for row in selection.get('selected_classes', ())}
        pending = set(selection.get('unprovided_diagnostic_symbols', ()))
        body = source.code(callers[origin['UID']])['bytes']
        ops = {i['pc']: i for i in IR.stream(body)}
        pc, previous = op['pc'], first
        while len(ids) < max_methods:
            pc += 3
            step = ops.get(pc)
            if not step or step['opcode'] != 182:
                break
            label = f"boom_batch_call_{caller}_{step['operand']['Constant']}_182"
            site = sites.get(label)
            if not site or origin['UID'] not in site['caller_methods'] or site['diagnostic'] is not None:
                break
            receiver = site['dispatch']['symbolic_owner']
            state = states.get(receiver)
            if not state or state['diagnostic'] or type(receiver) is not int or not 0 <= receiver < len(classes):
                break
            peer = classes[receiver]
            if (previous['descriptor'] != '()L' + peer['name'] + ';'
                    or not same_source(cls['origin'], peer['origin'])):
                break
            target = _target(selection, label, site, receiver, 182)
            if target is None or f'boom_m{target}' not in pending or target in eligible:
                break
            require(state['name'] == peer['name'] and state['source_sha256'] == peer['origin']['sha256']
                    and target in peer['method_ids'], 'Chained reader class or declaration differs')
            decl = read(receiver)
            # The linked proof must cover all sites for this declaration in the host.
            for other, sibling in sites.items():
                if (sibling['caller_class'] == caller and sibling['opcode'] == 182
                        and sibling['resolved_method'] == target):
                    collect(receiver, *decl, other, sibling)
            if target not in eligible:
                break
            ids.append(target)
            previous = eligible[target]['root']
    if peer_classes is None and opcode == 185 and len(ids) < max_methods:
        peer_classes = _peers(selection, classes, cid, anchor)[:4096]
    if peer_classes:
        require(opcode == 185 and len(peer_classes) <= 4096
                and all(type(i) is int and 0 <= i < len(classes) and i != cid for i in peer_classes)
                and len(set(peer_classes)) == len(peer_classes), 'Expected distinct interface peers')
        states = {row['class_id']: row for row in selection['selected_classes']}
        for receiver in sorted(peer_classes):
            if len(ids) == max_methods:
                break
            peer = classes[receiver]
            state = states.get(receiver)
            require(same_source(cls['origin'], peer['origin']) and state and not state['diagnostic']
                    and state['source_sha256'] == peer['origin']['sha256'] and state['name'] == peer['name'],
                    'Unqualified peer class')
            target = _target(selection, observed, anchor, receiver, opcode)
            require(target in peer['method_ids'], 'Peer must directly implement the observed interface method')
            decl = read(receiver)
            before = set(eligible)
            for label, site in related:
                collect(receiver, *decl, label, site)
            ids.extend(sorted(set(eligible) - before)[:max_methods - len(ids)])
    roots = [eligible[i]['root'] for i in ids]
    result = dict(request, original_method_roots=roots, direct_method_ids=ids,
                  observed_getter=uid, additional_getters=ids[1:],
                  getter_sources=[eligible[i] for i in ids])
    result['compiler_requests'] = REPLAY.requests(stop, result)
    return result
