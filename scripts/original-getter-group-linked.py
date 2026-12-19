"""Join a getter batch to the original stop and the verified calls, entries and field loads."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('getter_group_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = _load('original-int-getter-batch')
require = BATCH.require


def _reader(source, method, entry, linked):
    root = source['root']
    uid, cid = root['UID'], root['ClassID']
    plan, result = linked['plan'], linked['reader']
    site, call = plan['site'], result['call']
    body = bytes.fromhex(method['Code_hex'])
    kind = BATCH.GETTER.shape(root['descriptor'])
    require(kind and root['Class'] == source['field']['owner'] and source['field'] == site['field']
            and source['field']['descriptor'] == root['descriptor'][2:]
            and method['Class_SHA256'] == root['origin']['sha256']
            and all(method[key] == root[key] for key in ('UID', 'access', 'name', 'descriptor'))
            and method['Class'] == entry['Class'] == plan['owner'] == cid
            and sha256(body).hexdigest() == method['Code_SHA256'] == plan['code'] == root['Code_SHA256'],
            'Getter declaration or field differs from replay')
    require(len(body) == root['Code_length'] == 5 and body[:2] == b'\x2a\xb4' and body[4] == kind.opcode
            and int.from_bytes(body[2:4], 'big') == site['constant'] and site['opcode'] == 180
            and site['reference'] is kind.reference and site['storage_bytes'] == kind.width,
            'Wrong field operand or return type')
    require(entry['UID'] == uid and entry['state'] == 1 and entry['diagnostic_RVA'] == 0
            and 0 < entry['entry_RVA'] < call['call_RVA'] < result['load_RVA'] < result['return_RVA']
            and result['verified'] and not result['execution_inferred'] and result['UID'] == uid
            and (site['caller'], site['PC'], site['end_PC']) == (uid, 1, 4)
            and all(call[key] == site[key] for key in ('caller', 'PC', 'end_PC', 'label'))
            and call['label'] == 'boom_field_map' + str(site['map_id'])
            and result['field']['rows'] == len(plan['rows'])
            and [r['offset'] for r in plan['rows'] if r['receiver_class'] == cid] == [site['offset']],
            'Linked entry, field call or load does not belong to this getter')
    return dict(UID=uid, entry_RVA=entry['entry_RVA'], map_id=site['map_id'],
                field=site['field'], offset=site['offset'], load_RVA=result['load_RVA'], callers=[])


def verify(stop, request, methods, path, linked):
    """Bind the original caller group and retain other incoming calls as static evidence only."""
    sources = request['getter_sources']
    roots = [source['root'] for source in sources]
    ids = [root['UID'] for root in roots]
    require(ids and len(set(ids)) == len(ids) and ids == request['direct_method_ids']
            and ids[0] == request['observed_getter'] == stop['target']['UID']
            and all(roots[0][key] == stop['target'][key] for key in
                    ('Class', 'name', 'descriptor', 'access', 'Code_length', 'Code_SHA256'))
            and ids[1:] == request['additional_getters'] and roots == request['original_method_roots']
            and not request['dispatch_rows_pruned'] and not request['execution_inferred']
            and linked['verified'] and not linked['execution_inferred']
            and not path['execution_inferred'] and not linked['calls']['execution_inferred'],
            'Expected the complete batch with one observed target')
    cid = stop['target']['ClassID']
    entries = {e['UID']: e for e in linked['entries']}
    replay = {m['UID']: m for m in methods}
    require(len(entries) == len(linked['entries']) == len(replay) == len(methods) == len(ids)
            and set(ids) == entries.keys() == replay.keys() and set(map(str, ids)) == linked['readers'].keys()
            and roots[0]['ClassID'] == cid and roots[0]['origin'] == stop['target']['origin'],
            'Missing or duplicate getter, entry or class identity')
    receivers = {cid: (roots[0]['Class'], roots[0]['origin'])}
    group, requested = {}, {}
    for uid, source in zip(ids, sources, strict=True):
        root = source['root']
        receiver = root['ClassID']
        identity = root['Class'], root['origin']
        require(receivers.setdefault(receiver, identity) == identity
                and (receiver == cid or BATCH.same_source(roots[0]['origin'], root['origin'])),
                'Different getter receiver identity or source')
        group[uid] = _reader(source, replay[uid], entries[uid], linked['readers'][str(uid)])
        require(source['sites'], 'Missing original callers')
        for site in source['sites']:
            require(site['PCs'], 'Missing original invocation')
            for pc in site['PCs']:
                position = site['caller'], pc, receiver
                require(position not in requested, 'Repeated original invocation')
                requested[position] = uid, site['label'], site['table']
    for key in ('entry_RVA', 'load_RVA'):
        require(len({g[key] for g in group.values()}) == len(ids), 'Aliased getter code')

    witness = BATCH.invocation(stop)
    require(witness is not None, 'Missing linked getter instruction')
    context, location = witness
    caller, op = location['original'], location['operation']
    opcode, host = op['opcode'], caller['ClassID']
    actual = context['UID'], context['PC'], cid
    require((opcode == 185 or (opcode == 182 and len(receivers) == 1))
            and actual == (caller['UID'], op['pc'], cid) and actual in requested,
            'Original invocation is missing')
    constant = op['operand']['Constant'] if opcode == 182 else op['operand']['Interface']['constant']
    label = f'boom_batch_call_{host}_{constant}_{opcode}'
    require(requested[actual][:2] == (ids[0], label), 'Observed caller selects a different reader')
    scope = path['sites'][label]['dispatch']['symbolic_owner']
    tables = dict(selected_dispatch_tables=path['tables'])
    seen, addresses, matched = set(), set(), {}
    for original, call in zip(path['calls'], linked['calls']['calls'], strict=True):
        position = call['caller'], call['PC']
        require(all(call[k] == v for k, v in original.items()) and call['incoming'] and not call['outgoing']
                and position not in seen and call['call_RVA'] > 0 and call['call_RVA'] not in addresses,
                'Missing, duplicate or changed linked invocation')
        seen.add(position)
        addresses.add(call['call_RVA'])
        label = call['label']
        site = path['sites'][label]
        require(site['label'] == label and site['table'] == call['table'] and call['caller'] in site['caller_methods']
                and site['opcode'] in (182, 185)
                and call['end_PC'] - call['PC'] == (5 if site['opcode'] == 185 else 3),
                'Linked call and dispatch site differ')
        # A second caller class can use the same table. It was outside the
        # original expansion scope and must never stand in for the first one.
        if (site['caller_class'], site['opcode'], site['dispatch']['symbolic_owner']) != (host, opcode, scope):
            continue
        # A single invokeinterface instruction can lead to several distinct
        # readers. Keep each receiver's evidence separate from the call count.
        for receiver in receivers:
            target = BATCH._target(tables, label, site, receiver, opcode)
            if target not in group and len(receivers) > 1:
                continue
            require(target in group and replay[target]['Class'] == receiver
                    and site['descriptor'] == replay[target]['descriptor']
                    and (opcode == 185 or site['dispatch']['resolved_index'] == replay[target]['declared_slot']),
                    'Dispatch selects a different receiver, method or return type')
            matched[(*position, receiver)] = target, label, call['table']
            group[target]['callers'].append(dict(caller=call['caller'], PC=call['PC'], call_RVA=call['call_RVA']))
    require(matched == requested, 'Linked calls do not cover the exact original getter group')
    calls = len({(caller, pc) for caller, pc, _ in matched})
    return dict(verified=True, observed_getter=ids[0], readers=list(group.values()),
                matched_calls=calls, matched_receiver_calls=len(matched), other_incoming_calls=len(seen) - calls,
                execution_inferred=False)
