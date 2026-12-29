"""Choose a compiler batch from an original Main report and its linked diagnostic bank."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def _load(name):
    spec = spec_from_file_location('entry_auto_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-next-batch')
LAMBDA = _load('original-entry-lambda-batch')
require = ENTRY.require


def _invocation_site(row, assembly):
    # Use the row only to select a verifier. The verifier checks the full
    # owner, label, original instruction, bootstrap and implementation.
    marker = f'boom_diagnostic_row{row} DWORD '
    start = assembly.find(marker)
    require(start >= 0 and assembly.find(marker, start + 1) == -1, 'Missing or duplicated diagnostic row')
    match = ENTRY.DIAG.ROW.match(assembly, start)
    require(match is not None, 'Malformed diagnostic row')
    words = [int(word) for word in match[2].split(',')]
    require(len(words) == 6 and words[0] == row, 'Diagnostic row identity differs')
    return words if words[1] == 3 and words[-1] in (182, 186) else None


def _retained_readers(sources, selection, outgoing, observed, room):
    """Use spare slots for independent field reads on an already installed table."""
    getter = _load('original-field-getter-source')
    member = outgoing['member']
    if room <= 0 or getter.shape(member['descriptor']) is None:
        return []
    pending = set(selection.get('unprovided_diagnostic_symbols', ()))
    wanted = {uid for uid in outgoing['groups'] if uid != observed
              and str(uid) not in selection['selected_methods'] and f'boom_m{uid}' in pending}
    states = {s['class_id']: s['source_sha256'] for s in selection.get('selected_classes', ())
              if s.get('diagnostic') is None}
    readers = {}
    for cls in sources.classes:
        if cls['id'] not in states or wanted.isdisjoint(cls['method_ids']):
            continue
        require(states[cls['id']] == cls['origin']['sha256'], 'Different retained Class source')
        for index, uid in enumerate(cls['method_ids']):
            if uid not in wanted:
                continue
            item, raw, code = ENTRY.DIAG.BATCH.Q.B._method(sources, cls, index, selection['selected_methods'])
            if not code or item['Code_length'] != 5 or getter.reader(raw, raw.methods[index]) is None:
                continue
            require(uid not in readers and (item['name'], item['descriptor']) ==
                    (member['name'], member['descriptor']), 'Invalid retained field reader')
            readers[uid] = item
    return [readers[uid] for uid in sorted(readers)[:room]]


def _indexed_reader(sources, selected, method, raw, body):
    """Recognize short get(int) implementations without rewriting their bounds checks."""
    if (not body or body['handlers'] or not method['access'] & 1 or method['access'] & 0x52a
            or method['name'] != 'get' or method['descriptor'] != '(I)Ljava/lang/Object;'):
        return False
    code = body['bytes']
    if len(code) == 7 and code[:2] == b'\x2a\xb4' and code[4:] == b'\x1b\x32\xb0':
        field = raw.member(int.from_bytes(code[2:4], 'big'))
        return field['owner'] == raw.name and field['descriptor'] == '[Ljava/lang/Object;'
    if (len(code) != 11 or code[:3] != b'\x1b\x04\xb8' or code[5:8] != b'\x57\x2a\xb4'
            or code[10] != 176):
        return False
    field = raw.member(int.from_bytes(code[8:10], 'big'))
    if field['owner'] != raw.name or field['descriptor'] != 'Ljava/lang/Object;':
        return False
    calls = ENTRY.DIAG.BATCH.Q.B
    invoke = list(calls.IR.stream(code))[2]
    check = raw.member(invoke['operand']['Constant'])
    if check.get('interface') is not False or check['descriptor'] != '(II)I':
        return False
    edge, _ = calls._resolve(sources, selected, method, raw, invoke)
    return edge['kind'] == 'selected' and str(edge['target']) in selected


def _retained_declarations(sources, selection, groups, constraint):
    """Find pending implementations declared by a compatible receiver with an installed layout."""
    pending = set(selection.get('unprovided_diagnostic_symbols', ()))
    states = {s['class_id']: s for s in selection.get('selected_classes', ()) if not s['diagnostic']}
    selected = selection['selected_methods']
    seen = set()
    for group in groups:
        uid = group['UID']
        if group['status'] != 'retained' or f'boom_m{uid}' not in pending or str(uid) in selected:
            continue
        for cid in group['receivers']:
            state = states.get(cid)
            if not state:
                continue
            cls, typ = sources.classes[cid], sources.types[cid]
            if uid not in cls['method_ids'] or (cid != constraint and constraint not in typ['ancestors']):
                continue
            require(typ['id'] == cls['id'] == cid and typ['kind'] == 1
                    and typ['name'] == cls['name'] == state['name']
                    and typ['defining_loader'] == cls['origin']['loader']
                    and typ['source_sha256'] == state['source_sha256'] == cls['origin']['sha256']
                    and uid not in seen and cls['method_ids'].count(uid) == 1,
                    'Different retained receiver class or method')
            seen.add(uid)
            yield ENTRY.DIAG.BATCH.Q.B._method(sources, cls, cls['method_ids'].index(uid), selected)


def _indexed_readers(sources, selection, stop, seed, limit):
    """Add small implementations on compatible receivers of a retained class table."""
    if len(seed.get('virtual_sites', ())) != 1 or limit < 2:
        return None
    site, = seed['virtual_sites']
    member = site['member']
    if (not site['table_selected'] or not site.get('inherited') or member['interface']
            or member['name'] != 'get' or member['descriptor'] != '(I)Ljava/lang/Object;'):
        return None
    batch = ENTRY.DIAG.BATCH
    constraint = site['inherited']['symbolic_owner']
    candidates = _retained_declarations(sources, selection, seed['dispatch_sources'], constraint)
    extra = {item['UID']: item for item, raw, body in candidates
             if _indexed_reader(sources, selection['selected_methods'], item, raw, body)}
    if not extra:
        return None
    readers = sorted(extra)[:limit - 1]
    try:
        plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                               include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True,
                               extra_roots=[extra[uid] for uid in readers])
    except batch.Q.BatchLimitExceeded:
        return None
    expected = [dict(row, status='direct') if row['UID'] in readers else row
                for row in seed['dispatch_sources']]
    require(plan['direct_method_ids'] == [stop['target']['UID'], *readers]
            and not plan['additional_virtual_ids'] and not plan['dispatch_rows_pruned']
            and plan['virtual_sites'] == [site] and plan['dispatch_sources'] == expected,
            'Indexed reader expansion changed the receiver table or its targets')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                indexed_readers=dict(site=site['site'], methods=readers, execution_inferred=False))
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _int_forwarder(item, raw, body):
    """Recognize a no-argument int query delegated through one instance field."""
    if (item['descriptor'] != '()I' or not item['access'] & 1 or item['access'] & 0x52a
            or not body or body['handlers']):
        return None
    code = body['bytes']
    if len(code) != 8 or code[:2] != b'\x2a\xb4' or code[4] != 182 or code[7] != 172:
        return None
    field = raw.member(int.from_bytes(code[2:4], 'big'))
    call = raw.member(int.from_bytes(code[5:7], 'big'))
    if (field['owner'] == raw.name and field['descriptor'] == 'L' + call['owner'] + ';'
            and call == dict(owner=call['owner'], name=item['name'], descriptor='()I', interface=False)):
        return call
    return None


def _int_forwarders(sources, selection, stop, seed, limit):
    """Compile compatible forwarding overrides while keeping every virtual call and error row."""
    target = stop['target']
    if (limit < 2 or target['descriptor'] != '()I' or target['Code_length'] != 8
            or len(seed.get('virtual_sites', ())) != 1):
        return None
    site, = seed['virtual_sites']
    if not site['table_selected'] or not site.get('inherited') or site['member']['interface']:
        return None
    batch = ENTRY.DIAG.BATCH
    cls = sources.classes[target['ClassID']]
    require(cls['method_ids'].count(target['UID']) == 1, 'Ambiguous forwarding method')
    actual, raw, body = batch.Q.B._method(sources, cls, cls['method_ids'].index(target['UID']),
                                         selection['selected_methods'])
    require(actual == target, 'Changed forwarding method')
    if _int_forwarder(actual, raw, body) != site['member']:
        return None
    constraint = site['inherited']['symbolic_owner']
    calls = {target['UID']: site['member']}
    extra = {}
    for item, raw, body in _retained_declarations(sources, selection, seed['dispatch_sources'], constraint):
        member = _int_forwarder(item, raw, body)
        if member and item['name'] == target['name']:
            extra[item['UID']] = item
            calls[item['UID']] = member
    if not extra:
        return None
    peers = sorted(extra)[:limit - 1]
    try:
        plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                               include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True,
                               extra_roots=[extra[uid] for uid in peers])
    except batch.Q.BatchLimitExceeded:
        return None
    ids = [target['UID'], *peers]
    if (plan['direct_method_ids'] != ids or plan['additional_virtual_ids'] or plan['deferred_UIDs']
            or any(not s['table_selected'] for s in plan['virtual_sites'])):
        return None
    expected = [dict(row, status='direct') if row['UID'] in peers else row
                for row in seed['dispatch_sources']]
    require(not plan['dispatch_rows_pruned'] and plan['virtual_sites'][:1] == [site]
            and plan['dispatch_sources'][:len(expected)] == expected
            and [(c['caller'], c['PC'], c['opcode'], c['member']) for c in plan['calls']]
            == [(uid, 4, 182, calls[uid]) for uid in ids], 'Changed int forwarding dispatch')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                int_forwarders=dict(site=site['site'], methods=peers, execution_inferred=False))
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _retained_forwarding(sources, selection, stop, seed, outgoing, limit, reason):
    """Keep the complete installed table when its implementations cannot fit together."""
    observed = stop['target']['UID']
    readers = _retained_readers(sources, selection, outgoing, observed, limit - 1)
    direct = [observed, *(m['UID'] for m in readers)]
    plan = ENTRY.DIAG.BATCH.partition(
        sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
        include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True, extra_roots=readers)
    require(not plan['additional_virtual_ids'] and plan['verified_interface_calls'] == [outgoing]
            and plan['direct_method_ids'] == [r['UID'] for r in plan['original_method_roots']] == direct
            and plan['original_method_roots'][:1] == seed['original_method_roots']
            and all(plan[key] == seed[key] for key in (
                'calls', 'required_interface_sites', 'required_interface_tables'))
            and not plan['required_interface_tables'] and not plan['dispatch_rows_pruned'],
            'Different retained forwarding request')
    rows = plan['dispatch_sources']
    require(len(rows) == len(outgoing['groups'])
            and {r['UID']: r['receivers'] for r in rows} == outgoing['groups'],
            'Incomplete retained forwarding receivers')
    scheduled = set(direct)
    for row in rows:
        uid = row['UID']
        allowed = ('direct',) if uid in scheduled else (
            ('selected',) if str(uid) in selection['selected_methods'] else ('native', 'retained'))
        require(row['status'] in allowed and all(
            row[key] == outgoing[key] for key in ('caller', 'PC', 'site', 'table')),
            'Different retained forwarding target')
    plan['forwarded_work'] = dict(
        reason=reason, limit=limit, complete_expansion=False,
        retained_targets=sorted(r['UID'] for r in rows if r['status'] == 'retained'),
        native_targets=sorted(r['UID'] for r in rows if r['status'] == 'native'))
    if readers:
        plan['forwarded_work']['field_readers'] = direct[1:]
    return plan


def _loop_companion(sources, selection, stop, incoming, raw, body, limit):
    """Schedule a conditional read on the predicate receiver, without narrowing either table."""
    if incoming['member']['descriptor'] != '()Z':
        return None
    batch = ENTRY.DIAG.BATCH
    ops = list(batch.Q.B.IR.stream(body['bytes']))
    at = next(i for i, op in enumerate(ops) if op['pc'] == incoming['PC'])
    if not at or at + 6 >= len(ops):
        return None
    load, test, exit_if, consumer, again, read, accept, back = ops[at-1:at+7]
    if ([op['opcode'] for op in (test, exit_if, read, accept, back)] != [185, 153, 185, 185, 167]
            or not all(op['opcode'] in (25, 42, 43, 44, 45) for op in (load, consumer, again))
            or load['operand']['Local'] != again['operand']['Local']
            or exit_if['operand']['Branch'] != back['next'] or back['operand']['Branch'] != load['pc']
            or not any(op['pc'] == back['next'] for op in ops)):
        return None

    # Only the fallthrough is a candidate. The predicate may return false.
    member = raw.member(read['operand']['Interface']['constant'])
    use = raw.member(accept['operand']['Interface']['constant'])
    desc = member['descriptor']
    if (not member.get('interface') or member['owner'] != incoming['member']['owner']
            or not desc.startswith('()L') or not desc.endswith(';') or not use.get('interface')
            or use['descriptor'] != '(' + desc[2:] + ')V'):
        return None
    batch.Q.J._interface_operand(accept, body['bytes'], use['descriptor'])
    host = stop['context_location']['original']
    return _schedule_loop_read(sources, selection, stop, incoming, host, raw, load, read, member, limit)


def _iterator_read(ops, test):
    """Match the fallthrough of a javac iterator loop at the recorded bytecode PC."""
    index = {op['pc']: i for i, op in enumerate(ops)}
    at = index.get(test['pc'])
    require(at is not None and ops[at] == test, 'Iterator instruction differs from the original Code')
    if not at or at + 4 >= len(ops):
        return None
    load, _, branch, again, read = ops[at-1:at+4]
    if (test['opcode'] != 185 or branch['opcode'] != 153 or read['opcode'] != 185
            or not all(op['opcode'] in (25, 42, 43, 44, 45) for op in (load, again))
            or load['operand']['Local'] != again['operand']['Local']):
        return None
    after = index.get(branch['operand']['Branch'])
    store = at + 4
    if ops[store]['opcode'] == 192:  # optional checkcast
        store += 1
    if (after is None or after <= store + 1 or ops[store]['opcode'] not in (58, 75, 76, 77, 78)
            or ops[after-1]['opcode'] != 167 or ops[after-1]['operand']['Branch'] != load['pc']):
        return None
    return load, read


def _iterator_companion(sources, selection, stop, limit, *, include_interfaces=True):
    """Select next() from the same receiver set without inferring that the loop ran."""
    witness = _load('original-int-getter-batch').invocation(stop)
    if witness is None:
        return None
    position, location = witness
    if not location or not location.get('operation') or not position:
        return None
    test, host = location['operation'], location['original']
    member = location.get('member')
    if (test['opcode'] != 185 or not member or not member.get('interface')
            or (member['owner'], member['name'], member['descriptor']) != ('java/util/Iterator', 'hasNext', '()Z')):
        return None
    require(host['already_selected_Code'] and (host['UID'], test['pc']) == (position['UID'], position['PC']),
            'Iterator call does not match the recorded position')
    batch = ENTRY.DIAG.BATCH
    _, _, raw, body = batch.Q.V.V._original(sources, host, selection['selected_methods'])
    pair = _iterator_read(list(batch.Q.B.IR.stream(body['bytes'])), test)
    if pair is None:
        return None
    load, read = pair
    nxt = raw.member(read['operand']['Interface']['constant'])
    if (not nxt.get('interface') or nxt['owner'] != member['owner'] or nxt['name'] != 'next'
            or nxt['descriptor'] != '()Ljava/lang/Object;'):
        return None
    incoming = batch.Q.J._interface_site(sources, selection, batch.Q.V.I._cache(sources), host, raw, test)
    if (incoming['member'] != member or not incoming['site_selected'] or not incoming['table_selected']
            or not incoming['groups'].get(stop['target']['UID'])):
        return None
    plan = _schedule_loop_read(sources, selection, stop, incoming, host, raw, load, read, nxt, limit,
                               include_interfaces=include_interfaces)
    if plan is not None:
        plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                    entry=stop['actual_observation'], incoming_interface=incoming)
        plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _schedule_loop_read(sources, selection, stop, incoming, host, raw, load, read, member, limit, *,
                        include_interfaces=True):
    batch = ENTRY.DIAG.BATCH
    desc = member['descriptor']
    peer = batch.Q.J._interface_site(sources, selection, batch.Q.V.I._cache(sources), host, raw, read)
    if not peer['site_selected'] or not peer['table_selected']:
        return None
    target = stop['target']
    receivers = set(incoming['groups'][target['UID']])
    # An inherited predicate may be shared by several runtime classes. A
    # missing/error row or two distinct reads makes this grouping ambiguous.
    matches = [uid for uid, classes in peer['groups'].items() if receivers.issubset(classes)]
    if len(matches) != 1:
        return None
    uid, = matches
    if str(uid) in selection['selected_methods'] or f'boom_m{uid}' not in selection.get(
            'unprovided_diagnostic_symbols', ()):
        return None
    owner = sources.classes[target['ClassID']]
    if uid not in owner['method_ids']:
        return None
    require(owner['method_ids'].count(uid) == 1, 'Repeated loop companion implementation')
    method, _, code = batch.Q.B._method(sources, owner, owner['method_ids'].index(uid),
                                       selection['selected_methods'])
    require((method['name'], method['descriptor']) == (member['name'], desc)
            and method['access'] & 1 and not method['access'] & 0x40a, 'Wrong loop companion implementation')
    if not code:
        return None
    try:
        plan = batch.partition(sources, selection, stop, max_methods=limit, extra_roots=[method],
                               reuse_virtual_tables=True, include_interfaces=include_interfaces,
                               reuse_interface_tables=True, follow_final_calls=True)
    except batch.Q.BatchLimitExceeded:
        return None
    require([m['UID'] for m in plan['original_method_roots'][:2]] == [target['UID'], uid]
            and not plan['dispatch_rows_pruned'], 'Changed loop companion roots')
    plan['loop_companion'] = dict(caller=host['UID'], predicate_PC=incoming['PC'], read_PC=read['pc'],
                                  local=load['operand']['Local'], receivers=sorted(receivers),
                                  target=uid, dispatch=peer, execution_inferred=False)
    return plan


def _forwarded_interface(sources, selection, stop, seed, site, limit):
    """Follow a delegation back through the same interface without choosing a receiver."""
    target = stop['target']
    location = stop['context_location']
    member = location.get('member')
    edge, = seed['calls']
    if (edge.get('kind') != 'interface-dispatch' or not member or edge['member'] != member
            or member['name'] != target['name'] or member['descriptor'] != target['descriptor']
            or not member['interface'] or target['access'] & 0x40a):
        return None
    batch = ENTRY.DIAG.BATCH
    host, op = location['original'], location['operation']
    context = stop['original_Context']
    _, _, raw, body = batch.Q.V.V._original(sources, host, selection['selected_methods'])
    require(host['already_selected_Code'] and (host['UID'], op['pc']) == (context['UID'], context['PC']),
            'Different original interface caller')
    incoming = batch.Q.J._interface_site(sources, selection, batch.Q.V.I._cache(sources), host, raw, op)
    require(incoming['member'] == member and incoming['site_selected'] and incoming['table_selected']
            and incoming['table'] == site['table'] and target['UID'] in incoming['groups'],
            'Unproven incoming interface target')
    outgoing, = batch.interface_calls(sources, selection, seed)
    if outgoing['table'] != incoming['table']:
        return None
    require(outgoing['table_selected'] and outgoing['groups'] == incoming['groups']
            and outgoing['error_rows'] == incoming['error_rows'], 'Different forwarded receiver table')
    pending = {uid for uid in outgoing['groups'] if str(uid) not in selection['selected_methods']}
    if limit == 1:
        return None
    require(seed['verified_interface_calls'] == [outgoing], 'Different original forwarding instruction')
    plan = _loop_companion(sources, selection, stop, incoming, raw, body, limit)
    if plan is None and len(pending) <= 1:
        return None
    if plan is None and len(pending) > limit:
        plan = _retained_forwarding(sources, selection, stop, seed, outgoing, limit, 'target-limit')
    elif plan is None:
        try:
            plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                                   include_interfaces=True, follow_final_calls=True)
        except batch.Q.BatchLimitExceeded:
            plan = _retained_forwarding(sources, selection, stop, seed, outgoing, limit, 'dependency-limit')
        else:
            if not plan['additional_virtual_ids']:
                return None
    require(plan['verified_interface_calls'][0] == outgoing, 'Changed forwarding instruction')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                entry=stop['actual_observation'], incoming_interface=incoming)
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _new_interface(sources, selection, stop, seed, limit):
    """Close new interface tables over the original roots and their direct dependencies."""
    batch = ENTRY.DIAG.BATCH
    sites = batch.interface_calls(sources, selection, seed)
    new = [site for site in sites if not site['table_selected']]
    roots = seed['original_method_roots']
    scheduled = {m['UID'] for m in roots}
    pending = sorted({uid for site in new for uid in site['groups']
                      if uid not in scheduled and str(uid) not in selection['selected_methods']})
    require(new and all(not site['site_selected'] for site in new)
            and seed['verified_interface_calls'] == sites
            and seed['required_interface_sites'] == sorted({s['site'] for s in sites if not s['site_selected']})
            and seed['required_interface_tables'] == sorted({s['table'] for s in new})
            and seed['pending_interface_targets'] == pending, 'Changed new interface inventory')
    if len(roots) >= limit:
        return None
    # Re-submit the original prefix in its existing order. Walking every
    # parent again keeps nested calls, receiver constraints and error rows.
    extra = [{k: v for k, v in m.items() if k not in ('loader', 'owner')} for m in roots[1:]]
    try:
        plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                               include_interfaces=True, reuse_interface_tables=True, extra_roots=extra,
                               follow_final_calls=True)
    except batch.Q.BatchLimitExceeded:
        # Keep the complete original request. Never shorten a receiver table to fit.
        return None
    require(plan['verified_interface_calls'][:len(sites)] == sites, 'Different expanded interface calls')
    if len(plan['original_method_roots']) == len(roots):
        return None
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'])
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _selector(raw, body):
    """Recognize this.query(Owner.VALUE) returning int, with no other instructions."""
    code = body['bytes']
    if len(code) != 8 or code[:2] != b'\x2a\xb2' or code[4] != 182 or code[7] != 172:
        return None
    field = raw.member(int.from_bytes(code[2:4], 'big'))
    query = raw.member(int.from_bytes(code[5:7], 'big'))
    desc = field['descriptor']
    if ('interface' in field or desc != f"L{field['owner']};" or query.get('interface') is not False
            or query['owner'] != raw.name or query['descriptor'] != f'({desc})I'):
        return None
    return query


def _constructor_queries(sources, selection, stop, seed, limit):
    """Group boolean predicates or integer queries sharing a static argument type and callee."""
    location = stop.get('context_location') or {}
    host, at = location.get('original') or {}, location.get('operation') or {}
    target = stop['target']
    desc = target.get('descriptor')
    if (host.get('name') != '<init>' or at.get('opcode') != 182 or desc not in ('()Z', '()I')
            or (desc == '()Z' and target['ClassID'] != host['ClassID'])
            or not location.get('member') or location['member']['owner'] != target['Class']
            or (desc == '()I' and (target['Code_length'] != 8 or target['access'] & 0x528))
            or len(seed['original_method_roots']) >= limit):
        return None
    batch = ENTRY.DIAG.BATCH
    calls, virtual = batch.Q.B, batch.Q.V
    selected = selection['selected_methods']
    cls, _, raw, body = virtual.V._original(sources, host, selected)
    owner, _, declaration, original = virtual.V._original(sources, target, selected)
    if desc == '()I':
        query = _selector(declaration, original)
        if query is None:
            return None
    context = stop['original_Context']
    require(host['already_selected_Code'] and (host['UID'], at['pc']) == (context['UID'], context['PC'])
            and seed['compiler_requests'] == ENTRY.DIAG.REPLAY.requests(stop, seed),
            'Changed constructor or original query request')
    cache = virtual.I._cache(sources)
    observed, sites, extra = None, [], {}
    known = {row['UID'] for row in seed['original_method_roots']}
    for op in calls.IR.stream(body['bytes']):
        if op['opcode'] != 182:
            continue
        cp = op['operand']['Constant']
        member = raw.member(cp)
        if member['owner'] != declaration.name or member['descriptor'] != desc:
            continue
        edge, _ = calls._resolve(sources, selected, host, raw, op)
        if edge['kind'] != 'virtual-dispatch' or edge['defining_class'] != owner['id']:
            continue
        label = f"boom_batch_call_{cls['id']}_{cp}_182"
        if label not in selection['selected_dispatch_sites']:
            continue
        site = virtual._site(sources, selection, cache, host, raw, op)
        require(site['site_selected'] and site['table_selected'], 'Expected installed constructor dispatch')
        if op['pc'] == at['pc']:
            require(op == at and member == location['member'] and target['UID'] in site['groups'],
                    'Wrong observed constructor target')
            observed = site
        sites.append(site)
        uid = edge['target']
        if uid in known or uid in extra or uid not in site['groups'] or str(uid) in selected:
            continue
        item, _, code = calls._method(sources, owner, owner['method_ids'].index(uid), selected)
        if code is None or item['access'] & 0x528 or (desc == '()I' and _selector(declaration, code) != query):
            continue
        # A peer's own table may contain overrides or errors. Keep it intact and
        # only request the declaration that the original table can dispatch to.
        if 'boom_m' + str(uid) in selection['unprovided_diagnostic_symbols']:
            extra[uid] = item
    if observed is None or not extra or len(known) + len(extra) > limit:
        return None
    try:
        plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                               extra_roots=list(extra.values()))
    except batch.Q.BatchLimitExceeded:
        return None
    # Preserve the observed dependency order even when a new root shares a callee.
    order = {row['UID']: i for i, row in enumerate(seed['original_method_roots'])}
    for key, field in (('original_method_roots', 'UID'), ('calls', 'caller')):
        plan[key].sort(key=lambda row: order.get(row[field], len(order)))
        require([row for row in plan[key] if row[field] in known] == seed[key],
                'Changed original query dependencies')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                constructor_sites=sites, constructor_peer_ids=list(extra))
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _local_reference(raw, field):
    matches = [f for f in raw.fields if (f['name'], f['descriptor']) == (field['name'], field['descriptor'])]
    return len(matches) == 1 and not matches[0]['access'] & 0x48


def _static_factory(item, raw, code, factory, sources, selected, states, getters):
    """Check a no-argument implementation passing this or an instance field plus int flags."""
    if (item['access'] not in (1, 17) or not code or code['handlers']
            or not 6 <= item['Code_length'] <= 11):
        return None
    walker = ENTRY.DIAG.BATCH.Q.B
    ops = list(walker.IR.stream(code['bytes']))
    if (len(ops) not in (4, 5) or ops[0]['opcode'] != 42 or ops[-2]['opcode'] != 184
            or ops[-1]['opcode'] != 176 or ops[-3]['opcode'] not in (2, 3, 4, 5, 6, 7, 8, 16, 17)):
        return None
    argument = 'L' + item['Class'] + ';'
    if len(ops) == 5:
        if ops[1]['opcode'] != 180:
            return None
        field = raw.member(ops[1]['operand']['Constant'])
        argument = field['descriptor']
        if (field['owner'] != item['Class'] or not argument.startswith(('L', '['))
                or not _local_reference(raw, field)):
            return None
    invoke = ops[-2]
    ref = raw.member(invoke['operand']['Constant'])
    suffix = 'I)' + item['descriptor'][2:]
    family = factory['member']
    if (ref['interface'] or (ref['owner'], ref['name']) != (family['owner'], family['name'])
            or not ref['descriptor'].startswith('(')
            or not ref['descriptor'].endswith(suffix)):
        return None
    parameter = ref['descriptor'][1:-len(suffix)]
    if not getters.GETTER.valid_return(argument, parameter, sources=sources, loader=item['origin']['loader']):
        return None
    cls = sources.classes[item['ClassID']]
    edge, missing = walker._resolve(sources, selected, cls, raw, invoke)
    if missing or edge['kind'] != 'selected' or edge['defining_class'] not in states:
        return None
    if edge['defining_class'] != factory['defining_class']:
        return None
    owner = sources.classes[edge['defining_class']]
    if owner['origin'].get('transformed') or owner['origin'].get('generated'):
        return None
    require(owner['name'] == states[owner['id']]['name'] == family['owner']
            and owner['origin']['sha256'] == states[owner['id']]['source_sha256']
            and owner['method_ids'].count(edge['target']) == 1, 'Different static factory class')
    method = sources.raw(owner).methods[owner['method_ids'].index(edge['target'])]
    if method['access'] & 0x50f != 9:
        return None
    return dict(edge, caller=item['UID'])


def _super_bridges(sources, selection, stop, seed, limit):
    """Batch pending covariant bridges that delegate to the same direct superclass."""
    target = stop['target']
    if (limit < 2 or target.get('access') != 0x1041 or target.get('Code_length') != 5
            or len(seed['calls']) != 1 or selection.get('dispatch_rows_pruned') is not False
            or not selection.get('selected_classes')):
        return None
    first = seed['calls'][0]
    parent_id = first.get('direct_superclass')
    if (first.get('kind') != 'selected' or first.get('opcode') != 183 or parent_id is None
            or first.get('defining_class') != parent_id):
        return None

    host = sources.classes[target['ClassID']]
    parent = sources.classes[parent_id]
    states = {s['class_id']: s for s in selection['selected_classes'] if not s.get('diagnostic')}
    for cls in (host, parent):
        state = states.get(cls['id'])
        if not state:
            return None
        require(state['name'] == cls['name'] and state['source_sha256'] == cls['origin']['sha256'],
                'Superclass bridge class changed')
    batch = ENTRY.DIAG.BATCH
    walker = batch.Q.B
    getter = _load('original-field-getter-source')
    selected = selection['selected_methods']
    pending = set(selection['unprovided_diagnostic_symbols'])
    found = {}
    for index, uid in enumerate(host['method_ids']):
        if str(uid) in selected or f'boom_m{uid}' not in pending:
            continue
        item, raw, code = walker._method(sources, host, index, selected)
        if (item['access'] != 0x1041 or item['Code_length'] != 5 or code['handlers']
                or not item['descriptor'].startswith('()L') or code['bytes'][:2] != b'\x2a\xb7'
                or code['bytes'][4] != 0xb0):
            continue
        op = list(walker.IR.stream(code['bytes']))[1]
        edge, missing = walker._resolve(sources, selected, host, raw, op)
        ref = edge['member']
        if (missing or edge['kind'] != 'selected' or edge.get('direct_superclass') != parent_id
                or edge['defining_class'] != parent_id or ref['owner'] != parent['name']
                or ref['interface'] or ref['name'] != item['name'] or not ref['descriptor'].startswith('()L')
                or ref['descriptor'] == item['descriptor'] or f"boom_m{edge['target']}" in pending
                or not getter.valid_return(ref['descriptor'][2:], item['descriptor'][2:],
                                           sources=sources, loader=host['origin']['loader'])):
            continue
        require(uid not in found, 'Repeated superclass bridge')
        found[uid] = item, dict(edge, caller=uid)

    observed = found.pop(target['UID'], None)
    if not observed or not found:
        return None
    require(observed == (target, first), 'Observed superclass bridge changed')
    peers = sorted(found)[:limit - 1]
    plan = batch.partition(sources, selection, stop, max_methods=limit, include_interfaces=True,
                           reuse_virtual_tables=True, reuse_interface_tables=True, follow_final_calls=True,
                           extra_roots=[found[uid][0] for uid in peers])
    require(plan['direct_method_ids'] == [target['UID'], *peers]
            and plan['calls'] == [first, *(found[uid][1] for uid in peers)]
            and not plan['additional_virtual_ids'] and not plan['deferred_UIDs']
            and not plan['virtual_sites'] and not plan['pending_interface_targets'],
            'Unexpected superclass bridge dependencies')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                super_bridges=dict(owner=parent_id, methods=peers, execution_inferred=False))
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _forwarding_site(sources, selection, stop, getters):
    """Reopen the observed interface call and its full installed receiver table."""
    target = stop['target']
    witness = getters.invocation(stop)
    if witness is None:
        return None
    position, location = witness
    host, op = location['original'], location['operation']
    if not op or op['opcode'] != 185:
        return None
    batch = ENTRY.DIAG.BATCH
    selected = selection['selected_methods']
    _, _, raw, _ = batch.Q.V.V._original(sources, host, selected)
    require(host['already_selected_Code'] and (position['UID'], position['PC']) == (host['UID'], op['pc']),
            'Different interface forwarding caller')
    incoming = batch.Q.J._interface_site(sources, selection, batch.Q.V.I._cache(sources), host, raw, op)
    member = incoming['member']
    if (not incoming['site_selected'] or not incoming['table_selected']
            or (member['name'], member['descriptor']) != (target['name'], target['descriptor'])
            or target['ClassID'] not in incoming['groups'].get(target['UID'], ())):
        return None
    require(member == location['member'], 'Different forwarding interface member')
    return incoming


def _pending_forwarders(sources, selection, target, incoming, states, getters):
    selected = selection['selected_methods']
    pending = set(selection['unprovided_diagnostic_symbols'])
    for uid, receivers in incoming['groups'].items():
        if str(uid) in selected or f'boom_m{uid}' not in pending:
            continue
        for cid in receivers:
            if cid not in states:
                continue
            cls = sources.classes[cid]
            if uid not in cls['method_ids'] or not getters.same_source(target['origin'], cls['origin']):
                continue
            require(cls['id'] == cid and states[cid]['source_sha256'] == cls['origin']['sha256']
                    and states[cid]['name'] == cls['name'] and cls['method_ids'].count(uid) == 1,
                    'Different interface forwarding class')
            yield uid, cls


def _interface_forwarders(sources, selection, stop, seed, limit):
    """Match sibling implementations whose callee is already installed."""
    target = stop['target']
    if (limit < 2 or len(seed['calls']) != 1 or seed['calls'][0].get('kind') != 'selected'
            or not target.get('descriptor', '').startswith('()L')
            or selection.get('dispatch_rows_pruned') is not False):
        return None
    first_call = seed['calls'][0]
    bridge = first_call.get('opcode') == 182 and target.get('access') == 0x1041 and target.get('Code_length') == 5
    factory = (first_call.get('opcode') == 184 and target.get('access') in (1, 17)
               and 6 <= target.get('Code_length', 0) <= 11 and not first_call.get('member', {}).get('interface', True))
    if not (bridge or factory) or (factory and not selection.get('selected_classes')):
        return None
    getters = _load('original-int-getter-batch')
    incoming = _forwarding_site(sources, selection, stop, getters)
    if incoming is None:
        return None
    batch = ENTRY.DIAG.BATCH
    selected = selection['selected_methods']
    states = {s['class_id']: s for s in selection.get('selected_classes', ()) if not s.get('diagnostic')}
    found = {}
    walker, member = batch.Q.B, incoming['member']
    for uid, cls in _pending_forwarders(sources, selection, target, incoming, states, getters):
        cid = cls['id']
        item, source, code = walker._method(sources, cls, cls['method_ids'].index(uid), selected)
        if item['descriptor'] != member['descriptor'] or item['name'] != member['name']:
            continue
        if factory:
            call = _static_factory(item, source, code, first_call, sources, selected, states, getters)
            if call is not None:
                require(uid not in found, 'Duplicate factory forwarder')
                found[uid] = item, call
            continue
        if (item['access'] != 0x1041 or item['Code_length'] != 5
                or code['handlers'] or code['bytes'][:2] != b'\x2a\xb6' or code['bytes'][4] != 0xb0):
            continue
        invoke = list(walker.IR.stream(code['bytes']))[1]
        edge, missing = walker._resolve(sources, selected, cls, source, invoke)
        ref = edge['member']
        if (missing or edge['kind'] != 'selected' or edge['defining_class'] != cid
                or ref['owner'] != cls['name'] or ref['interface'] or ref['name'] != member['name']
                or not ref['descriptor'].startswith('()L') or ref['descriptor'] == member['descriptor']):
            continue
        callee, _, _ = walker._method(sources, cls, cls['method_ids'].index(edge['target']), selected)
        if (callee['access'] & 0x50f != 1 or not (cls['access'] | callee['access']) & 16
                or not getters.GETTER.valid_return(ref['descriptor'][2:], member['descriptor'][2:],
                                                   sources=sources, loader=cls['origin']['loader'])):
            continue
        require(uid not in found, 'Duplicate bridge declaration')
        found[uid] = item, dict(edge, caller=uid)
    first = found.pop(target['UID'], None)
    if not first or not found:
        return None
    require(first == (target, seed['calls'][0]), 'Observed forwarder changed')
    peers = sorted(found)[:limit - 1]
    plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                           include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True,
                           extra_roots=[found[uid][0] for uid in peers])
    require(plan['direct_method_ids'] == [target['UID'], *peers]
            and plan['calls'] == seed['calls'] + [found[uid][1] for uid in peers]
            and not plan['additional_virtual_ids'] and not plan['deferred_UIDs']
            and not plan['dispatch_rows_pruned'], 'Unexpected forwarding dependencies')
    mode = 'static-factory-forwarders' if factory else 'covariant-bridges'
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'])
    group = dict(site=incoming['site'], table=incoming['table'], methods=peers, execution_inferred=False)
    plan['static_factory_forwarders' if factory else 'covariant_bridges'] = group
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan, mode


def _super_predicate(sources, selected, cls, uid, parent, call, target):
    """Match an erased predicate that checks its argument and calls a typed super method."""
    walker = ENTRY.DIAG.BATCH.Q.B
    item, raw, code = walker._method(sources, cls, cls['method_ids'].index(uid), selected)
    if (item['access'] != target['access'] or item['name'] != target['name']
            or item['descriptor'] != target['descriptor'] or not code or code.get('handlers')
            or item['Code_length'] != 9 or code['bytes'][:3] != b'\x2a\x2b\xc0'
            or code['bytes'][5] != 183 or code['bytes'][8] != 172 or raw.parent != parent['name']):
        return None
    _, _, cast, invoke, _ = walker.IR.stream(code['bytes'])
    narrowed = 'L' + raw.class_name(cast['operand']['Constant']) + ';'
    if call['member']['descriptor'] != f'({narrowed})Z':
        return None
    edge, _ = walker._resolve(sources, selected, cls, raw, invoke)
    if any(edge.get(k) != call[k] for k in ('direct_superclass', 'defining_class', 'kind', 'target', 'member')):
        return None
    return item, dict(edge, caller=uid)


def _super_predicates(sources, selection, stop, seed, limit):
    """Collect sibling predicate implementations from the observed invokeinterface table."""
    target = stop['target']
    if (target.get('access') not in (0x1001, 0x1041) or target.get('Code_length') != 9
            or target['descriptor'] != '(Ljava/lang/Object;)Z' or not seed['calls']
            or len(seed['original_method_roots']) >= limit or seed['deferred_UIDs']
            or seed['additional_virtual_ids'] or seed['pending_interface_targets']
            or selection.get('dispatch_rows_pruned') is not False or not selection.get('selected_classes')):
        return None
    first = seed['calls'][0]
    parent_id = first.get('direct_superclass')
    if (first.get('opcode') != 183 or first.get('kind') not in ('selected', 'original-code')
            or parent_id is None or first['defining_class'] != parent_id or first['member']['interface']):
        return None
    getters = _load('original-int-getter-batch')
    incoming = _forwarding_site(sources, selection, stop, getters)
    if incoming is None:
        return None
    batch = ENTRY.DIAG.BATCH
    selected = selection['selected_methods']
    states = {s['class_id']: s for s in selection['selected_classes'] if not s.get('diagnostic')}
    found = {}
    parent = sources.classes[parent_id]
    for uid, cls in _pending_forwarders(sources, selection, target, incoming, states, getters):
        pair = _super_predicate(sources, selected, cls, uid, parent, first, target)
        if pair is not None:
            require(uid not in found, 'Repeated predicate declaration')
            found[uid] = pair
    observed = found.pop(target['UID'], None)
    if not observed or not found:
        return None
    require(observed == (target, first), 'Different observed predicate')
    peers = sorted(found)[:limit - len(seed['original_method_roots'])]
    plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                           include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True,
                           extra_roots=[found[uid][0] for uid in peers])
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                super_predicates=dict(site=incoming['site'], table=incoming['table'], owner=parent_id,
                                      delegate=first['target'], methods=peers, execution_inferred=False))
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    require(not plan['dispatch_rows_pruned'] and not plan['deferred_UIDs'] and not plan['pending_interface_targets']
            and [r for r in plan['compiler_requests'] if r['method_id'] not in peers] == seed['compiler_requests']
            and [e for e in plan['calls'] if e['caller'] not in peers] == seed['calls']
            and [e for e in plan['calls'] if e['caller'] in peers] == [found[uid][1] for uid in peers]
            and [r['UID'] for r in plan['original_method_roots'] if r['UID'] in peers] == peers,
            'Unexpected predicate dependencies')
    return plan


def _pending_overrides(sources, selection, target, site, location, getters):
    """Yield each pending declaration once after checking the installed caller and receiver layouts."""
    host, op = location['original'], location['operation']
    dispatch = site['dispatch']
    base = dispatch['symbolic_owner']
    batch = ENTRY.DIAG.BATCH
    walker = batch.Q.B
    selected = selection['selected_methods']
    caller, owner = sources.classes[host['ClassID']], sources.classes[base]
    cp = op['operand']['Constant']
    label = f"boom_batch_call_{host['ClassID']}_{cp}_182"
    table = selection['selected_dispatch_tables'][str(site['table'])]
    require(site == selection['selected_dispatch_sites'][label] and site['label'] == label
            and site['opcode'] == 182 and site['constant'] == cp and site['caller_class'] == caller['id']
            and site['class_sha256'] == caller['origin']['sha256'] and host['UID'] in site['caller_methods']
            and caller['method_ids'].count(host['UID']) == 1 and table['id'] == site['table']
            and table['interface'] is dispatch['interface'] is False and table['diagnostic'] is None
            and table['resolved_method'] == site['resolved_method'], 'Different override site')
    actual, raw, code = walker._method(sources, caller, caller['method_ids'].index(host['UID']), selected)
    require(actual == host and actual['already_selected_Code'] and code
            and op in walker.IR.stream(code['bytes']), 'Changed override caller')
    edge, _ = walker._resolve(sources, selected, actual, raw, op)
    member = dict(owner=owner['name'], name=target['name'], descriptor=target['descriptor'], interface=False)
    slot = dispatch['resolved_index']
    require(edge['kind'] == 'virtual-dispatch' and edge['member'] == member == location['member']
            and edge['defining_class'] == owner['id'] == base and site['descriptor'] == target['descriptor']
            and type(slot) is int and 0 <= slot < len(owner['method_ids'])
            and owner['method_ids'][slot] == edge['target'] == site['resolved_method'],
            'Changed symbolic override declaration')
    states = {s['class_id']: s for s in selection['selected_classes'] if not s.get('diagnostic')}
    pending = set(selection['unprovided_diagnostic_symbols'])
    declarations, receivers = set(), set()
    for row in table['rows']:
        cid, uid = row['receiver'], row['target']
        require(type(cid) is int and cid >= 0 and cid not in receivers, 'Repeated or invalid override receiver')
        receivers.add(cid)
        if (row['error'] or uid is None or cid not in states or str(uid) in selected
                or f'boom_m{uid}' not in pending):
            continue
        cls = sources.classes[cid]
        if uid not in cls['method_ids'] or not getters.same_source(target['origin'], cls['origin']):
            continue
        typ, state = sources.types[cid], states[cid]
        require(cls['id'] == typ['id'] == cid and typ['kind'] == 1
                and (uid == site['resolved_method'] if cid == base else base in typ['ancestors'])
                and cls['name'] == typ['name'] == state['name']
                and typ['defining_loader'] == cls['origin']['loader']
                and cls['origin']['sha256'] == state['source_sha256'] == typ['source_sha256']
                and cls['method_ids'].count(uid) == 1 and uid not in declarations, 'Wrong override owner or layout')
        index = cls['method_ids'].index(uid)
        item, source, code = walker._method(sources, cls, index, selected)
        require(item['name'] == member['name'] and item['descriptor'] == member['descriptor'],
                'Wrong override signature')
        declarations.add(uid)
        yield item, source, index, code


def _override_readers(sources, selection, stop, seed, site, location, limit, *, static_fields=False):
    """Group matching reference readers on an installed invokevirtual table.

    The symbolic declaration's slot belongs to the base class. Each concrete
    implementation has its own slot and can return a more specific field type.
    """
    target, op = stop['target'], location['operation']
    dispatch = site['dispatch']
    base = dispatch['symbolic_owner']
    if (limit < 2 or op['opcode'] != 182 or (base == target['ClassID'] and not static_fields)
            or not target['descriptor'].startswith('()L') or site.get('diagnostic') is not None
            or base != dispatch.get('resolved_owner') or base != dispatch.get('receiver_constraint')
            or selection.get('dispatch_rows_pruned') is not False or seed['calls']):
        return None
    getters = _load('original-int-getter-batch')
    batch = ENTRY.DIAG.BATCH
    selected = _pending_overrides(sources, selection, target, site, location, getters)
    label = site['label']
    found, fields = {}, {}
    states = {s['class_id']: s for s in selection['selected_classes']} if static_fields else {}
    for item, source, index, _ in selected:
        if static_fields:
            slot = getters.GETTER.static_reference(source, source.methods[index], states[item['ClassID']])
            if slot is None:
                continue
            fields[item['UID']] = slot
        elif not getters.GETTER.reader(source, source.methods[index], sources=sources,
                                       public_loader=item['origin']['loader']):
            continue
        found[item['UID']] = item
    if found.pop(target['UID'], None) != target or not found:
        return None
    peers = sorted(found)[:limit - 1]
    plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                           include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True,
                           extra_roots=[found[uid] for uid in peers])
    require(plan['direct_method_ids'] == [target['UID'], *peers] and not plan['calls']
            and not plan['additional_virtual_ids'] and not plan['deferred_UIDs']
            and not plan['dispatch_rows_pruned'], 'Unexpected override reader dependencies')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                override_readers=dict(site=label, table=site['table'], methods=peers, execution_inferred=False))
    if static_fields:
        plan['override_readers']['static_fields'] = [dict(method=uid, **fields[uid])
                                                     for uid in plan['direct_method_ids']]
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _checked_delegate(sources, selection, item, raw, code, erased, result):
    """Recognize aload_0, aload_1, checkcast, invokevirtual, areturn."""
    if (item['access'] != 0x1041 or item['Code_length'] != 9 or code['handlers']
            or code['bytes'][:3] != b'\x2a\x2b\xc0' or code['bytes'][5] != 182 or code['bytes'][8] != 176):
        return None
    walker = ENTRY.DIAG.BATCH.Q.B
    _, _, cast, invoke, _ = walker.IR.stream(code['bytes'])
    narrowed = 'L' + raw.class_name(cast['operand']['Constant']) + ';'
    if narrowed == erased or not sources.assignable(item['origin']['loader'], narrowed, erased):
        return None
    selected = selection['selected_methods']
    edge, _ = walker._resolve(sources, selected, item, raw, invoke)
    ref = edge['member']
    if (edge['kind'] != 'virtual-dispatch' or edge['defining_class'] != item['ClassID']
            or ref['owner'] != item['Class'] or ref['interface'] or ref['name'] != item['name']
            or ref['descriptor'] != f'({narrowed}){result}' or str(edge['target']) in selected):
        return None
    cls = sources.classes[item['ClassID']]
    delegate, _, body = walker._method(sources, cls, cls['method_ids'].index(edge['target']), selected)
    if body is None or delegate['access'] != 1:
        return None
    return delegate['UID']


def _checked_bridges(sources, selection, stop, seed, limit):
    """Group sibling erasure bridges and their typed methods on one installed virtual table."""
    target = stop['target']
    if (limit < 4 or target.get('access') != 0x1041 or target.get('Code_length') != 9
            or len(seed['original_method_roots']) != 2 or len(seed['additional_virtual_ids']) != 1
            or seed['deferred_UIDs'] or seed['pending_interface_targets']
            or selection.get('dispatch_rows_pruned') is not False):
        return None
    signature = re.fullmatch(r'\((L[^;[()]+;)\)(L[^;[()]+;)', target['descriptor'])
    if not signature:
        return None
    getters = _load('original-int-getter-batch')
    witness = getters.invocation(stop)
    if witness is None:
        return None
    position, location = witness
    host, op = location['original'], location['operation']
    if not op or op['opcode'] != 182:
        return None
    require((position['UID'], position['PC']) == (host['UID'], op['pc']), 'Changed checked bridge caller')
    label = f"boom_batch_call_{host['ClassID']}_{op['operand']['Constant']}_182"
    site = selection['selected_dispatch_sites'].get(label)
    if not site or site.get('diagnostic') is not None:
        return None
    dispatch = site['dispatch']
    base = dispatch['symbolic_owner']
    if base == target['ClassID'] or base != dispatch.get('resolved_owner') or base != dispatch.get('receiver_constraint'):
        return None
    pairs = {}
    for item, raw, _, code in _pending_overrides(sources, selection, target, site, location, getters):
        uid = _checked_delegate(sources, selection, item, raw, code, *signature.groups())
        if uid is not None:
            pairs[item['UID']] = item, uid
    first = pairs.pop(target['UID'], None)
    if first is None or not pairs:
        return None
    require(first == (target, seed['additional_virtual_ids'][0]), 'Changed checked bridge target')
    peers = sorted(pairs)[:limit // 2 - 1]
    delegates = [first[1], *(pairs[uid][1] for uid in peers)]
    batch = ENTRY.DIAG.BATCH
    try:
        plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                               include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True,
                               extra_roots=[pairs[uid][0] for uid in peers])
    except batch.Q.BatchLimitExceeded:
        return None
    if (plan['direct_method_ids'] != [target['UID'], *peers] or plan['additional_virtual_ids'] != delegates
            or plan['deferred_UIDs'] or plan['pending_interface_targets'] or plan['required_interface_sites']
            or plan['required_interface_tables'] or len(plan['original_method_roots']) != len(delegates) * 2):
        return None
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                checked_bridges=dict(site=label, table=site['table'], methods=peers, delegates=delegates,
                                     execution_inferred=False))
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    # The dependency walk lists every bridge before its typed body. Check the
    # original pair in that order even when peer roots intervene.
    observed = {target['UID'], first[1]}
    require(not plan['dispatch_rows_pruned'] and len(plan['compiler_requests']) <= limit
            and [r for r in plan['compiler_requests'] if r['method_id'] in observed] == seed['compiler_requests']
            and [e for e in plan['calls'] if e['caller'] in observed] == seed['calls'],
            'Changed original calls or methods during checked bridge expansion')
    return plan


def _fluent_forwarders(sources, selection, stop, seed, limit):
    """Include no-argument methods that call the observed fluent method with a constant."""
    target = stop['target']
    owner = target.get('Class')
    if (limit <= 1 or not owner or target.get('access') != 1 or len(seed['calls']) != 1
            or seed['calls'][0].get('kind') != 'virtual-dispatch'
            or target['descriptor'] not in (f'(F)L{owner};', f'(I)L{owner};')
            or seed['pending_interface_targets'] or selection.get('dispatch_rows_pruned') is not False
            or target['origin'].get('transformed') or target['origin'].get('generated')):
        return None
    setters = _load('original-fluent-setter-batch')
    witness = setters.READERS.invocation(stop)
    if witness is None:
        return None
    position, location = witness
    op = location['operation']
    if not op or op['opcode'] != 182:
        return None
    cid, uid = target['ClassID'], target['UID']
    cls = sources.classes[cid]
    selected = selection['selected_methods']
    require(cls['id'] == cid and cls['name'] == owner and cls['origin'] == target['origin']
            and len(set(cls['method_ids'])) == len(cls['method_ids']) and uid in cls['method_ids'],
            'Different fluent method owner')
    walker = setters.CALLS
    first, raw, _ = walker._method(sources, cls, cls['method_ids'].index(uid), selected)
    require(first == target and seed['direct_method_ids'] == [uid], 'Different fluent method source')
    diagnostics = set(selection['unprovided_diagnostic_symbols'])
    pending = {i for i in cls['method_ids'] if str(i) not in selected and f'boom_m{i}' in diagnostics}
    sites = setters._sites(selection, cls, pending)
    host = location['original']
    label = f"boom_batch_call_{host['ClassID']}_{op['operand']['Constant']}_182"
    if label not in sites.get(uid, ()):
        return None
    anchor = selection['selected_dispatch_sites'][label]
    member = dict(owner=owner, name=target['name'], descriptor=target['descriptor'], interface=False)
    require((host['UID'], op['pc']) == (position['UID'], position['PC'])
            and host['UID'] in anchor['caller_methods'] and host['origin']['sha256'] == anchor['class_sha256']
            and location['member'] == member and anchor['descriptor'] == member['descriptor'],
            'Different fluent method invocation')
    constants = range(11, 14) if target['descriptor'].startswith('(F)') else range(2, 9)
    peers = []
    for slot, candidate in enumerate(cls['method_ids']):
        if candidate == uid or candidate not in sites:
            continue
        method = raw.methods[slot]
        if method['access'] != 1 or method['descriptor'] != f'()L{owner};':
            continue
        code = raw.code(method)
        if not code or code['handlers'] or code['max_locals'] != 1 or code['max_stack'] != 2:
            continue
        # aload_0, iconst/fconst, invokevirtual, areturn
        body = code['bytes']
        if (len(body) != 6 or body[0] != 42 or body[1] not in constants or body[2] != 182 or body[5] != 176
                or raw.member(int.from_bytes(body[3:5], 'big')) != member):
            continue
        require(all(selection['selected_dispatch_sites'][s]['descriptor'] == method['descriptor']
                    for s in sites[candidate]), 'Different forwarder descriptor')
        peers.append(walker._method(sources, cls, slot, selected)[0])
        if len(peers) + 1 == limit:
            break
    if not peers:
        return None
    batch = ENTRY.DIAG.BATCH
    try:
        plan = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                               include_interfaces=True, reuse_interface_tables=True, follow_final_calls=True,
                               extra_roots=peers)
    except batch.Q.BatchLimitExceeded:
        return None
    ids = [uid, *(p['UID'] for p in peers)]
    if (plan['deferred_UIDs'] or plan['additional_virtual_ids'] or plan['pending_interface_targets']
            or plan['required_interface_sites'] or plan['required_interface_tables']
            or any(not r['table_selected'] for r in plan['virtual_sites'])):
        return None
    calls = plan['calls'][1:]
    require(plan['direct_method_ids'] == ids == [m['UID'] for m in plan['original_method_roots']]
            and [c['caller'] for c in calls] == ids[1:]
            and all(c['kind'] == 'virtual-dispatch' and c['PC'] == 2 and c['opcode'] == 182
                    and c['target'] == uid and c['defining_class'] == cid and c['member'] == member for c in calls)
            and [(s['caller'], s['PC'], s['table']) for s in plan['virtual_sites'][1:]]
                == [(i, 2, anchor['table']) for i in ids[1:]], 'Different fluent forwarder dispatch')
    plan.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                fluent_forwarders=dict(site=label, target=uid, methods=ids[1:], execution_inferred=False))
    plan['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, plan)
    return plan


def _expanded(result, batch, mode, limit):
    seed = result['request']
    require(batch['compiler_requests'] == ENTRY.DIAG.REPLAY.requests(result['stop'], batch)
            and batch['compiler_requests'][:len(seed['compiler_requests'])] == seed['compiler_requests']
            and batch['calls'][:len(seed['calls'])] == seed['calls']
            and len(batch['compiler_requests']) <= limit, 'Changed original request during batch expansion')
    return dict(result, request=batch, initial_request=seed, expansion=mode)


def _switch_map(sources, selection, stop, seed, limit):
    """Request an unselected synthetic enum switch initializer with its original reader."""
    if (limit < 2 or not seed.get('inherited_final_calls') or seed.get('virtual_sites')
            or any(c['kind'] != 'selected' for c in seed['calls'])):
        return None
    ordinals = [c for c in seed['calls'] if c.get('inherited_final')
                and (c['member']['name'], c['member']['descriptor']) == ('ordinal', '()I')]
    if not ordinals:
        return None
    batch = ENTRY.DIAG.BATCH
    found = batch.Q.B.enum_switch_initializer(sources, selection, stop['target'], ordinals)
    if found is None:
        return None
    init, switch = found
    loader = init['origin']['loader']

    # Replay the entire original body, including its exception handlers. Never seed array contents.
    try:
        group = batch.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                                extra_roots=[init], follow_final_calls=True)
    except batch.Q.BatchLimitExceeded:
        return None
    if (group['deferred_UIDs'] or group['pending_interface_targets'] or group['virtual_sites']
            or len(group['original_method_roots']) != 2 or any(c['kind'] != 'selected' for c in group['calls'])):
        return None
    require(group['original_method_roots'][1] == dict(init, owner=init['Class'], loader=loader)
            and group['inherited_final_calls'][:len(seed['inherited_final_calls'])] == seed['inherited_final_calls'],
            'Changed enum switch initializer or final call')
    group.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                 implicit_initializer_ids=[init['UID']], initializer_method_ids=[init['UID']], switch_map=switch)
    group['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, group)
    return group


def _callback_contract(sources, host, raw, cp):
    """Only schedule implementation handles with a verified, fixed Java target."""
    symbol = raw.symbol(cp)['InvokeDynamic']
    bootstrap, args = symbol['bootstrap'], symbol['arguments']
    if (bootstrap.get('owner') != LAMBDA.STATIC.C.BOOTSTRAP or bootstrap.get('name') != 'metafactory'
            or len(args) != 3):
        return None
    consumer = LAMBDA.primitive_callback(sources, host, raw, cp, symbol, void_only=True)
    if consumer is not None:
        return 'consumer', consumer
    handle = LAMBDA.STATIC.C.handle(raw, args[1])
    kind = handle['reference_kind']
    if kind == 9 and host['access'] & 0x200 and handle['owner'] == host['name']:
        declared = [m for m in raw.methods if (m['name'], m['descriptor']) ==
                    (handle['name'], handle['descriptor'])]
        if len(declared) != 1 or not declared[0]['access'] & 2:
            return None
        plan = LAMBDA._private_interface(sources, host, raw, cp)
        require(plan is not None and plan['implementation'] == handle, 'Different private interface handle')
        return 'private-interface', plan
    if kind != 6:
        return None
    try:
        plan = LAMBDA.STATIC.site(sources, host, cp)
    except ValueError:
        # Optional discovery can encounter a valid bootstrap outside the
        # supported conversion profiles. Leave its original edge for linking.
        return None
    LAMBDA.STATIC.verify_contract(sources, plan)
    require(plan['implementation'] == handle, 'Different static implementation handle')
    return 'static', plan


def _callback_target(sources, selected, caller, op, kind, plan):
    """Bind one occurrence, including a shared constant, to the original implementation."""
    cp = op['operand']['Constant']
    origin = dict(method=caller['UID'], name=caller['name'], descriptor=caller['descriptor'],
                  code_sha256=caller['Code_SHA256'], pc=op['pc'])
    occurrences = LAMBDA.STATIC.instructions(plan) if kind == 'static' else [plan['source_instruction']]
    require(plan['constant'] == cp and occurrences.count(origin) == 1
            and plan['host']['class_id'] == caller['ClassID']
            and plan['binding_label'] == f"boom_batch_call_{caller['ClassID']}_{cp}_186",
            'Different original factory caller or constant')
    member = plan['implementation_member']
    owner = sources.classes[member['class_id']]
    uid = member['method']
    require(owner['method_ids'].count(uid) == 1 and owner['id'] == member['class_id'],
            'Ambiguous callback implementation')
    item, _, code = ENTRY.DIAG.CODE._method(sources, owner, owner['method_ids'].index(uid), selected)
    private = kind == 'private-interface'
    require(code and item['access'] == member['access'] and
            (item['access'] & 0x53f == 2 and owner['id'] == caller['ClassID'] if private else item['access'] & 8)
            and item['origin']['sha256'] == member['class_sha256'] and item['Code_SHA256'] == member['code_sha256']
            and (item['Class'], item['name'], item['descriptor']) ==
            (member['owner'], member['name'], member['descriptor']),
            'Different callback implementation')
    return item


def _callback_dependencies(sources, selection, stop, seed, limit, *, prefetch=False):
    """Walk nested factories and ordinary callees together before asking for machine code."""
    if seed['deferred_UIDs'] or not any(e.get('kind') == 'invokedynamic' for e in seed['calls']):
        return None
    diag, batch = ENTRY.DIAG, seed
    selected = selection['selected_methods']
    observed = {r['method_id'] for r in seed['compiler_requests'][:seed['demand_count']]} if prefetch else set()
    contracts, callers, implementations = {}, {}, {}
    nested, retained, queued, consumers = [], [], [], []
    seen, kinds = set(), set()
    follow_interfaces = prefetch
    while True:
        methods = {m['UID']: m for m in batch['original_method_roots']}
        extra = {}
        for edge in batch['calls']:
            if edge['kind'] != 'invokedynamic':
                continue
            uid, pc = edge['caller'], edge['PC']
            if uid in observed or (uid, pc) in seen:
                continue
            seen.add((uid, pc))
            caller = methods[uid]
            host = sources.classes[caller['ClassID']]
            if uid not in callers:
                require(host['method_ids'].count(uid) == 1, 'Ambiguous original factory caller')
                item, raw, code = diag.CODE._method(sources, host, host['method_ids'].index(uid), selected)
                require(code and caller == dict(item, owner=item['Class'], loader=item['origin']['loader']),
                        'Changed factory caller Code')
                body = code['bytes']
                callers[uid] = raw, body, {op['pc']: op for op in diag.CODE.IR.stream(body)}
            raw, body, ops = callers[uid]
            cp, op = edge['operand']['Constant'], ops.get(pc)
            require(op and op['opcode'] == edge['opcode'] == 186 and op['operand'] == edge['operand']
                    and body[pc:op['next']] == b'\xba' + cp.to_bytes(2, 'big') + b'\0\0',
                    'Different original invokedynamic instruction')
            key = host['id'], cp
            if key not in contracts:
                contracts[key] = _callback_contract(sources, host, raw, cp)
            if contracts[key] is None:
                continue
            kind, plan = contracts[key]
            target = _callback_target(sources, selected, caller, op, kind, plan)
            dest = target['UID']
            require(implementations.setdefault(dest, target) == target, 'Conflicting callback targets')
            if target['already_selected_Code']:
                if dest not in retained:
                    retained.append(dest)
            elif dest not in methods:
                extra[dest] = target
                if kind == 'consumer' and dest not in consumers:
                    consumers.append(dest)
            kinds.add(kind)
            nested.append(dict(caller=uid, operation=op, contract=plan, observed=False))
        if not extra:
            # Walk pending interface implementations only after the callback
            # prefix fits. A large table must not displace that prefix.
            if follow_interfaces or not nested or not batch.get('pending_interface_targets'):
                break
            expanded = _new_interface(sources, selection, stop, batch, limit)
            if expanded is None:
                break
            require(expanded['original_method_roots'][:len(methods)] == batch['original_method_roots']
                    and expanded['calls'][:len(batch['calls'])] == batch['calls'],
                    'Interface expansion changed the callback prefix')
            batch, follow_interfaces = expanded, True
            continue
        if len(methods) + len(extra) > limit:
            return None
        roots = [{k: v for k, v in m.items() if k not in ('owner', 'loader')}
                 for m in batch['original_method_roots'][1:]]
        try:
            expanded = diag.BATCH.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                                            follow_final_calls=True, extra_roots=[*roots, *extra.values()],
                                            include_interfaces=follow_interfaces,
                                            reuse_interface_tables=follow_interfaces)
        except diag.BATCH.Q.BatchLimitExceeded:
            return None
        require(expanded['original_method_roots'][:len(methods)] == batch['original_method_roots']
                and expanded['calls'][:len(batch['calls'])] == batch['calls']
                and set(extra) <= {m['UID'] for m in expanded['original_method_roots']},
                'Callback expansion changed earlier methods or lost an implementation')
        queued.extend(extra)
        batch = expanded
    if not nested:
        return None
    if prefetch:
        return _extend_virtual_prefetch(sources, selection, stop, seed, batch, nested, limit)
    batch = dict(batch, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                 entry=stop['actual_observation'], nested_factories=nested, factories_installed=False,
                 consumer_method_ids=consumers, callback_method_ids=queued, retained_callback_method_ids=retained)
    batch['compiler_requests'] = diag.REPLAY.requests(stop, batch)
    mode = 'captured-void-consumers' if kinds == {'consumer'} else 'callback-dependencies'
    return batch, mode


def _extend_virtual_prefetch(sources, selection, stop, seed, expanded, nested, limit):
    """Append verified bodies without promoting a future factory into the demand plan."""
    diag = ENTRY.DIAG
    rows = seed['compiler_requests']
    added = expanded['original_method_roots'][len(rows):]
    if not added or expanded['deferred_UIDs'] or expanded['pending_interface_targets']:
        return None
    known = {c['class_id'] for c in selection['selected_classes'] if not c.get('diagnostic')}
    if any(root['ClassID'] not in known for root in added):
        return None
    active = _load('original-entry-class-batch')
    if not active._active_uses(diag, sources, selection, added) <= known:
        return None
    batch = dict(seed, **expanded, prefetched_factories=nested)
    updated = diag.REPLAY.requests(stop, batch)
    require(updated[:len(rows)] == rows and [r['method_id'] for r in rows[seed['demand_count']:]]
            == seed['prefetched_method_ids'], 'Callback prefetch changed the original batch')
    if len(updated) > limit or len(diag.REPLAY._partitions(updated)) != 1:
        return None
    return dict(batch, compiler_requests=updated, prefetched_method_ids=[
        r['method_id'] for r in updated[seed['demand_count']:]]), 'virtual-callback-prefetch'


def _iterator_extension(sources, selection, result, limit):
    """Carry an iterator read through an existing dependency walk, including delegated predicates."""
    seed, stop = result['request'], result['stop']
    target = stop['target']
    if (target.get('name') != 'hasNext' or target.get('descriptor') != '()Z'
            or target['access'] & 0x50a or not seed['calls'] or seed['deferred_UIDs']
            or seed.get('pending_interface_targets') or len(seed['compiler_requests']) >= limit):
        return None
    batch = _iterator_companion(sources, selection, stop, limit, include_interfaces=False)
    if batch is None or batch['pending_interface_targets'] or batch['deferred_UIDs']:
        return None
    uid = batch['loop_companion']['target']
    if (len(batch['original_method_roots']) != len(seed['original_method_roots']) + 1
            or any(m['UID'] == uid for m in seed['original_method_roots'])):
        return None

    # The walker visits explicit roots before their dependencies. Removing
    # only next() must recover the original walk, including every receiver.
    for field, key in (('original_method_roots', 'UID'), ('compiler_requests', 'method_id'),
                       ('calls', 'caller'), ('virtual_sites', 'caller'),
                       ('verified_interface_calls', 'caller'), ('dispatch_sources', 'caller')):
        if [row for row in batch[field] if row[key] != uid] != seed[field]:
            return None
    if any(site['caller'] == uid and not site['table_selected']
           for site in batch['virtual_sites'] + batch['verified_interface_calls']):
        return None
    require(batch['compiler_requests'] == ENTRY.DIAG.REPLAY.requests(stop, batch)
            and len(batch['compiler_requests']) <= limit and not batch['dispatch_rows_pruned']
            and not batch['loop_companion']['execution_inferred'], 'Invalid iterator extension')
    return dict(result, request=batch, initial_request=seed, expansion='iterator-loop')


def _group_methods(sources, selection, result, read_class, limit):
    """Group verified dependencies and matching original method bodies."""
    if result['kind'] != 'bytecode':
        return result
    seed, stop = result['request'], result['stop']
    target = stop['target']
    callbacks = _callback_dependencies(sources, selection, stop, seed, limit)
    if callbacks is not None:
        batch, mode = callbacks
        return _expanded(result, batch, mode, limit)
    queries = _constructor_queries(sources, selection, stop, seed, limit)
    if queries is not None:
        mode = 'constructor-predicates' if target['descriptor'] == '()Z' else 'constructor-selectors'
        return _expanded(result, queries, mode, limit)
    predicates = _super_predicates(sources, selection, stop, seed, limit)
    if predicates is not None:
        return dict(result, request=predicates, initial_request=seed, expansion='super-predicates')
    checked = _checked_bridges(sources, selection, stop, seed, limit)
    if checked is not None:
        return dict(result, request=checked, initial_request=seed, expansion='checked-bridges')
    loop = _iterator_extension(sources, selection, result, limit)
    if loop is not None:
        return loop
    interfaces = bool(seed['calls']) and all(edge.get('kind') == 'interface-dispatch' for edge in seed['calls'])
    if not seed['deferred_UIDs'] and seed.get('pending_interface_targets') and (interfaces or len(seed['original_method_roots']) > 1):
        batch = _new_interface(sources, selection, stop, seed, limit)
        return result if batch is None else _expanded(result, batch, 'new-interface', limit)
    if any(row['status'] == 'retained' for row in seed.get('dispatch_sources', ())):
        virtual = _load('original-entry-virtual-lookahead')
        batch = virtual.complete_retained(ENTRY.DIAG, sources, selection, stop, seed, limit)
        if batch is not None:
            return _expanded(result, batch, 'retained-dependencies', limit)
    if len(seed['original_method_roots']) != 1 or seed['deferred_UIDs'] or seed['additional_virtual_ids']:
        return result
    if (limit > 1 and selection.get('selected_classes') and selection.get('selected_dispatch_tables')
            and any(c.get('kind') == 'virtual-dispatch'
                    and c.get('member', {}).get('descriptor', '').startswith('([L') for c in seed['calls'])):
        registrations = _load('original-array-registration-batch')
        batch = registrations.expand_overrides(sources, selection, stop, seed, max_methods=limit)
        if batch is not None:
            return _expanded(result, batch, 'registration-overrides', limit)
        batch = registrations.expand(sources, selection, stop, seed, max_methods=limit)
        if batch is not None:
            return _expanded(result, batch, 'array-registrations', limit)
    switch = _switch_map(sources, selection, stop, seed, limit)
    if switch is not None:
        return _expanded(result, switch, 'enum-switch-map', limit)
    forwarders = _fluent_forwarders(sources, selection, stop, seed, limit)
    if forwarders is not None:
        return _expanded(result, forwarders, 'fluent-forwarders', limit)
    bridges = _super_bridges(sources, selection, stop, seed, limit)
    if bridges is not None:
        return _expanded(result, bridges, 'super-bridges', limit)
    forwarding = _interface_forwarders(sources, selection, stop, seed, limit)
    if forwarding is not None:
        batch, mode = forwarding
        return _expanded(result, batch, mode, limit)
    if len(seed['calls']) == 1 and seed['calls'][0].get('kind') == 'inherited-or-special-resolution':
        batch = _indexed_readers(sources, selection, stop, seed, limit)
        if batch is not None:
            return _expanded(result, batch, 'indexed-readers', limit)
        batch = _int_forwarders(sources, selection, stop, seed, limit)
        if batch is not None:
            return _expanded(result, batch, 'int-forwarders', limit)
    if (limit > 1 and not seed['calls'] and target.get('name') == 'hasNext'
            and target['descriptor'] == '()Z' and not target['access'] & 0x50a):
        batch = _iterator_companion(sources, selection, stop, limit)
        if batch is not None:
            return _expanded(result, batch, 'iterator-loop', limit)
    array_length = target['Code_length'] == 6 and target['descriptor'] == '()I'
    field_path = (target['Code_length'] == 8 and target['descriptor'].startswith('()')
                  and target['descriptor'] != '()V' and selection.get('selected_classes'))
    if not seed['calls'] and (array_length or field_path):
        readers = _load('original-dispatch-readers')
        batch = readers.expand(sources, selection, stop, seed, limit)
        mode = 'field-path-readers' if field_path else 'dispatch-readers'
        return result if batch is None else _expanded(result, batch, mode, limit)
    if not seed['calls'] and target['Code_length'] == 1 and target['descriptor'].endswith(')V'):
        overrides = _load('original-empty-override-batch')
        batch = overrides.expand(sources, selection, stop, seed, limit)
        return result if batch is None else _expanded(result, batch, 'empty-overrides', limit)
    setter = not seed['calls'] and target['Code_length'] in (7, 9, 12)
    converted = (target['Code_length'] == 10 and len(seed['calls']) == 1
                 and seed['calls'][0].get('kind') == 'selected' and seed['calls'][0].get('opcode') == 184)
    if ((setter or converted) and target.get('Class')
            and target['descriptor'].endswith(')L' + target['Class'] + ';')):
        setters = _load('original-fluent-setter-batch')
        batch = setters.expand(sources, selection, stop, seed, limit)
        return result if batch is None else _expanded(result, batch, 'fluent-setters', limit)
    forward = interfaces and len(seed['calls']) == 1
    conditional = (not seed['calls'] and target['Code_length'] in (15, 16, 17)
                   and target['descriptor'] == '()Ljava/lang/String;' and target['access'] == 1)
    if not (forward or conditional) and target['Code_length'] not in (3, 4, 5, 8):
        return result
    location = stop.get('context_location') or {}
    static_reader = (limit > 1 and target['Code_length'] == 4 and target['descriptor'].startswith('()L')
                     and target['access'] & 7 in (1, 4) and not seed['calls'] and selection.get('selected_classes'))
    if (conditional or target['Code_length'] == 5 or static_reader) and not seed['calls'] and stop.get('failures'):
        witness = _load('original-int-getter-batch').invocation(stop)
        if witness is None:
            return result
        _, location = witness
    op = location.get('operation') or {}
    opcode = op.get('opcode')
    if opcode not in (182, 185):
        return result
    host = location['original']
    constant = op['operand']['Constant'] if opcode == 182 else op['operand']['Interface']['constant']
    label = f"boom_batch_call_{host['ClassID']}_{constant}_{opcode}"
    site = selection['selected_dispatch_sites'].get(label)
    if not site or host['UID'] not in site['caller_methods']:
        return result
    uid, cid = target['UID'], target['ClassID']
    cls = sources.classes[cid]
    require(cls['method_ids'].count(uid) == 1, 'Expected an unambiguous original method')
    raw = sources.raw(cls)
    method = raw.methods[cls['method_ids'].index(uid)]
    if forward and opcode == 185:
        batch = _forwarded_interface(sources, selection, stop, seed, site, limit)
        if batch is None:
            return result
        if 'loop_companion' in batch:
            mode = 'interface-loop'
        else:
            mode = 'forwarded-interface-retained' if 'forwarded_work' in batch else 'forwarded-interface'
    elif conditional and opcode == 185:
        returns = _load('original-class-return-batch')
        getters = _load('original-int-getter-batch')
        member = location.get('member') or {}
        if (not member.get('interface') or member['name'] != target['name']
                or member['descriptor'] != target['descriptor'] or site['caller_class'] != host['ClassID']
                or site['class_sha256'] != host['origin']['sha256'] or site['descriptor'] != target['descriptor']
                or site['constant'] != constant or not getters.same_source(cls['origin'], target['origin'])
                or getters._target(selection, label, site, cid, opcode) != uid
                or returns.enum_string_choice(raw, raw.code(method)) is None):
            return result
        peers = getters._peers(selection, sources.classes, cid, site)
        if not peers or limit == 1:
            return result
        table = selection['selected_dispatch_tables'][str(site['table'])]
        receivers = {cid, *peers}
        pairs = {(r['receiver'], r['target']) for r in table['rows'] if r['receiver'] in receivers}
        group = returns.discover(sources, selection, target, table_id=site['table'],
                                 max_methods=limit, enum_receivers=pairs)
        roots = group['original_method_roots']
        require(roots[:1] == seed['original_method_roots'], 'Changed observed enum method')
        if len(roots) == 1:
            return result
        batch = dict(seed, original_method_roots=roots, direct_method_ids=[m['UID'] for m in roots],
                     enum_string_choices=group['enum_string_choices'], retained_tables=group['retained_tables'],
                     untouched_targets=group['untouched_targets'],
                     already_selected_targets=group['already_selected_targets'])
        batch['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, batch)
        mode = 'enum-string-choices'
    elif static_reader and opcode == 182 and raw.code(method)['bytes'][:1] == b'\xb2':
        batch = _override_readers(sources, selection, stop, seed, site, location, limit, static_fields=True)
        return result if batch is None else _expanded(result, batch, 'static-reference-readers', limit)
    elif target['Code_length'] in (3, 4) and not seed['calls']:
        returns = _load('original-class-return-batch')
        descriptor = target['descriptor']
        if (descriptor not in (returns.DESCRIPTOR, returns.STRING_DESCRIPTOR)
                or method['access'] & 0x528 or site['diagnostic'] is not None
                or site['descriptor'] != descriptor or site['opcode'] != opcode
                or site['label'] != label or site['constant'] != constant
                or site['caller_class'] != host['ClassID'] or site['class_sha256'] != host['origin']['sha256']
                or returns.literal(raw, raw.code(method), descriptor=descriptor) is None):
            return result
        table = selection['selected_dispatch_tables'].get(str(site['table']))
        if (not table or table['interface'] != (opcode == 185)
                or table['resolved_method'] != site['resolved_method']
                or not any(row['target'] == uid and not row['error'] for row in table['rows'])):
            return result
        group = returns.discover(sources, selection, target, table_id=site['table'], max_methods=limit)
        roots = group['original_method_roots']
        require(roots[:1] == seed['original_method_roots'], 'Changed observed literal return')
        batch = dict(seed, original_method_roots=roots, direct_method_ids=[m['UID'] for m in roots],
                     literal_returns=group.get('string_returns', group.get('class_returns')),
                     retained_tables=group['retained_tables'], untouched_targets=group['untouched_targets'],
                     already_selected_targets=group['already_selected_targets'])
        batch['compiler_requests'] = ENTRY.DIAG.REPLAY.requests(stop, batch)
        mode = 'literal-return'
    elif target['Code_length'] == 5 and not seed['calls']:
        overrides = _override_readers(sources, selection, stop, seed, site, location, limit)
        if overrides is not None:
            return _expanded(result, overrides, 'override-readers', limit)
        getters = _load('original-int-getter-batch')
        if (getters.GETTER.reader(raw, method) is None
                or getters._target(selection, label, site, cid, opcode) != uid):
            return result
        batch = getters.expand(stop, seed, selection, sources.classes, read_class,
                               max_methods=limit, peer_classes=None)
        mode = 'field-reader'
    elif (opcode == 182 and target['name'] == 'close' and target['descriptor'] == '()V'
          and site['dispatch']['symbolic_owner'] == cid == site['dispatch']['resolved_owner']
          and site['resolved_method'] == uid and [e['kind'] for e in seed['calls']] ==
          ['inherited-or-special-resolution', 'selected']
          and [e['opcode'] for e in seed['calls']] == [182, 184]
          and len(seed['virtual_sites']) == 1 and seed['virtual_sites'][0]['table_selected']):
        releases = _load('original-release-batch')
        if not releases._shape(raw, raw.code(method)):
            return result
        batch = releases.prepare(sources, selection, stop, max_methods=limit, limit_peers=True)
        mode = 'release'
    else:
        return result
    return _expanded(result, batch, mode, limit)


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1, max_methods=512, namespace=None,
            on_lambda_methods=None, resolution_replay=None):
    """Route a dynamic call to its original bootstrap protocol before resolving method bodies."""
    require(runs, 'Expected a Main report')
    first = next(iter(runs.values()))
    dynamic = None
    if first['observation']['process_exit'] == 86:
        words = _invocation_site(ENTRY.DIAG.ROUTE.rows(first['report'])['main'], assembly)
        if words and words[-1] == 182:
            arrays = _load('original-entry-array-access')
            cid = words[2]
            require(0 <= cid < len(sources.classes), 'Invalid invokevirtual host')
            if sources.classes[cid]['name'] == arrays.HOST:
                return arrays.prepare(sources, selection, runs, owner, assembly, read_class, argc=argc)
        if words and words[-1] == 186:
            dynamic = words
    if not dynamic:
        result = ENTRY.prepare(sources, selection, runs, owner, assembly, read_class,
                               argc=argc, max_methods=max_methods, namespace=namespace)
        if first['observation']['process_exit'] != 86:
            return result
        if any('generated' in loc for loc in result['stop']['class_failure_locations'].values()):
            return result
        return _group_methods(sources, selection, result, read_class, max_methods)

    # A class initializer can report an outer Main context while the
    # diagnostic names the record's own invokedynamic instruction.
    _, _, cid, _, cp, _ = dynamic
    require(0 <= cid < len(sources.classes), 'Invalid dynamic call owner')
    host = sources.raw(sources.classes[cid])
    if (getattr(host, 'parent', None) == 'java/lang/Record'
            and host.symbol(cp)['InvokeDynamic']['bootstrap']['owner'] == 'java/lang/runtime/ObjectMethods'):
        records = _load('original-entry-record-batch')
        return records.prepare(sources, selection, runs, owner, assembly, read_class, argc=argc)

    failures = first['observation'].get('class_failures', {}).get('rows', ())
    comparator = None
    if sources.classes[cid].get('name') == 'java/util/Comparator':
        dynamic_site = host.symbol(cp)['InvokeDynamic']
        module = _load('original-comparator-factory-source')
        if dynamic_site['bootstrap'] == module.ALT and dynamic_site['descriptor'] in module.OVERLOADS:
            comparator = module
    initializing = any(failure['class_id'] == cid for failure in failures)
    bound = bool(failures) and host.symbol(cp)['InvokeDynamic']['descriptor'].startswith('(L')
    if not comparator and (bound or initializing):
        factories = _load('original-entry-package-lambda')
        if bound and factories.matches(sources, sources.classes[cid], cp, bound=True):
            return factories.prepare_bound(sources, selection, runs, owner, assembly, read_class,
                                           argc=argc, max_methods=max_methods)
        if initializing and factories.matches(sources, sources.classes[cid], cp):
            return factories.prepare(sources, selection, runs, owner, assembly, read_class,
                                     argc=argc, max_methods=max_methods)
    # A static helper can create an IntFunction while a different class is initializing.
    if not comparator and failures and (initializing
            or host.symbol(cp)['InvokeDynamic']['descriptor'] == '()Ljava/util/function/IntFunction;'):
        constructors = _load('original-entry-constructor-factory')
        if constructors.matches(sources, sources.classes[cid], cp):
            return constructors.prepare(sources, selection, runs, owner, assembly, read_class,
                                        cid=cid, cp=cp, argc=argc, max_methods=max_methods, namespace=namespace)

    nested = _load('original-nested-suppliers')
    site = LAMBDA.factory_site(first['observation']['original_Context'], failures,
                               sources=sources, selection=selection)
    if not comparator and nested.receiver_bound(sources, selection, site):
        return nested.prepare(sources, selection, runs, owner, assembly, argc=argc, max_methods=max_methods)

    stop = _lambda_stop(sources, selection, runs, owner, assembly, read_class, argc, site, cid, cp, comparator)
    if comparator:
        # The bodies already exist. Only the shared serializable factory is missing.
        return dict(kind='serializable-comparator', stop=stop, routing=stop['routing'], native=None,
                    request=None)
    options = {} if on_lambda_methods is None else dict(on_methods=on_lambda_methods)
    if resolution_replay is not None:
        options['replay'] = resolution_replay
    request = LAMBDA.prepare(sources, selection, stop, max_methods=max_methods, **options)
    kind = {LAMBDA.PRIVATE_KIND: 'private-interface-lambda',
            LAMBDA.OPERATOR_KIND: 'unbound-binary-operator',
            LAMBDA.INTEGER_KIND: 'integer-function'}.get(stop['next_source_kind'], 'static-lambda')
    if request.get('factory_only'):
        return dict(kind=kind + '-factory', stop=stop, routing=stop['routing'], request=request, native=None)
    verified = LAMBDA.D.REPLAY._verified_rows(stop, request, prefetch=on_lambda_methods is not None)
    require(request['compiler_requests'] == verified, 'Lambda implementation requests differ from their original methods')
    return dict(kind=kind, stop=stop, routing=stop['routing'], request=request, native=None)


def _lambda_stop(sources, selection, runs, owner, assembly, read_class, argc, site, cid, cp, comparator=None):
    baseline = None
    receipts = {}
    for tag, receipt, observation, report in ENTRY._entries(runs, 86, argc):
        fields = ENTRY.DIAG.ROUTE.rows(report)
        require(not fields['distinct'] and fields['main'] == observation['main_source_row']
                == observation['first_diagnostic_row'], 'Different process and Main factory reports')
        failures = LAMBDA.factory_failures(observation, sources=sources, selection=selection)
        identity = observation['actual_build'], observation['actual_PE'], fields, failures
        if baseline is None:
            baseline = identity
            resolver = comparator or LAMBDA
            stop = resolver.resolve(report, observation, receipt, owner, assembly, sources, selection)
        else:
            require(identity == baseline, 'Factory evidence differs across runs')
        receipts[tag] = receipt

    if failures:
        # The failed class can differ from the owner of the executing constructor.
        locations = ENTRY._locations(sources.classes, selection, failures, read_class)
        location = locations[site['class_id']]
        require(all(locations[row['class_id']] == location for row in failures
                    if row['depth'] == site['depth']), 'Different bytecode in shared initializer failures')
        require(stop['site'] == site and location['original'] == stop['caller']['original']
                and location['operation'] == stop['caller']['operation']
                and location['original']['ClassID'] == cid
                and location['operation']['operand']['Constant'] == cp,
                'Nested factory differs from the original class or linked diagnostic')
        stop['class_failure_locations'] = locations
    return dict(stop, corroboration=receipts)


def _callback_stop(sources, selection, runs, owner, assembly, read_class, argc):
    require(runs and sha256(assembly.encode('ascii')).hexdigest() == owner['assembly_sha256'],
            'Expected original callback reports and diagnostic assembly')
    first = next(iter(runs.values()))
    observation = first['observation']
    failures = observation.get('class_failures', {}).get('rows', ())
    site = LAMBDA.factory_site(observation['original_Context'], failures,
                               sources=sources, selection=selection)
    words = _invocation_site(ENTRY.DIAG.ROUTE.rows(first['report'])['main'], assembly)
    require(words and words[-1] == 186, 'Expected a stopped invokedynamic instruction')
    stop = _lambda_stop(sources, selection, runs, owner, assembly, read_class, argc, site,
                        words[2], words[4])
    require(stop['next_source_kind'] == LAMBDA.STATIC_KIND, 'Expected a static callback factory')
    return stop


def compile_callbacks(sources, selection, runs, owner, assembly, read_class, *, batches, known,
                      diagnostic_symbols, read_assembly, open_coff, work, compiler_options,
                      assembly_options, max_batches, max_methods, argc=1, on_batch=None, before_batch=None):
    """Continue the observed static factory through verified dependency and compilation rounds."""
    stop = _callback_stop(sources, selection, runs, owner, assembly, read_class, argc)
    loop = _load('original-callback-loop')
    queue = loop.Queue(LAMBDA, sources, selection, stop, batches, known=known,
                       diagnostic_symbols=diagnostic_symbols, read_assembly=read_assembly, open_coff=open_coff)
    result = loop.compile_queue(queue, work=work, compiler_options=compiler_options,
                                assembly_options=assembly_options, max_batches=max_batches,
                                max_methods=max_methods, on_batch=on_batch, before_batch=before_batch)
    return dict(result, stop=stop, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'])


def admit_callbacks(sources, selection, runs, owner, assembly, read_class, *, projection, methods, units,
                    known, diagnostic_symbols, namespace, records, factory_units, failure_symbol,
                    checked, symbols, save_data, argc=1):
    """Select the executable callback paths and preserve deferred receiver diagnostics."""
    stop = _callback_stop(sources, selection, runs, owner, assembly, read_class, argc)
    return _load('original-callback-admission').project(
        LAMBDA, sources, selection, stop, assembly, projection, methods, units, known=known,
        diagnostic_symbols=diagnostic_symbols, namespace=namespace, records=records,
        factory_units=factory_units, failure_symbol=failure_symbol, checked=checked, symbols=symbols,
        save_data=save_data)


def callback_objects(sources, selection, runs, owner, assembly, read_class, *, batches, known,
                     diagnostic_symbols, read_assembly, save_data, argc=1):
    """Replay the same launch evidence when joining earlier precompilations before linking."""
    stop = _callback_stop(sources, selection, runs, owner, assembly, read_class, argc)
    return _load('original-callback-imports').project(
        LAMBDA, sources, selection, stop, batches, known=known, diagnostic_symbols=diagnostic_symbols,
        read_assembly=read_assembly, diagnostics=assembly, save_data=save_data)


def lambda_schedule(sources, selection, runs, owner, assembly, read_class, *, previously_requested=(),
                    argc=1, max_methods=512, namespace=None, paired_batches=(), read_assembly=None):
    """Plan the current callback graph independently of the compiler's per-process budget.

    Prior requests can suppress duplicate work within one walk. When a walk
    changes its dependencies, only paired methods can suppress compilation.
    Neither path grants code, object or runtime admission.
    """
    rows, layers, deferred = [], [], []
    reachability = _load('original-replay-reachability')
    replay, unresolved = None, None
    paired_batches = tuple(paired_batches)
    if paired_batches:
        require(runs and callable(read_assembly) and not previously_requested, 'Expected paired callback evidence only')
        first = next(iter(runs.values()))['observation']
        for source, _ in paired_batches:
            require(all(source[k] == first[k] for k in ('actual_build', 'actual_PE')),
                    'Cached methods belong to another entry image')
        replay = reachability.Replay(sources, paired_batches, read_assembly)

    def collect(fresh):
        layers.append(len(fresh))
        rows.extend(fresh)

    try:
        route = prepare(sources, selection, runs, owner, assembly, read_class, argc=argc,
                        max_methods=max_methods, namespace=namespace, on_lambda_methods=collect, resolution_replay=replay)
    except LAMBDA.DependencyLimit as limit:
        require(limit.deferred and len(rows) == max_methods, 'Incomplete callback prefix')
        deferred = limit.deferred
    except reachability.PendingDefinition as pending:
        # Compile the original Code staged so far. Its resolution bindings
        # may stop execution before the class would have been initialized.
        require(replay is not None and rows and len(rows) <= max_methods, 'Expected a staged class dependency')
        unresolved = pending.detail
    else:
        demand = (route.get('request') or {}).get('compiler_requests', ())
        require(rows and len(rows) == len(demand) and
                {r['method_id']: r for r in rows} == {r['method_id']: r for r in demand},
                'Expected a validated callback request')
    index = {r['method_id']: r for r in rows}
    require(len(rows) == len(index) and not index.keys() & set(deferred)
            and len(deferred) == len(set(deferred)), 'Duplicate staged or deferred method')
    previous = {r['method_id']: r for r in previously_requested}
    require(len(previous) == len(previously_requested) and all(index.get(k) == v for k, v in previous.items()),
            'Earlier requests differ from current original Code')
    proofs, failures = {}, []
    if replay is not None:
        previous = {uid: index[uid] for uid in replay.scheduled(rows)}
        proofs = {uid: replay.proofs[uid] for uid in previous if uid in replay.proofs}
        failures = replay.failed
    fresh = [r for r in rows if r['method_id'] not in previous]
    return dict(compiler_requests=fresh, layers=layers, previous_method_ids=list(previous),
                scheduled_method_ids=list(index), deferred_UIDs=deferred, resolution_flows=proofs,
                prior_failures=failures, unresolved_class=unresolved,
                dependency_walk_complete=not deferred and unresolved is None,
                linked=False, executed=False, actual_graph_installed=False,
                runtime_admission_complete=False)


def precompile_lambda(sources, selection, runs, owner, assembly, read_class, *, previously_requested=(),
                      argc=1, max_methods=512, namespace=None, paired_batches=(), read_assembly=None,
                      **compiler_options):
    """Compile only new methods, keeping every part and diagnostic outside runtime admission."""
    plan = lambda_schedule(sources, selection, runs, owner, assembly, read_class,
                           previously_requested=previously_requested, argc=argc, max_methods=max_methods,
                           namespace=namespace, paired_batches=paired_batches, read_assembly=read_assembly)
    compiler = LAMBDA.D.REPLAY
    groups = compiler._partitions(plan['compiler_requests'])
    compilation = None
    if len(groups) == 1:
        compilation = compiler._compile_rows(groups[0], read_class=read_class, **compiler_options)
    elif groups:
        compilation = compiler.compile_partitions(groups, read_class=read_class, plan=plan, **compiler_options)
    return dict(plan, compilation=compilation, compiler_invocations=len(groups))


def compile_entry(sources, selection, runs, owner, assembly, read_class, *, compiler, lock, jdk, ir, work,
                  classes, workers=1, argc=1, max_methods=512, namespace=None, prefetch=None):
    """Prepare a Main stop and compile its original Java dependencies in one invocation.

    Preserve the demand plan for installation. Speculative bodies must be
    admitted separately. Other stop protocols retain their dedicated handlers.
    """
    diag = ENTRY.DIAG
    require(type(max_methods) is int and 1 <= max_methods <= diag.REPLAY.MAX_REQUESTS, 'Invalid batch limit')
    route = prepare(sources, selection, runs, owner, assembly, read_class, argc=argc,
                    max_methods=max_methods, namespace=namespace)
    package_batch = None
    if route['kind'] in ('bound-package-factory', 'package-instance-factory'):
        package_batch = route['request']
    elif route['kind'] in ('unbound-binary-operator', 'unbound-binary-operator-factory'):
        declaration = route['stop']['factories'][0]['contract']['implementation_member']
        if not declaration['access'] & 1:
            # A cached declaration alone cannot satisfy a virtual call. The
            # receiver table can also expand a previously factory-only route.
            package = _load('original-entry-package-lambda')
            package_batch = package.operator_batch(sources, selection, route['stop'], read_class, max_methods=max_methods)
    if package_batch is not None:
        batch = package_batch
        if batch.get('factory_only'):
            return dict(route=route, batch=batch, compilation=None)
        if prefetch is not None:
            lookahead = _load('original-entry-callback-lookahead')
            hit = lookahead.reuse(diag, dict(route, request=batch), prefetch, compiler=compiler,
                                  lock=lock, jdk=jdk, ir=ir, classes=classes, read_class=read_class)
            if hit is not None:
                return dict(route=route, batch=batch, compilation=hit)
        result = diag.REPLAY._compile_rows(batch['compiler_requests'], compiler=compiler, lock=lock,
                                           jdk=jdk, ir=ir, work=work, classes=classes,
                                           read_class=read_class, workers=workers)
        return dict(route=route, batch=batch, compilation=dict(result, compiler_invocations=1,
                    reused_method_ids=[], implementation_ids=batch['implementation_ids'],
                    implementation_observed=False, factories_installed=False, dispatch_emitted=False))
    if route['kind'] in ('integer-function', 'static-lambda', 'private-interface-lambda', 'unbound-binary-operator'):
        batch = route['request']
        if prefetch is not None:
            lookahead = _load('original-entry-callback-lookahead')
            hit = lookahead.reuse(diag, route, prefetch, compiler=compiler, lock=lock, jdk=jdk, ir=ir,
                                  classes=classes, read_class=read_class)
            if hit is not None:
                return dict(route=route, batch=batch, compilation=hit)
        # On a miss, replay the observed site and compile the whole verified
        # dependency set. Factory-only routes never request another Code body.
        first = next(iter(runs.values()))
        compiled = LAMBDA.compile_batch(
            route['stop'], batch, report=first['report'], observation=first['observation'],
            receipt=first['receipt'], owner=owner, assembly=assembly, sources=sources, selection=selection,
            max_methods=max_methods, compiler=compiler, lock=lock, jdk=jdk, ir=ir, work=work,
            classes=classes, read_class=read_class, workers=workers, prefetch_initializers=True)
        batch = compiled.pop('replay_batch', batch)
        return dict(route=route, batch=batch, compilation=dict(compiled, compiler_invocations=1, reused_method_ids=[]))
    if route['kind'] != 'bytecode':
        return dict(route=route, batch=None, compilation=None)
    request = route['request']
    if 'selected_classes' in selection:
        classes_batch = _load('original-entry-class-batch')
        request = classes_batch.expand(diag, sources, selection, route['stop'], request, max_methods)
    lookahead = _load('original-entry-callback-lookahead')
    batch = lookahead.expand(diag, LAMBDA.STATIC.C, sources, selection, route['stop'], request, max_methods)
    if batch.get('virtual_lookahead_sites') and len(batch['compiler_requests']) < max_methods:
        future = _callback_dependencies(sources, selection, route['stop'], batch, max_methods, prefetch=True)
        if future is not None:
            batch, _ = future
    if prefetch is not None:
        hit = lookahead.reuse(diag, dict(route, request=batch), prefetch, compiler=compiler, lock=lock,
                              jdk=jdk, ir=ir, classes=classes, read_class=read_class, selection=selection)
        if hit is not None:
            return dict(route=route, demand=request, batch=batch, compilation=hit)
    compiled = diag.REPLAY.compile_batch(route['stop'], batch, compiler=compiler, lock=lock, jdk=jdk, ir=ir,
                                         work=work, classes=classes, read_class=read_class, workers=workers,
                                         max_methods=max_methods)
    return dict(route=route, demand=request, batch=batch, compilation=compiled)


def compile_entry_objects(sources, selection, runs, owner, assembly, read_class, *,
                          assembler, object_work, known, diagnostics, artifact, checked, read_coff,
                          progress=None, prefetched_machine=None, **options):
    """Compile or reuse the observed entry and qualify objects in one launch step.

    On a virtual hit, an optional pinned machine receipt supplies paired
    objects for the current demand only. Source-only hits and callbacks
    retain their separate admission paths.
    """
    result = compile_entry(sources, selection, runs, owner, assembly, read_class, **options)
    compiled = result['compilation']
    if compiled is None:
        return dict(result, machine=None, demand_objects=None)
    if compiled.get('reused_method_ids'):
        require(compiled['compiler_invocations'] == 0 and compiled['reused_method_ids'] ==
                [row['method_id'] for row in result['batch']['compiler_requests']], 'Partial entry cache hit')
        if prefetched_machine is not None and result['route']['kind'] == 'bytecode':
            pairing = _load('original-replay-assembly')
            selected = pairing.reuse_entry(result, prefetched_machine, known=known, diagnostics=diagnostics,
                                            artifact=artifact, checked=checked, read_coff=read_coff)
            return dict(result, machine=None, demand_objects=selected, reused_machine=prefetched_machine)
        return dict(result, machine=None, demand_objects=None)
    pairing = _load('original-replay-assembly')
    objects = pairing.assemble_entry(result, assembler=assembler, work=object_work,
                                     known=known, diagnostics=diagnostics, artifact=artifact,
                                     checked=checked, read_coff=read_coff, progress=progress)
    pending = result['batch'].get('unindexed_dispatch')
    deferred = result['batch'].get('deferred_interfaces')
    if pending is not None or deferred is not None:
        replay = _load('original-replayed-dispatch')
    resolutions = ()
    if deferred is not None or (pending is not None and compiled['candidate']['missing_class_call_sites']):
        objects['interface_resolutions'] = replay.confirm_resolutions(
            sources, compiled['candidate'], objects['machine'], deferred, lambda ref: checked(ref).read_bytes())
        resolutions = objects['interface_resolutions']['calls']
    if pending is not None:
        objects['replayed_dispatch'] = replay.confirm_discovery(
            sources, selection, compiled['candidate']['original_methods'], objects['machine']['units'], pending,
            resolution_calls=resolutions)
    return dict(result, **objects)
