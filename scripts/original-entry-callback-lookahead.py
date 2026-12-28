"""Precompile Java bodies referenced beyond verified initialization stops.

A future factory instruction is a source dependency, not an observed call.
Factory implementations use exact declarations. An adjacent virtual operator
may contribute an unbound declaration in the same package and source archive.
Retained virtual calls have a separate receiver-table check.
No class, bootstrap adapter, dispatch choice or diagnostic is installed here.
"""
from hashlib import sha256
import json
from pathlib import Path


def _target(diag, constants, sources, selected, host, raw, cp):
    symbol = raw.symbol(cp)['InvokeDynamic']
    expected = dict(reference_kind=6, owner=constants.BOOTSTRAP, name='metafactory',
                    descriptor=constants.DESCRIPTOR, interface=False)
    if symbol['bootstrap'] != expected:
        return None
    args = symbol['arguments']
    if (len(args) != 3 or not all(type(i) is int and 0 < i < len(raw.cp) and raw.cp[i] for i in args)
            or tuple(raw.cp[i][0] for i in args) != (16, 15, 16)):
        return None
    impl = constants.handle(raw, args[1])
    kind = impl['reference_kind']
    interface = bool(host['access'] & 0x200)
    if (impl['owner'] != host['name'] or impl['interface'] != interface
            or kind not in (5, 6, 8, 9) or (kind == 8) != (impl['name'] == '<init>')
            or impl['name'] == '<clinit>'):
        return None
    slots = [i for i, m in enumerate(raw.methods)
             if (m['name'], m['descriptor']) == (impl['name'], impl['descriptor'])]
    if len(slots) != 1:
        return None
    target, _, code = diag.CODE._method(sources, host, slots[0], selected)
    flags = target['access']
    if not code or bool(flags & 8) != (kind == 6):
        return None
    if kind == 5 and (interface or not (host['access'] & 16 or flags & (2 | 16))):
        return None
    if kind == 9 and not (interface and flags & 2):
        return None
    if kind == 8 and interface:
        return None
    return target


def _sites(diag, constants, sources, selection, stop, *, virtual=None):
    pending = set(selection.get('unprovided_diagnostic_symbols', ()))
    selected = selection['selected_methods']
    sites = {}
    for failure in stop.get('failures', ()):
        location = stop['class_failure_locations'][failure['class_id']]
        if 'generated' in location:
            continue
        root = location['original']
        uid, at = failure['UID'], failure['PC']
        host = sources.classes[root['ClassID']]
        diag.require(uid == root['UID'] and host['method_ids'].count(uid) == 1,
                     'Different failed initializer caller')
        caller, raw, body = diag.CODE._method(sources, host, host['method_ids'].index(uid), selected)
        diag.require(caller == root and caller['already_selected_Code'] and body,
                     'Unverified initializer caller')
        code = body['bytes']
        ops = iter(diag.CODE.IR.stream(code))
        observed = next((op for op in ops if op['pc'] == at), None)
        diag.require(observed is not None and observed == location['operation'],
                     'Changed initialization failure location')
        for op in ops:
            if virtual is not None and op['opcode'] in (182, 185):
                virtual.record(host, raw, uid, at, op)
            if op['opcode'] != 186:
                continue
            cp = op['operand']['Constant']
            label = f"boom_batch_call_{host['id']}_{cp}_186"
            if label not in pending:
                continue
            pc = op['pc']
            diag.require(label not in selection['selected_function_sha256']
                         and code[pc:op['next']] == bytes((186,)) + cp.to_bytes(2, 'big') + bytes(2),
                         'Changed pending bootstrap or instruction')
            if label not in sites:
                target = _target(diag, constants, sources, selected, host, raw, cp)
                sites[label] = dict(label=label, target=target, occurrences=[], observed=False)
            sites[label]['occurrences'].append(dict(caller=uid, PC=pc, after_PC=at))
    return list(sites.values())


def _enum_forwarders(diag, sources, selection, stop, request, scheduled, room):
    """Find siblings that vary only the enum constant passed to one virtual call."""
    root = stop['target']
    host, uid = root['Class'], root['UID']
    origin = root['origin']
    if (not room or root['access'] != 1 or root['descriptor'] != f'(I)L{host};'
            or root['Code_length'] != 9 or origin['loader'] != 'vanilla-application'
            or not origin.get('source_id') or origin.get('transformed') or origin.get('generated')
            or not selection.get('selected_classes') or selection.get('dispatch_rows_pruned') is not False
            or request.get('pending_interface_targets')):
        return []
    sites = [s for s in request.get('virtual_sites', ()) if s['caller'] == uid]
    if len(sites) != 1 or sites[0]['PC'] != 5:
        return []
    cls = sources.classes[root['ClassID']]
    ids, selected = cls['method_ids'], selection['selected_methods']
    diag.require(cls['id'] == root['ClassID'] and cls['name'] == host and cls['origin'] == origin
                 and len(ids) == len(set(ids)) and uid in ids, 'Different enum forwarder owner')
    first, raw, body = diag.CODE._method(sources, cls, ids.index(uid), selected)
    diag.require(first == root, 'Changed enum forwarder source')

    # aload_0, getstatic, iload_1, invokevirtual, areturn
    def operands(code):
        if not code or code['handlers'] or (code['max_stack'], code['max_locals']) != (3, 2):
            return None
        data = code['bytes']
        if len(data) == 9 and data[:2] == bytes((42, 178)) and data[4:6] == bytes((27, 182)) and data[8] == 176:
            return int.from_bytes(data[2:4], 'big'), int.from_bytes(data[6:8], 'big')

    pair = operands(body)
    if not pair:
        return []
    field, call = map(raw.member, pair)
    name = field['owner']
    descriptor = f'L{name};'
    if ('interface' in field or field['descriptor'] != descriptor or call['owner'] != host
            or call.get('interface') is not False or call['descriptor'] != f'({descriptor}I)L{host};'):
        return []
    diag.require(sites[0]['member'] == call and sites[0]['site'] == f"boom_batch_call_{cls['id']}_{pair[1]}_182",
                 'Changed enum forwarder dispatch')
    enum = sources.lookup(origin['loader'], name)
    if (not enum or enum['origin']['loader'] != origin['loader'] or enum['origin'].get('source_id') != origin['source_id']
            or enum['origin'].get('generated') or enum['origin'].get('transformed') or not enum['access'] & 0x4000
            or not any(row['class_id'] == enum['id'] for row in selection['selected_classes'])):
        return []
    declared = sources.raw(enum)
    diag.require(enum == sources.classes[enum['id']] and declared.name == enum['name'] == name
                 and declared.access == enum['access'], 'Changed enum class')
    constants = {f['name'] for f in declared.fields if f['access'] == 0x4019 and f['descriptor'] == descriptor}
    if field['name'] not in constants:
        return []
    constants.remove(field['name'])
    peers = []
    for slot, method in enumerate(raw.methods):
        if (ids[slot] in scheduled or str(ids[slot]) in selected or method['access'] != root['access']
                or method['descriptor'] != root['descriptor']):
            continue
        candidate = operands(raw.code(method))
        if not candidate or candidate[1] != pair[1]:
            continue
        other = raw.member(candidate[0])
        if other['name'] not in constants or other != dict(field, name=other['name']):
            continue
        constants.remove(other['name'])
        peers.append(diag.CODE._method(sources, cls, slot, selected)[0])
        if len(peers) == room:
            break
    return peers


def expand(diag, constants, sources, selection, stop, request, limit):
    """Keep the demand batch unchanged and bound the extra work by the same limit."""
    direct = diag.REPLAY.requests(stop, request)
    diag.require(direct == request['compiler_requests'] and len(direct) <= limit,
                 'Changed demand batch or invalid method budget')
    virtual = None
    if (len(direct) < limit and selection.get('selected_dispatch_sites')
            and selection.get('selected_classes') and not selection.get('dispatch_rows_pruned')):
        virtual = diag._load('original-entry-virtual-lookahead').RetainedCalls(diag, selection)
    sites = _sites(diag, constants, sources, selection, stop, virtual=virtual)
    scheduled = {row['method_id'] for row in direct}
    extra = {}
    for site in sites:
        target = site['target']
        if target is None or target['already_selected_Code'] or target['UID'] in scheduled:
            continue
        diag.require(extra.setdefault(target['UID'], target) == target, 'Conflicting callback declarations')

    # Prefer the observed request when a speculative dependency tree cannot fit.
    room = limit - len(direct)
    candidates = list(extra.values())[:room]
    peers = not candidates and room > 0
    if peers:
        candidates = _enum_forwarders(diag, sources, selection, stop, request, scheduled, room)
    roots = [{k: v for k, v in item.items() if k not in ('owner', 'loader')}
             for item in request['original_method_roots'][1:]]
    states = {k: request[k] for k in ('required_class_states', 'required_initializers') if k in request}
    dispatch = dict(include_interfaces=True, reuse_interface_tables=True) if states or peers else {}
    while candidates:
        try:
            combined = diag.BATCH.partition(sources, selection, stop, max_methods=limit, reuse_virtual_tables=True,
                                             follow_final_calls=True, extra_roots=[*roots, *candidates], **dispatch)
        except diag.BATCH.Q.BatchLimitExceeded:
            candidates = candidates[:len(candidates) // 2]
            continue
        combined.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'])
        rows = diag.REPLAY.requests(stop, combined)
        diag.require(rows[:len(direct)] == direct and combined['calls'][:len(request['calls'])] == request['calls']
                     and {m['UID'] for m in candidates} <= {r['method_id'] for r in rows[len(direct):]},
                     'Lookahead changed demand order or lost a method')
        if len(diag.REPLAY._partitions(rows)) != 1:
            candidates = candidates[:len(candidates) // 2]
            continue
        if peers:
            ids = [m['UID'] for m in candidates]
            uid = stop['target']['UID']
            site, = [s for s in request['virtual_sites'] if s['caller'] == uid]
            call, = [c for c in request['calls'] if c['caller'] == uid]
            diag.require([r['method_id'] for r in rows[len(direct):]] == ids
                         and combined['calls'][len(request['calls']):] == [dict(call, caller=i) for i in ids]
                         and [s for s in combined['virtual_sites'] if s['caller'] in ids]
                         == [dict(site, caller=i) for i in ids], 'Enum forwarder changed virtual dispatch')
            combined['enum_forwarders'] = dict(caller=uid, site=site['site'], methods=ids, execution_inferred=False)
            if virtual is not None:
                host = sources.classes[stop['target']['ClassID']]
                callers = virtual.forwarder_sites(sources, host, candidates)
                if callers:
                    combined['virtual_lookahead_sites'] = callers
        return dict(combined, **states, compiler_requests=rows, lookahead_sites=sites, demand_count=len(direct),
                    prefetched_method_ids=[r['method_id'] for r in rows[len(direct):]],
                    factories_installed=False)
    demand = dict(request, lookahead_sites=sites, demand_count=len(direct), prefetched_method_ids=[])
    if virtual is None:
        return demand
    virtual.follow_selected(sources, stop, demand)
    return virtual.expand(sources, stop, demand, limit)


def _later_classes(diag, sources, selected, failure):
    """Follow direct class references after a verified outer <clinit> instruction."""
    cid, uid, at = failure['class_id'], failure['UID'], failure['PC']
    if cid >= len(sources.classes) or cid < 0:
        return
    host = sources.classes[cid]
    if not host or uid not in host['method_ids']:
        # A class can fail inside another class's constructor.
        return
    origin = host['origin']
    if (origin.get('generated') or origin.get('transformed') or not origin.get('source_id')
            or origin['loader'] != 'vanilla-application'):
        return
    diag.require(host['id'] == cid and host['method_ids'].count(uid) == 1,
                 'Ambiguous outer initializer')
    caller, raw, body = diag.CODE._method(sources, host, host['method_ids'].index(uid), selected)
    if not caller['already_selected_Code'] or caller['name'] != '<clinit>':
        return
    diag.require(body and caller['descriptor'] == '()V' and caller['access'] & 8,
                 'Invalid outer initializer')
    ops = iter(diag.CODE.IR.stream(body['bytes']))
    diag.require(any(op['pc'] == at for op in ops), 'Invalid outer initializer PC')
    for op in ops:
        opcode = op['opcode']
        if opcode not in (178, 179, 184, 187):
            continue
        cp = op['operand']['Constant']
        name = raw.class_name(cp) if opcode == 187 else raw.member(cp)['owner']
        if name == host['name'] or name.startswith('['):
            continue
        cls = sources.lookup(origin['loader'], name)
        if not cls:
            continue
        other = cls['origin']
        if (other.get('generated') or other.get('transformed') or other['loader'] != origin['loader']
                or other.get('source_id') != origin['source_id']):
            continue
        diag.require(cls['name'] == name and sources.classes[cls['id']] == cls, 'Class lookup changed')
        yield cls, op['pc']


def _adjacent_operator(diag, constants, sources, selection, stop, pending):
    """Find an unbound binary operator immediately following a verified factory.

    The declaration is useful for compilation even when a subclass may override
    it. Receiver selection remains the responsibility of the virtual call.
    """
    caller = stop.get('caller')
    if not caller or not pending:
        return None
    root, op = caller['original'], caller['operation']
    host = sources.classes[root['ClassID']]
    origin = host['origin']
    if (op['opcode'] != 186 or origin.get('generated') or origin.get('transformed')
            or origin['loader'] != 'vanilla-application' or not origin.get('source_id')):
        return None
    selected = selection['selected_methods']
    uid = root['UID']
    diag.require(host['method_ids'].count(uid) == 1, 'Ambiguous factory caller')
    actual, raw, body = diag.CODE._method(sources, host, host['method_ids'].index(uid), selected)
    diag.require(root == actual and actual['already_selected_Code'] and body
                 and (uid, op['pc']) == (stop['site']['UID'], stop['site']['PC']),
                 'Changed factory caller or stop')
    ops = iter(diag.CODE.IR.stream(body['bytes']))
    diag.require(next((o for o in ops if o['pc'] == op['pc']), None) == op,
                 'Changed factory instruction')
    peer = next(ops, None)
    if not peer or peer['opcode'] != 186:
        return None
    cp, pc = peer['operand']['Constant'], peer['pc']
    label = f"boom_batch_call_{host['id']}_{cp}_186"
    if label not in pending or cp == op['operand']['Constant']:
        return None
    diag.require(pc == op['next'] and body['bytes'][pc:peer['next']] == b'\xba' + cp.to_bytes(2, 'big') + bytes(2)
                 and label not in selection['selected_function_sha256'], 'Invalid adjacent factory')
    target = operator_declaration(diag, constants, sources, selection, host, raw, cp)
    if target is None or target['already_selected_Code']:
        return None
    return dict(label=label, source=host['id'], method=uid, PC=pc, after_PC=op['pc'],
                target=target, observed=False, virtual_declaration=True, dispatch_resolved=False)


def operator_declaration(diag, constants, sources, selection, host, raw, cp):
    """Resolve the Java declaration for an uncaptured T::merge(T) method reference.

    The receiver is the first SAM argument. The declaration can enter the
    compiler queue while overrides still require full invokevirtual dispatch.
    """
    origin = host['origin']
    if (origin.get('generated') or origin.get('transformed') or raw.name != host['name']
            or origin['loader'] != 'vanilla-application' or not origin.get('source_id')):
        return None
    symbol = raw.symbol(cp)['InvokeDynamic']
    if (symbol['name'] != 'apply' or symbol['descriptor'] != '()Ljava/util/function/BinaryOperator;'
            or symbol['bootstrap'] != dict(reference_kind=6, owner=constants.BOOTSTRAP, name='metafactory',
                                           descriptor=constants.DESCRIPTOR, interface=False)):
        return None
    args = symbol['arguments']
    if (len(args) != 3 or not all(type(i) is int and 0 < i < len(raw.cp) and raw.cp[i] for i in args)
            or tuple(raw.cp[i][0] for i in args) != (16, 15, 16)):
        return None
    member = constants.handle(raw, args[1])
    name = member['owner']
    ref = 'L' + name + ';'
    if (member['reference_kind'] != 5 or member['interface'] or member['name'].startswith('<')
            or name.startswith('[') or name.rpartition('/')[0] != host['name'].rpartition('/')[0]
            or member['descriptor'] != f'({ref}){ref}'
            or constants.method_type(raw, args[0]) != '(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;'
            or constants.method_type(raw, args[2]) != f'({ref}{ref}){ref}'):
        return None
    cls = sources.lookup(origin['loader'], name)
    if not cls or cls['access'] & 0x200:
        return None
    other = cls['origin']
    if (other.get('generated') or other.get('transformed') or other['loader'] != origin['loader']
            or other.get('source_id') != origin['source_id']):
        return None
    diag.require(cls['name'] == name and sources.classes[cls['id']] == cls, 'Operator class lookup changed')
    slots = [i for i, m in enumerate(sources.raw(cls).methods)
             if (m['name'], m['descriptor']) == (member['name'], member['descriptor'])]
    if len(slots) != 1:
        return None
    target, _, code = diag.CODE._method(sources, cls, slots[0], selection['selected_methods'])
    if not code or target['access'] & 0x50a:
        return None
    return target


def initializer_batch(diag, constants, sources, selection, stop, request, assembly, limit):
    """Append original callback bodies only. The observed factory plan stays separate."""
    direct = diag.REPLAY._verified_rows(stop, request)
    diag.require(direct == request['compiler_requests'] and len(direct) <= limit <= diag.REPLAY.MAX_REQUESTS,
                 'Changed factory demand or invalid method budget')
    if len(direct) == limit:
        return request
    selected = selection['selected_methods']
    pending = set(selection.get('unprovided_diagnostic_symbols', ()))
    adjacent = _adjacent_operator(diag, constants, sources, selection, stop, pending)
    if adjacent is None and len(stop['failures']) < 2:
        return request
    # Selection can still list symbols whose diagnostic stubs have already been retired.
    active = {m[1] for m in diag.STUBS.STUB.finditer(assembly) if m[1].endswith('_186') and m[1] in pending}
    visited, sites, extra = set(), {}, {}
    scheduled = {r['method_id'] for r in direct}
    if adjacent and adjacent['label'] in active and adjacent['target']['UID'] not in scheduled:
        sites[adjacent['label']] = adjacent
        extra[adjacent['target']['UID']] = adjacent['target']
    for failure in stop['failures']:
        if failure['depth'] >= stop['site']['depth']:
            continue
        for cls, outer_pc in _later_classes(diag, sources, selected, failure):
            cid = cls['id']
            if cid in visited:
                continue
            visited.add(cid)
            for slot, uid in enumerate(cls['method_ids']):
                if selected.get(str(uid), {}).get('name') != '<clinit>':
                    continue
                init, raw, body = diag.CODE._method(sources, cls, slot, selected)
                diag.require(body and init['already_selected_Code'] and init['descriptor'] == '()V'
                             and init['access'] & 8, 'Invalid selected initializer')
                for op in diag.CODE.IR.stream(body['bytes']):
                    if op['opcode'] != 186:
                        continue
                    cp, pc = op['operand']['Constant'], op['pc']
                    label = f'boom_batch_call_{cid}_{cp}_186'
                    if label not in active or label in sites:
                        continue
                    diag.require(label not in selection['selected_function_sha256']
                                 and body['bytes'][pc:op['next']] == b'\xba' + cp.to_bytes(2, 'big') + bytes(2),
                                 'Changed pending initializer callback')
                    target = _target(diag, constants, sources, selected, cls, raw, cp)
                    if not target or target['already_selected_Code'] or target['UID'] in scheduled:
                        continue
                    method = target['UID']
                    if method not in extra and len(extra) == limit - len(direct):
                        continue
                    diag.require(extra.setdefault(method, target) == target, 'Conflicting initializer callbacks')
                    sites[label] = dict(label=label, source=cid, method=uid, PC=pc, outer_PC=outer_pc,
                                        outer_method=failure['UID'], selected=True, observed=False, target=target)
    if not extra:
        return request
    roots = [dict(t, loader=t['origin']['loader'], owner=t['Class']) for t in extra.values()]
    batch = dict(request, original_method_roots=request['original_method_roots'] + roots)
    rows = diag.REPLAY._verified_rows(stop, batch)
    diag.require(rows[:len(direct)] == direct, 'Speculation changed factory demand')
    if len(diag.REPLAY._partitions(rows)) != 1:
        return request
    return dict(batch, compiler_requests=rows, lookahead_sites=list(sites.values()), demand_count=len(direct),
                prefetched_method_ids=list(extra), speculative_methods_only=True)


def _prefetched_rows(requests, plan):
    rows = plan['compiler_requests']
    count = plan['demand_count']
    if type(count) is not int or not 0 < count < len(rows):
        return False
    future = rows[count:]
    index = {row['method_id']: row for row in future}
    return (bool(requests) and len({row['method_id'] for row in rows}) == len(rows)
            and len({row['method_id'] for row in requests}) == len(requests)
            and list(index) == plan['prefetched_method_ids']
            and all(index.get(row['method_id']) == row for row in requests))


def _matching_rows(requests, plan, factories):
    """Match a later factory by binding, implementation and complete Code identity."""
    if not _prefetched_rows(requests, plan):
        return False
    wanted = {row['method_id'] for row in requests}
    observed = {(item['contract']['binding_label'], item['contract']['implementation_member']['method'])
                for item in factories if item['observed']}
    return any((item['label'], target['UID']) in observed and target['UID'] in wanted
               and not item['observed'] and not target['already_selected_Code']
               for item in plan['lookahead_sites'] if (target := item['target']))


def reuse(diag, route, prefetch, *, compiler, lock, jdk, ir, classes, read_class, selection=None):
    """Revalidate cached assembly for a newly observed call against the original classes.

    The caller supplies a pinned source receipt and the same artifact checker
    used for fresh inputs. No prior dispatch selection or linked object is reused.
    """
    source_ref, checked = prefetch
    source = json.loads(checked(source_ref).read_bytes())
    require = diag.require
    require(source['verified'] and source['Source_only'] and not source['failed_methods']
            and not source['linked'] and not source['executed'] and not source['actual_graph_installed'],
            'Expected a verified unlinked replay')
    plan = json.loads(checked(source['plan']).read_bytes())
    stop, request = route['stop'], route['request']
    if route['kind'] == 'bytecode':
        rows = diag.REPLAY.requests(stop, request)
        require(rows == request['compiler_requests'], 'Changed bytecode requests')
        if not _prefetched_rows(rows, plan):
            return None
        site = diag._load('original-entry-virtual-lookahead').matching_site(stop, selection, plan)
        if site is None:
            return None
        binding = dict(virtual_site=site, entry=request['entry'], actual_build=request['actual_build'],
                       actual_PE=request['actual_PE'], demand_count=request['demand_count'])
    else:
        rows = diag.REPLAY._verified_rows(stop, request)
        require(rows == request['compiler_requests'], 'Changed callback implementation requests')
        if not _matching_rows(rows, plan, stop['factories']):
            return None
        binding = dict(implementation_ids=request['implementation_ids'])
    pins = {Path(ref['path']): ref for ref in source['inputs']}
    require(len(pins) == len(source['inputs']), 'Duplicate source paths in replay')
    report_path = checked(source['report'])
    emitted = report_path.parent
    invocation = json.loads(checked(pins[emitted.parent / 'compiler.json']).read_bytes())
    expected = [str(Path(compiler).resolve()), '--lock', str(lock), '--jdk-base', str(jdk), '--ir', str(ir),
                '--requests', str(checked(source['requests'])), '--output', str(emitted)]
    if invocation['argv'][:-2] != expected or invocation['argv'][-2] != '--workers':
        return None
    for path in (Path(compiler).resolve(), Path(lock), Path(jdk), Path(ir) / 'summary.json'):
        require(path in pins and checked(pins[path]) == path, 'Missing or changed replay input')
    original = json.loads(checked(source['requests']).read_bytes())
    require(original == plan['compiler_requests'] and source['prefetched_method_ids'] == plan['prefetched_method_ids']
            and plan['actual_build'] == source['actual_build'] and plan['actual_PE'] == source['actual_PE'],
            'Changed prefetch batch')
    report = json.loads(report_path.read_bytes())
    files = {}

    def read_assembly(ref):
        path = emitted / ref['path']
        require(path.parent == emitted and path in pins and path not in files,
                'Unknown or repeated precompiled method')
        data = checked(pins[path]).read_bytes()
        require(ref['digest']['size'] == len(data) and ref['digest']['sha256'] == sha256(data).hexdigest(),
                'Different precompiled assembly')
        files[path] = pins[path]
        return data.decode('utf8').replace('\r\n', '\n')

    previous = diag.REPLAY.SOURCE.qualify(report, original, classes, read_class, read_assembly)
    require(previous['original_methods'] == source['original_methods'] and not previous['failed_methods']
            and previous['missing_class_call_sites'] == source['missing_class_call_sites'],
            'Different original lookahead compilation')
    by_id = {m['UID']: m for m in previous['original_methods']}
    chosen = [by_id[row['method_id']] for row in rows]
    methods = {m['UID'] for m in chosen}
    sites = [site for site in previous['missing_class_call_sites'] if site['UID'] in methods]
    selected = dict(previous, original_methods=chosen, missing_class_call_sites=sites)
    assemblies = [files[emitted / f"method-{m['UID']}.asm"] for m in chosen]
    return dict(candidate=selected, assemblies=assemblies, source=source_ref, **binding,
                reused_method_ids=[m['UID'] for m in chosen], compiler_invocations=0,
                factories_installed=False, dispatch_emitted=False, implementation_observed=False)
