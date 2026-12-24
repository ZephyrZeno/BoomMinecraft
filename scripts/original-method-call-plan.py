"""Build a complete linked-call check for a replay with direct and late-bound invokes."""
import hashlib
import importlib.util
from collections import Counter
from pathlib import Path


_spec = importlib.util.spec_from_file_location('linked_call_source', Path(__file__).with_name('original-entry-call-batch.py'))
SOURCE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SOURCE)
IR = SOURCE.IR


def _load(name):
    spec = importlib.util.spec_from_file_location('linked_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = _load('original-dispatch-callers-linked')
CONCAT = _load('verify-batch-concat')
SUPER = _load('original-inherited-super-calls')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def plan(method, calls, sites, selected):
    """Keep each PC even when multiple invocations use the same constant-pool entry."""
    return _plan(method, calls, sites, selected, {})


def batch(methods, calls, sites, previous, added):
    """Resolve calls between replayed methods without treating them as older entries."""
    return _batch(methods, calls, sites, previous, added, frozenset())


def expanded(sources, request, methods, sites, previous, added):
    """Rebuild calls from original Code, including initializers added during selection.

    Only fresh member resolution can establish a direct instance call. A label
    or a target ID supplied by an earlier call plan is insufficient.
    """
    calls = _original_calls(sources, request, methods, previous)
    return _batch(methods, calls, sites, previous, added, _direct(calls))


def _original_calls(sources, request, methods, previous):
    roots = request['original_method_roots']
    require(request['verified'] and roots and not request['deferred_UIDs']
            and request['dispatch_rows_pruned'] is False, 'Incomplete entry request')
    by_uid = {m['UID']: m for m in methods}
    ids = [row['UID'] for row in roots]
    require(len(by_uid) == len(methods) and len(ids) == len(set(ids)) and set(ids) <= by_uid.keys(),
            'Duplicate or missing original method')
    targets = []
    for uid in ids + sorted(by_uid.keys() - set(ids)):
        method = by_uid[uid]
        cid = method['Class']
        require(type(cid) is int and 0 <= cid < len(sources.classes), 'Invalid original class ID')
        cls = sources.classes[cid]
        require(cls['id'] == cid and cls['method_ids'].count(uid) == 1, 'Different original caller')
        item, _, body = SOURCE._method(sources, cls, cls['method_ids'].index(uid), previous)
        require(body and body['bytes'] == bytes.fromhex(method['Code_hex'])
                and item['origin']['sha256'] == method['Class_SHA256']
                and all(item[k] == method[k] for k in ('access', 'name', 'descriptor', 'Code_SHA256')),
                'Replayed caller differs from original Code')
        targets.append(item)
    walk = SOURCE.discover_roots(sources, dict(selected_methods=previous), targets, max_methods=len(methods))
    require(not walk['deferred_UIDs'] and walk['original_method_roots'][:len(roots)] == roots,
            'Incomplete expanded method selection')
    original = set(ids)
    calls = walk['calls']
    if 'inherited_final_calls' in request:
        _replay_inherited_finals(sources, previous, roots, calls, request['inherited_final_calls'])
    require([c for c in calls if c['caller'] in original] == request['calls'],
            'Original entry calls changed during selection')
    if any(c['opcode'] == 183 and c['kind'] == 'inherited-or-special-resolution' for c in calls):
        plan = SUPER.discover(sources, dict(selected_methods=previous),
                              dict(walk, dispatch_rows_pruned=request['dispatch_rows_pruned']))
        require(not plan['additional_roots'], 'Missing inherited superclass Code')
        positions = {(r['caller'], r['PC']): r for r in plan['calls']}
        for call in calls:
            if call['opcode'] != 183 or call['kind'] != 'inherited-or-special-resolution':
                continue
            row = positions.pop((call['caller'], call['PC']))
            uid = row['target']
            call.update(kind='selected' if str(uid) in previous else 'original-code',
                        target=uid, defining_class=row['chain'][-1]['class_id'],
                        super_chain=row['chain'])
        require(not positions, 'Unmatched superclass calls')
    return calls


def _super_imports(calls, machine, available):
    """Check imports on each caller before the linker combines methods into one unit."""
    inherited = [c for c in calls if 'super_chain' in c or 'direct_superinterface' in c or
                 (c.get('inherited_final') and c['kind'] == 'original-code')]
    if not inherited:
        return
    units = machine.get('units', [])
    by_uid = {u['UID']: u for u in units}
    require(len(by_uid) == len(units), 'Duplicate superclass caller unit')
    for call in inherited:
        owner = 'superinterface' if 'direct_superinterface' in call else 'superclass'
        caller = by_uid.get(call['caller'])
        target = call['target']
        label = 'boom_m' + str(target)
        require(caller and caller['complete_COFF_equal'] and label in caller['imports'],
                f'Missing {owner} import on caller')
        if call['kind'] == 'selected':
            require(label in available and target not in by_uid, f'Missing retained {owner} entry')
        else:
            peer = by_uid.get(target)
            require(peer and peer['complete_COFF_equal'] and label in peer['exports']
                    and label not in available, f'Wrong batch {owner} entry')


def _replay_inherited_finals(sources, previous, roots, calls, evidence):
    """Re-resolve each inherited final method from the original owner and Code."""
    require(isinstance(evidence, list), 'Expected inherited final call records')
    callers = {r['UID']: r for r in roots}
    positions = {(r['caller'], r['PC']) for r in evidence}
    require(len(positions) == len(evidence), 'Duplicate inherited final call')
    direct = _load('original-direct-virtual-batch')
    resolved = {}
    pending = {}
    for call in calls:
        key = call['caller'], call['PC']
        if key not in positions:
            continue
        require(call['caller'] in callers and key not in resolved, 'Unexpected inherited final caller')
        definition = direct.V.selected_inherited_final(sources, previous, callers[call['caller']], call,
                                                       pending=pending)
        require(definition is not None, 'Inherited invocation still needs virtual dispatch')
        resolved[key] = definition
    require(resolved.keys() == positions, 'Unknown inherited final position')
    for uid, target in pending.items():
        require(uid in callers and all(callers[uid][k] == value for k, value in target.items()),
                'Missing or different original final implementation')
    require(direct.bind_inherited_finals(calls, resolved) == evidence,
            'Inherited final declaration or selected implementation changed')


def _direct(calls):
    return {(c['caller'], c['PC']) for c in calls
            if c['kind'] in ('original-code', 'selected')
            and (c['opcode'] == 182 or c['opcode'] == 185 and c.get('private_interface') is True)}


def _static_parent(sources, method, call, selected, previous):
    """Resolve inherited static Code, checking the runtime package for non-public access."""
    member = call['member']
    caller = sources.classes[method['Class']]
    need = member['name'], member['descriptor']
    require(call['opcode'] == 184 and not member['interface'] and need[0] not in ('<init>', '<clinit>')
            and sources.raw(caller).member(call['constant']) == member, 'Expected original static Methodref')
    cls = sources.lookup(caller['origin']['loader'], member['owner'])
    package = (caller['origin']['loader'], caller['name'].rpartition('/')[0])
    same_package = not (caller['origin'].get('generated') or caller['origin'].get('transformed'))
    visited = set()
    while cls is not None:
        cid, origin = cls['id'], cls['origin']
        require(cid not in visited and not origin.get('generated') and not origin.get('transformed')
                and not cls['access'] & 0x200,
                'Expected an acyclic original superclass chain')
        same_package = same_package and (origin['loader'], cls['name'].rpartition('/')[0]) == package
        raw = sources.raw(cls)
        require(raw.name == cls['name'] and raw.access == cls['access']
                and len(raw.methods) == len(cls['method_ids']), 'Different static owner inventory')
        hits = [i for i, m in enumerate(raw.methods) if (m['name'], m['descriptor']) == need]
        if hits:
            require(visited and len(hits) == 1, 'Expected exactly one inherited declaration')
            target, _, code = SOURCE._method(sources, cls, hits[0], selected)
            access = target['access'] & 0xF
            require(code and target['already_selected_Code'] and (access == 9 or (access == 8 and same_package)),
                    'Selected and accessible static Java target required')
            uid = target['UID']
            return dict(call, defining_class=cid, target=uid,
                        kind='selected' if str(uid) in previous else 'original-code')
        visited.add(cid)
        cls = sources.lookup(origin['loader'], raw.parent) if raw.parent else None
    raise ValueError('Missing inherited static method')


def _concat(sources, method, call, site, binding):
    cid, uid = method['Class'], method['UID']
    cp = call['operand']['Constant']
    host = sources.classes[cid]
    raw = sources.raw(host)
    source = raw.symbol(cp)['InvokeDynamic']
    factory = source['bootstrap']
    descriptor = CONCAT.BOOTSTRAPS.get(factory['name'])
    label = f'boom_batch_call_{cid}_{cp}_186'
    require(descriptor and factory['reference_kind'] == 6 and not factory['interface']
            and factory['owner'] == CONCAT.OWNER and factory['descriptor'] == descriptor
            and binding['protocol'] == CONCAT.OWNER + '.' + factory['name'] + descriptor,
            'Original StringConcatFactory bootstrap required')
    require(site['source'] == source and site['class_sha256'] == method['Class_SHA256']
            and site['caller_methods'].count(uid) == 1 and site['caller_class'] == cid
            and site['label'] == binding['label'] == label and site['constant'] == cp
            and site['opcode'] == 186 and site['diagnostic'] is None and binding['resolved_method'] is None
            and site['descriptor'] == binding['descriptor'] == source['descriptor'],
            'Concat binding differs from selected caller')
    conversions = sources.summary['string_concat']['bootstrap']['conversion_methods']
    constants = {str(i): raw.symbol(i) for i in source['arguments']}
    require(CONCAT.expand(source, constants, conversions, CONCAT.parser()) == site['plan'],
            'Concat recipe or conversions differ')
    return label


def replay(sources, request, methods, previous, current, delta, machine, dispatch, *,
           factories=(), factory_unit=None):
    """Check new and reused calls in a fully expanded original method group.

    A native declaration is eligible only if its target was already provided by
    the non-diagnostic objects of this replay. The linked verifier must still
    check every call address against the new executable.
    """
    added = delta['source_map_additions']
    old, selected = previous['selected_methods'], current['selected_methods']
    require(delta['verified_unchanged_prefix_and_explicit_additions'] and machine['verified']
            and machine['complete_COFF_equal'] and not current['dispatch_rows_pruned']
            and old.keys().isdisjoint(added['selected_methods'])
            and selected == old | added['selected_methods'], 'Incomplete replay selection')
    calls = _original_calls(sources, request, methods, old)
    by_uid = {m['UID']: m for m in methods}
    available = set(machine['available_imports'])
    require(available.isdisjoint(machine['diagnostic_imports'] + machine['absent_imports']),
            'Conflicting import evidence')
    require(all(r['label'] in available for r in request.get('inherited_final_calls', ())
                if not r.get('requires_code')),
            'Missing selected inherited final entry')
    _super_imports(calls, machine, available)
    factory_calls = {}
    if factories or factory_unit is not None:
        providers = _load('original-entry-target-factories')
        factory_calls = providers.call_bindings(sources, current, methods, factories, factory_unit)
        absent = set(machine['absent_imports'])
        require(all(b['label'] in absent and b['label'] not in machine['diagnostic_imports']
                    and b['label'] not in current['selected_String_concat_sites']
                    for b in factory_calls.values()), 'Conflicting factory provider')
    specials, bindings, sites = {}, {}, {}
    remaining = Counter()
    for m in methods:
        for b in m['bindings']:
            if b['kind'] not in ('native_declaration', 'invokedynamic'):
                continue
            key = m['UID'], b['opcode'], b['constant']
            require(b['caller_method'] == m['UID'] and b['caller_class'] == m['Class']
                    and bindings.setdefault(key, b) == b, 'Conflicting external binding')
            remaining[key] += 1
    targets = []
    for call in calls:
        uid, pc, opcode, kind = (call[k] for k in ('caller', 'PC', 'opcode', 'kind'))
        m = by_uid[uid]
        if kind == 'inherited-or-special-resolution' and opcode == 184:
            call = _static_parent(sources, m, call, selected, old)
        if kind in ('native', 'invokedynamic'):
            cp = call['constant'] if kind == 'native' else call['operand']['Constant']
            key = uid, opcode, cp
            require(remaining[key] > 0, 'Missing external call binding')
            remaining[key] -= 1
            b = bindings[key]
            if kind == 'native':
                label = 'boom_m' + str(call['target'])
                require(opcode in (182, 184) and b['kind'] == 'native_declaration'
                        and b['resolved_method'] == call['target'] and b['descriptor'] == call['member']['descriptor']
                        and b['label'] == label and label in available, 'Unprovided native declaration')
            elif (uid, pc) in factory_calls:
                expected = factory_calls.pop((uid, pc))
                require(opcode == 186 and b == expected, 'Different lambda factory binding')
                label = b['label']
            else:
                name = f"boom_batch_call_{m['Class']}_{cp}_186"
                site = current['selected_String_concat_sites'].get(name)
                require(opcode == 186 and b['kind'] == 'invokedynamic' and site
                        and (name in added['selected_String_concat_sites'] or name in available),
                        'Missing original concat procedure')
                label = _concat(sources, m, call, site, b)
            specials[uid, pc] = label
        targets.append(call)
    require(not any(remaining.values()) and not factory_calls, 'Unused external binding')
    if any(c['kind'] in DISPATCH.KINDS or c['kind'] == 'inherited-or-special-resolution' for c in targets):
        virtual = DISPATCH.qualify(methods, current, targets, sources=sources, retained_dispatch=dispatch)
        for row in virtual:
            name = row['label']
            require(name in added['selected_dispatch_sites'] or name in available, 'Unavailable retained adapter')
            sites[name] = current['selected_dispatch_sites'][name]
        inherited = {(r['caller'], r['PC']): r['inherited'] for r in virtual if 'inherited' in r}
        targets = [dict(c, kind='virtual-dispatch', target=info['method'], defining_class=info['owner'])
                   if (info := inherited.get((c['caller'], c['PC']))) else c for c in targets]
    require(added['selected_dispatch_sites'].keys() <= sites.keys()
            and added['selected_String_concat_sites'].keys() <= set(specials.values()),
            'Unreferenced new call adapter')
    return _batch(methods, targets, sites, old, added['selected_methods'], _direct(targets), specials)


def _batch(methods, calls, sites, previous, added, direct, specials=None):
    peers = {m['UID']: m for m in methods}
    require(peers and len(peers) == len(methods) and set(added) == {str(k) for k in peers},
            'Incomplete or duplicate method set')
    by_caller = {uid: [] for uid in peers}
    for uid, method in peers.items():
        row = added[str(uid)]
        require(str(uid) not in previous and row['class_id'] == method['Class']
                and row['name'] == method['name'] and row['descriptor'] == method['descriptor']
                and row['source_sha256'] == method['Class_SHA256']
                and row['code_sha256'] == method['Code_SHA256'], 'Different replayed method')
    for call in calls:
        require(call['caller'] in peers, 'Unknown caller')
        by_caller[call['caller']].append(call)
    plans, used = {}, set()
    for uid, method in peers.items():
        local = {b['label']: sites[b['label']] for b in method['bindings']
                 if b['kind'] == 'virtual_dispatch' and b['label'] in sites}
        used.update(local)
        plans[uid] = _plan(method, by_caller[uid], local, previous, peers, direct, specials)
    require(used == sites.keys(), 'Unused batch dispatch site')
    return plans


def _plan(method, calls, sites, selected, peers, direct=frozenset(), specials=None):
    uid, cid = method['UID'], method['Class']
    code = bytes.fromhex(method['Code_hex'])
    require(hashlib.sha256(code).hexdigest() == method['Code_SHA256'], 'Changed original method bytes')
    ops = list(IR.stream(code))
    require([i['pc'] for i in ops] == method['emitted_PCs'], 'Incomplete method trace')
    invokes = [i for i in ops if 182 <= i['opcode'] <= 186]
    require(len(invokes) == len(calls) and (calls or peers), 'Expected one record per original call')
    bindings = {}
    for binding in method['bindings']:
        if binding['kind'] == 'virtual_dispatch':
            label = binding['label']
            require(bindings.setdefault(label, binding) == binding, 'Conflicting dispatch binding')
    used, result = set(), []
    for op, call in zip(invokes, calls, strict=True):
        pc, opcode = op['pc'], op['opcode']
        cp = int.from_bytes(code[pc + 1:pc + 3], 'big')
        if specials and (uid, pc) in specials:
            constant = call['operand']['Constant'] if opcode == 186 else call['constant']
            require((call['caller'], call['PC'], call['opcode'], constant) == (uid, pc, opcode, cp)
                    and (opcode != 186 or code[pc+3:pc+5] == bytes(2)), 'Different external invocation')
            result.append(dict(call, label=specials[uid, pc], end_PC=op['next']))
            continue
        member = call['member']
        require((call['caller'], call['PC'], call['opcode'], call['constant']) == (uid, pc, opcode, cp),
                'Different caller, PC or constant')
        direct_virtual = opcode in (182, 185) and (uid, pc) in direct
        if direct_virtual and opcode == 185:
            require(call.get('private_interface') is True and member['interface']
                    and call['defining_class'] == cid, 'Wrong private interface method')
        if opcode in (182, 185) and not direct_virtual:
            kind = 'interface-dispatch' if opcode == 185 else 'virtual-dispatch'
            label = f'boom_batch_call_{cid}_{cp}_{opcode}'
            require(call['kind'] == kind and label in bindings and label in sites, 'Missing dispatch site')
            site, binding = sites[label], bindings[label]
            require(uid in site['caller_methods'] and site['class_sha256'] == method['Class_SHA256']
                    and binding['caller_method'] == uid and binding['caller_class'] == cid
                    and binding['constant'] == cp and binding['opcode'] == opcode
                    and site['descriptor'] == member['descriptor'] and site['diagnostic'] is None
                    and site['dispatch']['interface'] == member['interface'] == (opcode == 185)
                    and all(binding[k] == site[k] for k in ('label', 'caller_class', 'constant', 'opcode',
                                                            'descriptor', 'dispatch', 'resolved_method')),
                    'Wrong dispatch descriptor or receiver constraint')
            if 'target' in call:
                require(call['target'] == site['resolved_method'], 'Wrong resolved declaration')
            used.add(label)
        elif (opcode in (183, 184) or direct_virtual) and call['kind'] == 'original-code':
            target = peers.get(call['target'])
            require(target and target['Class'] == call['defining_class'] and target['name'] == member['name']
                    and target['descriptor'] == member['descriptor']
                    and (opcode != 185 or target['access'] & 0x53f == 2)
                    and bool(target['access'] & 8) == (opcode == 184)
                    and target['name'] != '<clinit>' and (target['name'] != '<init>' or opcode == 183),
                    'Incompatible replayed callee')
            label = 'boom_m' + str(call['target'])
        else:
            require((opcode in (183, 184) or direct_virtual) and call['kind'] == 'selected',
                    'Unsupported direct call')
            row = selected.get(str(call['target']))
            require(row and row['class_id'] == call['defining_class'] and row['name'] == member['name']
                    and row['descriptor'] == member['descriptor'], 'Different direct target')
            label = 'boom_m' + str(call['target'])
        result.append(dict(call, label=label, end_PC=pc + (5 if opcode == 185 else 3)))
    require(used == bindings.keys() == sites.keys(), 'Unexpected or unused dispatch site')
    return result
