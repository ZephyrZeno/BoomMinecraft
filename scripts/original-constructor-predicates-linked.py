"""Verify constructor queries and their shared virtual calls in one Win64 image."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-method-call-plan')
VIRTUAL = _load('original-virtual-receiver-batch')
STEPS = _load('original-method-steps-linked')
LINK = _load('original-initializer-dispatch')
require = CALLS.require


def _canonical(site):
    """JSON stores numeric method IDs as strings when they are object keys."""
    groups = {}
    for key, receivers in site['groups'].items():
        require(type(key) in (int, str) and str(key).isascii() and str(key).isdecimal()
                and str(int(key)) == str(key) and int(key) not in groups,
                'Invalid or duplicate receiver group')
        groups[int(key)] = receivers
    return dict(site, groups=groups)


def _check_selectors(sources, selection, request, roots, peers):
    """Reconstruct the selector family and its common virtual call from the original classes."""
    if roots[0]['descriptor'] != '()I':
        return
    indexed = {r['UID']: r for r in roots}
    require(len(indexed) == len(roots), 'Repeated constructor query target')
    selected = selection['selected_methods']
    owner = sources.lookup(roots[0]['loader'], roots[0]['Class'])
    require(owner and owner['id'] == roots[0]['ClassID'], 'Different selector declaration')
    cache = VIRTUAL.I._cache(sources)
    common = None
    for uid in [roots[0]['UID'], *peers]:
        require(uid in indexed and owner['method_ids'].count(uid) == 1
                and f'boom_m{uid}' in selection['unprovided_diagnostic_symbols'], 'Unknown pending selector')
        actual, raw, body = CALLS.SOURCE._method(sources, owner, owner['method_ids'].index(uid), selected)
        require(body and not actual['already_selected_Code'] and not actual['access'] & 0x528
                and actual['descriptor'] == '()I'
                and indexed[uid] == dict(actual, owner=raw.name, loader=owner['origin']['loader']),
                'Wrong selector class or bytecode')
        ops = list(CALLS.IR.stream(body['bytes']))
        require([op['opcode'] for op in ops] == [42, 178, 182, 172], 'Unexpected selector bytecode')
        field = raw.member(ops[1]['operand']['Constant'])
        op = ops[2]
        member = raw.member(op['operand']['Constant'])
        require('interface' not in field and field['descriptor'] == f"L{field['owner']};"
                and member.get('interface') is False and member['owner'] == raw.name
                and member['descriptor'] == f"({field['descriptor']})I", 'Wrong static selector argument')
        site = VIRTUAL._site(sources, selection, cache, actual, raw, op)
        site.pop('groups')
        require([s for s in request['virtual_sites'] if s['caller'] == uid] == [site],
                'Missing or changed selector call site')
        edge, _ = CALLS.SOURCE._resolve(sources, selected, actual, raw, op)
        require(edge['kind'] == 'virtual-dispatch' and
                [c for c in request['calls'] if c['caller'] == uid] == [dict(edge, caller=uid)],
                'Changed selector invocation')
        key = member, edge['target'], site['table']
        require(common is None or key == common, 'Selectors have different virtual targets')
        common = key


def constructor_calls(sources, selection, request, host):
    """Rebuild all qualifying call positions, preserving repeated constants."""
    incoming = request['constructor_sites']
    require(incoming and host['name'] == '<init>' and host['already_selected_Code']
            and not selection['dispatch_rows_pruned'], 'Expected an installed original constructor')
    roots = request['original_method_roots']
    require(roots and roots[0]['descriptor'] in ('()Z', '()I'), 'Expected a constructor query')
    first = roots[0]
    require(first['descriptor'] == '()I' or first['ClassID'] == host['ClassID'],
            'Boolean predicate and constructor must have the same owner')
    selected = selection['selected_methods']
    cls, _, raw, code = VIRTUAL.V._original(sources, host, selected)
    cache = VIRTUAL.I._cache(sources)
    rows, steps, plan, pending = [], [], [], []
    for op in CALLS.IR.stream(code['bytes']):
        steps.append(op['pc'])
        if op['opcode'] != 182:
            continue
        cp = op['operand']['Constant']
        member = raw.member(cp)
        if member['owner'] != first['Class'] or member['descriptor'] != first['descriptor']:
            continue
        label = f"boom_batch_call_{cls['id']}_{cp}_182"
        if label not in selection['selected_dispatch_sites']:
            continue
        edge, _ = CALLS.SOURCE._resolve(sources, selected, host, raw, op)
        if edge['kind'] != 'virtual-dispatch' or edge['defining_class'] != first['ClassID']:
            continue
        site = VIRTUAL._site(sources, selection, cache, host, raw, op)
        require(site['site_selected'] and site['table_selected'], 'Uninstalled constructor query')
        rows.append(site)
        plan.append(dict(caller=host['UID'], PC=op['pc'], end_PC=op['next'], label=label,
                         constant=cp, member=member, opcode=182))
        uid = edge['target']
        if uid in site['groups'] and str(uid) not in selected and uid not in pending:
            pending.append(uid)
    require(rows == [_canonical(site) for site in incoming], 'Constructor dispatch sites changed')
    ids = [row['UID'] for row in roots]
    peers = request['constructor_peer_ids']
    require(peers and len(peers) == len(set(peers)) and ids[0] not in peers
            and set(peers) <= set(ids) and [uid for uid in pending if uid in peers] == peers
            and any(ids[0] in site['groups'] for site in rows), 'Missing constructor query')
    _check_selectors(sources, selection, request, roots, peers)
    return dict(UID=host['UID'], emitted_PCs=steps), plan


def verify(image, symbols, material, assembly, methods, calls, current, host, host_assembly, incoming):
    """Follow both the old constructor and newly linked Java bodies to each exact adapter."""
    frames = {lo: hi for lo, hi, _ in material['runtime_functions']}
    require(material['verified'] and len(frames) == len(material['runtime_functions'])
            and not current['dispatch_rows_pruned'], 'Incomplete query bodies')
    require(incoming and set(calls) == {m['UID'] for m in methods} and len(calls) == len(methods)
            and host['UID'] not in calls, 'Missing or repeated query method')
    linked = STEPS.verify(image, symbols, dict(runtime_functions=image.frames), host, host_assembly, incoming)
    for method in methods:
        uid = method['UID']
        LINK.ENTRIES.instance_entry(image, symbols, uid, method['access'], frames)
        if calls[uid]:
            linked.extend(STEPS.verify(image, symbols, material, method, assembly, calls[uid]))
    sites = {row['label']: current['selected_dispatch_sites'][row['label']] for row in linked}
    tables = {str(s['table']): current['selected_dispatch_tables'][str(s['table'])] for s in sites.values()}
    adapters = LINK.ADAPTERS.verify(image, symbols, linked, sites)
    dispatch = LINK.ENTRIES.TABLES.verify_linked(image, symbols, tables, sites)
    return dict(verified=True, linked=linked, adapters=adapters, dispatch=dispatch, execution_inferred=False)


def _constant_body(body, start, symbols, assembly, method, root):
    """Bind iconst_0 or iconst_1 and ireturn to the same slot in the linked method."""
    uid = method['UID']
    code = bytes.fromhex(method['Code_hex'])
    require(uid == root['UID'] and method['Class'] == root['ClassID']
            and method['Class_SHA256'] == root['origin']['sha256']
            and method['name'] == root['name'] and method['descriptor'] == root['descriptor']
            and method['descriptor'].endswith(')Z') and method['access'] == root['access']
            and not method['access'] & 0x52a and not root['already_selected_Code']
            and code in (b'\x03\xac', b'\x04\xac') and root['Code_length'] == len(code)
            and sha256(code).hexdigest() == root['Code_SHA256'] == method['Code_SHA256']
            and method['max_stack'] == 1 and method['max_locals'] >= 1
            and method['emitted_PCs'] == [0, 1] and not method['original_handlers']
            and not method['bindings'] and not method['deferred_types'], 'Wrong original predicate')
    _, lo, hi = STEPS._trace(body, uid, method['emitted_PCs'], assembly)[0]
    value = code[0] - 3
    slot = 192 + 8 * method['max_locals']
    trace, spill = slot + 8, slot + 56
    hx = bytes.fromhex

    def memory(op, offset):
        return hx(op) + struct.pack('<I', offset)

    marker = memory('c78424', trace + 24)
    require(lo >= 11 and body[lo-11:lo] == marker + bytes(4)
            and body[lo:hi] == memory('48c7c0', value) + memory('48898424', slot),
            'Different linked boolean constant')
    tail = marker + struct.pack('<I', 1) + memory('8b8424', slot) + hx('83e001 eb0c')
    require(body.startswith(tail, hi), 'Wrong predicate return slot or normalization')
    expected = bytearray(hx('488b4c2430'))
    throw = hi + len(tail)

    def relative(prefix, name):
        expected.extend(hx(prefix))
        target = symbols[name]
        require(target > 0, 'Missing predicate runtime symbol')
        expected.extend(struct.pack('<i', target - (start + throw + len(expected) + 4)))

    relative('e8', 'boom_exception_materialize')
    expected.extend(hx('33c0') + memory('48898424', spill))
    relative('488d0d', 'boom_trace_pool')
    expected.extend(memory('488d9424', trace) + hx('4c8b442430'))
    relative('e8', 'boom_trace_leave')
    expected.extend(memory('488b8424', spill) + hx('4c8b542430 41ff4a0c eb'))
    at = throw + len(expected)
    require(at < len(body) and body[throw:at] == expected, 'Wrong exception or return spill')
    end = at + 1 + struct.unpack_from('<b', body, at)[0]
    frame = ((slot + 64 + 15) & ~15) + 8
    require(at < end and body[end:] == memory('4881c4', frame) + b'\xc3'
            and body.startswith(memory('4881ec', frame)), 'Wrong predicate return frame')
    return dict(UID=uid, value=value, constant_RVA=start+lo, return_RVA=start+hi)


def _predicate_rows(request, methods, table):
    """Match the receiver sets exactly, including rows that share an inherited method."""
    roots = {m['UID']: m for m in request['original_method_roots']}
    groups = request['predicate_receivers']
    require(request['verified'] and not request['dispatch_rows_pruned'] and not request['execution_inferred']
            and table['id'] == request['table'] and not table['interface'] and table['diagnostic'] is None
            and len(roots) == len(request['original_method_roots']) == len(methods) == len(groups) > 0
            and set(roots) == {m['UID'] for m in methods}
            and list(roots) == [g['UID'] for g in groups] == request['direct_method_ids']
            and request['observed_method'] == next(iter(roots)), 'Different predicate batch')
    by_method = {uid: [] for uid in roots}
    seen = set()
    for row in table['rows']:
        cid, uid = row['receiver'], row['target']
        require(cid not in seen, 'Duplicate predicate receiver')
        seen.add(cid)
        if not row['error'] and uid in roots:
            by_method[uid].append(cid)
    require(all(g['receivers'] and sorted(by_method[g['UID']]) == g['receivers'] for g in groups),
            'Changed predicate receiver set')
    return roots


def verify_constants(image, symbols, material, assembly, methods, current, request, host, host_assembly, incoming):
    """Verify both the constructor's retained virtual call and each newly compiled predicate."""
    label = request['site']
    site = current['selected_dispatch_sites'][label]
    table = current['selected_dispatch_tables'][str(request['table'])]
    roots = _predicate_rows(request, methods, table)
    require(len(incoming) == 1 and incoming[0]['label'] == label and site['table'] == table['id']
            and host['UID'] in site['caller_methods'] and site['opcode'] == incoming[0]['opcode'] == 182
            and all(r['descriptor'] == site['descriptor'] for r in roots.values()),
            'Different incoming predicate call')
    linked = verify(image, symbols, material, assembly, methods, {uid: [] for uid in roots},
                    current, host, host_assembly, incoming)
    frames = {lo: hi for lo, hi, _ in material['runtime_functions']}
    bodies = []
    for method in methods:
        uid = method['UID']
        start = symbols[f'boom_m{uid}_body']
        size = frames[start] - start
        require(size > 0 and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
                'Missing executable predicate body')
        bodies.append(_constant_body(image.at(start, size), start, symbols, assembly, method, roots[uid]))
    return dict(linked, predicates=bodies, receivers=sum(len(g['receivers']) for g in request['predicate_receivers']))
