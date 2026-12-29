"""Check original method, dispatch and generated callback relocations before PE linking."""
from bisect import bisect_right
from collections import defaultdict
import re


def _need(value, message):
    if not value:
        raise ValueError(message)


def _text(obj):
    sections = [s for s in obj.sections.values() if s['name'] == '.text$mn']
    _need(len(sections) == 1 and sections[0]['flags'] & 0xe0000020 == 0x60000020,
          'Expected one read-only executable code section')
    return sections[0]


def _external(target):
    return target[1:] in ((0, 0, 0, 2), (0, 0, 32, 2))


def adapters(obj, sites):
    """Check the two RIP-relative addresses and the tail jump of every x64 adapter."""
    section = _text(obj)
    _need(sites and obj.public.keys() == sites.keys() and section['size'] == 19 * len(sites),
          'Different adapter symbol inventory or size')
    ordered = sorted(sites, key=lambda n: obj.public[n][1])
    expected = {}
    for index, label in enumerate(ordered):
        site = sites[label]
        start = 19 * index
        _need(site['label'] == label == f"boom_batch_call_{site['caller_class']}_{site['constant']}_{site['opcode']}"
              and site['opcode'] in (182, 185) and site['diagnostic'] is None
              and obj.public[label] == (label, start, section['id'], 32, 2), 'Changed virtual adapter entry')
        _need(obj.bytes(section, start, 19) == b'\x4c\x8d\x05' + bytes(4) + b'\x4c\x8d\x0d'
              + bytes(4) + b'\xe9' + bytes(4), 'Changed dispatch register, operation or address addend')
        expected[start + 3] = 'boom_batch_vtable' + str(site['table'])
        expected[start + 10] = 'boom_batch_vconstraints_' + label
        expected[start + 15] = 'boom_batch_virtual_invoke'
    for at, kind, width, target in obj.relocations(section):
        _need((kind, width) == (4, 4) and _external(target) and expected.pop(at, None) == target[0],
              'Changed adapter table, constraints or runtime relocation')
    _need(not expected, 'Missing adapter relocation')
    return dict(adapters=len(sites), relocations=3 * len(sites))


def _calls(obj, targets):
    """Require actual CALL rel32 relocations within the owning public method body."""
    section = _text(obj)
    positions = {}
    for name, symbol in obj.public.items():
        if symbol[2] == section['id']:
            _need(symbol[1] not in positions and 0 <= symbol[1] < section['size']
                  and symbol[3:] == (32, 2), 'Ambiguous code range')
            positions[symbol[1]] = name
    starts = sorted(positions)
    refs = defaultdict(list)
    seen = set()
    for at, kind, width, target in obj.relocations(section):
        if target[0] not in targets:
            continue
        index = bisect_right(starts, at - 1) - 1
        _need(index >= 0 and at not in seen and (kind, width) == (4, 4) and _external(target)
              and at + 4 <= (starts[index + 1] if index + 1 < len(starts) else section['size'])
              and obj.bytes(section, at - 1, 5) == b'\xe8\0\0\0\0', 'Invalid external call instruction')
        seen.add(at)
        owner = positions[starts[index]]
        _need(re.fullmatch(r'boom_m(0|[1-9][0-9]*)_body', owner), 'Call outside original or generated method body')
        refs[int(owner[6:-5])].append((at, target[0]))
    return {uid: [name for _, name in sorted(rows)] for uid, rows in refs.items()}


def callers(obj, positions, sites):
    expected = defaultdict(dict)
    for row in positions:
        uid, pc, label = row['caller'], row['PC'], row['label']
        _need(label in sites and uid in sites[label]['caller_methods'] and pc not in expected[uid]
              and row['opcode'] == sites[label]['opcode'] and row['end_PC'] == pc + (5 if row['opcode'] == 185 else 3),
              'Wrong or duplicate original call position')
        expected[uid][pc] = label
    calls = {uid: [by_pc[pc] for pc in sorted(by_pc)] for uid, by_pc in expected.items()}
    _need(positions and {r['label'] for r in positions} == sites.keys() and _calls(obj, sites) == calls,
          'Different method body, order or number of adapter calls')
    return dict(callers=len(calls), calls=len(positions), sites=len(sites))


def forwarders(obj, records, methods):
    """Bind each generated SAM body to the exact implementation in the original object."""
    expected, factories = {}, set()
    for record in records:
        contract = record['contract']
        target = 'boom_m' + str(contract['implementation_member']['method'])
        entries = record['methods']
        label = contract['binding_label']
        _need(label in obj.public and label not in factories and len(entries) == 3
              and entries[2]['name'] == contract['sam_name'] and entries[2]['id'] not in expected
              and target in methods.public and target + '_body' in methods.public,
              'Missing original implementation or ambiguous generated forwarder')
        factories.add(label)
        expected[entries[2]['id']] = [target]
    _need(expected and _calls(obj, {v[0] for v in expected.values()}) == expected,
          'Different generated callback implementation')
    return dict(factories=len(factories), forwarders=len(expected))


def _bootstrap(entry, sources, selected, host, raw, cp):
    """Recover a method handle for compilation only. No call site is installed here."""
    constants = entry.STATIC.C
    _need(0 < cp < len(raw.cp) and raw.cp[cp] and raw.cp[cp][0] == 18, 'Expected InvokeDynamic constant')
    bootstrap, _ = raw.cp[cp][1]
    handle, args = raw.bootstraps[bootstrap]
    bsm = constants.handle(raw, handle)
    result = dict(bootstrap=bsm, class_id=host['id'], constant=cp)
    if bsm['reference_kind'] != 6 or bsm['interface']:
        return dict(result, deferred='unsupported-bootstrap-handle')
    if (bsm['owner'], bsm['name'], bsm['descriptor']) != (constants.BOOTSTRAP, 'metafactory', constants.DESCRIPTOR):
        concat = entry._load('verify-batch-concat')
        if bsm['owner'] == concat.OWNER and concat.BOOTSTRAPS.get(bsm['name']) == bsm['descriptor']:
            return dict(result, string_concat=True)
        return dict(result, deferred='unsupported-bootstrap')
    _need(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] for i in args)
          and [raw.cp[i][0] for i in args] == [16, 15, 16], 'Invalid metafactory arguments')
    impl = constants.handle(raw, args[1])
    result['implementation'] = impl
    kind = impl['reference_kind']
    if kind == 8:
        _need(impl['name'] == '<init>' and impl['descriptor'].endswith(')V') and not impl['interface'],
              'Invalid constructor method handle')
    elif kind == 7:
        # A super call may select a different implementation. Only prefetch a private
        # method declared by the lookup class itself, never an inherited member.
        if impl['interface'] or impl['owner'] != host['name'] or impl['name'].startswith('<'):
            return dict(result, deferred='requires-special-resolution')
    elif kind not in (5, 6, 9) or impl['name'].startswith('<'):
        return dict(result, deferred='unsupported-implementation-handle')
    cls = sources.lookup(host['origin']['loader'], impl['owner'])
    if cls is None or cls['origin'].get('transformed') or cls['origin'].get('generated'):
        return dict(result, deferred='missing-original-owner')
    _need(cls['name'] == impl['owner'] and bool(cls['access'] & 0x200) == impl['interface']
          and (kind == 6 or (kind == 9) == impl['interface']), 'Inconsistent method handle owner')
    matches = [i for i, method in enumerate(sources.raw(cls).methods)
               if (method['name'], method['descriptor']) == (impl['name'], impl['descriptor'])]
    if not matches:
        return dict(result, deferred='missing-constructor' if kind == 8 else 'requires-inherited-resolution')
    _need(len(matches) == 1, 'Ambiguous method handle target')
    target, _, body = entry.D.CODE._method(sources, cls, matches[0], selected)
    _need(bool(target['access'] & 8) == (kind == 6), 'Incompatible method handle invocation')
    if kind == 7:
        _need(cls == host, 'Different lookup class for private method handle')
        if target['access'] & 7 != 2 or target['access'] & 0x500:
            return dict(result, deferred='requires-special-resolution')
    if kind == 8:
        _need(target['name'] == '<init>' and target['descriptor'] == impl['descriptor']
              and not target['access'] & 0x500, 'Expected a declared Java constructor')
        result['constructor'] = True
    result['target'] = target['UID']
    if not body:
        return dict(result, deferred='no-original-code')
    return dict(result, request=entry._requests([target])[0], installed=target['already_selected_Code'])


def dynamic_requests(entry, sources, previous, projection, objects, *, available):
    """Match paired x64 calls with original PCs before scheduling uncompiled Lambda targets.

    The declared target of a virtual handle is a prefetch candidate only. The actual
    receiver, capture conversions, bootstrap and string recipes still require linking.
    """
    _need(projection['verified'] and not projection['linked'] and not projection['executed']
          and not projection['missing_initializers'] and not projection['walk']['missing_ids']
          and len(objects) == 2 and objects[0] is not objects[1], 'Expected two complete callback objects')
    origins = projection['walk']['other']
    labels = _dynamic_labels(projection['unresolved_imports'])
    _need(labels and labels <= origins.keys(), 'Missing dynamic import origins')
    result, sequence = _requests(entry, sources, previous, projection['methods'], origins, labels, available)
    _need(all(_calls(obj, labels) == sequence for obj in objects), 'Different invokedynamic calls in original objects')
    return result


def _dynamic_labels(names):
    return {n for n in names if re.fullmatch(r'boom_batch_call_\d+_\d+_186', n)}


def dynamic_units(entry, sources, previous, facts, units, *, available, open_coff, known):
    """Follow newly reached lambda targets without waiting for the enclosing bundle to link."""
    origins = defaultdict(set)
    for uid, unit in units.items():
        _need(uid == unit['UID'] and unit['complete_COFF_equal'] is True, 'Unpaired dynamic source')
        for label in _dynamic_labels(unit['imports']) - known:
            origins[label].add(uid)
    labels = set(origins)
    result, sequence = _requests(entry, sources, previous, facts, origins, labels, available)
    for uid, expected in sequence.items():
        unit = units[uid]
        _need(unit['object']['path'] != unit['canonical_object']['path'], 'Expected independent dynamic objects')
        for ref in (unit['object'], unit['canonical_object']):
            obj = open_coff(ref)
            try:
                _need(sorted(obj.public) == [f'boom_m{uid}', f'boom_m{uid}_body']
                      and _calls(obj, labels) == {uid: expected}, 'Different original dynamic object calls')
            finally:
                obj.close()
    return result


def _requests(entry, sources, previous, facts, origins, labels, available):
    selected = previous['selected_methods']
    sites, callers, sequence, requests = {}, defaultdict(set), defaultdict(list), {}
    for label in labels:
        for uid in origins[label]:
            callers[uid].add(label)
    for uid in sorted(callers):
        fact = facts[str(uid)]
        host = sources.classes[fact['class_id']]
        _need(host['method_ids'].count(uid) == 1 and not host['origin'].get('generated')
              and not host['origin'].get('transformed'), 'Ambiguous or changed dynamic caller')
        method, raw, body = entry.D.CODE._method(sources, host, host['method_ids'].index(uid), selected)
        _need(body and method['UID'] == uid and not method['already_selected_Code']
              and fact == dict(class_id=host['id'], source_sha256=host['origin']['sha256'],
                               code_sha256=method['Code_SHA256'], name=method['name'], descriptor=method['descriptor']),
              'Dynamic caller differs from original Code')
        code = body['bytes']
        for op in entry.D.CODE.IR.stream(code):
            if op['opcode'] != 186:
                continue
            cp, pc = op['operand']['Constant'], op['pc']
            label = f"boom_batch_call_{host['id']}_{cp}_186"
            if label not in labels:
                continue
            _need(op['next'] == pc + 5 and code[pc:pc + 5] == b'\xba' + cp.to_bytes(2, 'big') + bytes(2),
                  'Invalid invokedynamic instruction')
            sequence[uid].append(label)
            if label not in sites:
                site = _bootstrap(entry, sources, selected, host, raw, cp)
                sites[label] = dict(site, positions=[])
                if 'request' in site and not site['installed']:
                    target, request = site['target'], site['request']
                    if target in available:
                        _need(available[target] == request, 'Different precompiled dynamic target')
                    else:
                        _need(requests.setdefault(target, request) == request, 'Conflicting dynamic requests')
            sites[label]['positions'].append(dict(caller=uid, PC=pc))
        _need(set(sequence[uid]) == callers[uid], 'Different dynamic caller imports')
    _need(sites.keys() == labels, 'Missing original dynamic method')
    return dict(sites=sites, compiler_requests=[requests[i] for i in sorted(requests)],
                runtime_admission_complete=False, linked=False, executed=False, full_game_ready=False), sequence
