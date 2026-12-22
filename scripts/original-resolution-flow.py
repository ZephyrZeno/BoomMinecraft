"""Check partial method emission against original bytecode and exception edges."""
from collections import Counter
from hashlib import sha256
import importlib.util
from pathlib import Path
import re


_spec = importlib.util.spec_from_file_location('resolution_flow_reader',
                                               Path(__file__).with_name('verify-translation-ir.py'))
RAW = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(RAW)


def require(condition, message):
    if not condition:
        raise ValueError(message)


CLASS_OPERANDS = (18, 19, 187, 189, 192, 193)
NULLABLE_CASTS = (192, 193)


def resolution_key(op):
    code, operand = op['opcode'], op['operand']
    if code == 185:
        return code, operand['Interface']['constant']
    if code in CLASS_OPERANDS or 178 <= code <= 184:
        return code, operand['Constant']
    return None


def _resolution_operand(binding):
    opcode = binding['opcode']
    if 178 <= opcode <= 185:
        if 'resolution_path' not in binding:
            return 'resolution_owner' not in binding
        owner = binding.get('resolution_owner')
    elif opcode in CLASS_OPERANDS and 'resolution_owner' not in binding:
        owner = binding.get('descriptor')
    else:
        return False
    missing = binding.get('protocol')
    if not all(isinstance(n, str) and n and all(n.split('/')) and not any(c in n for c in '.;[\0')
               for n in (owner, missing)):
        return False
    if 'resolution_path' not in binding:
        return owner == missing
    path = binding['resolution_path']
    return (owner != missing and isinstance(path, list) and 0 < len(path) <= 128
            and all(type(i) is int and i >= 0 for i in path) and len(set(path)) == len(path))


def reachable(method, *, complete_reference=False):
    """Replay the verifier's normal and exceptional successors for linkage failures.

    Allocation and member resolution failures prevent normal fallthrough.
    A null checkcast or instanceof can continue without resolving the class.
    """
    body = bytes.fromhex(method['Code_hex'])
    require(body and sha256(body).hexdigest() == method['Code_SHA256'], 'Resolution Code differs')
    ops = {op['pc']: op for op in RAW.stream(body)}
    handlers = method.get('original_handlers')
    require(isinstance(handlers, list) and all({'start', 'end', 'target', 'catch_type'} <= h.keys()
            and h['start'] in ops and (h['end'] in ops or h['end'] == len(body))
            and h['start'] < h['end'] and h['target'] in ops for h in handlers),
            'Incomplete caller exception table')
    bindings, counts = {}, Counter()
    for binding in method['bindings']:
        if binding['kind'] != 'missing_class_resolution':
            continue
        op, cp = key = binding['opcode'], binding['constant']
        require(_resolution_operand(binding)
                and 0 < cp <= 65535 and binding['implemented'] is False
                and binding['caller_class'] == method['Class'] and binding['caller_method'] == method['UID']
                and binding.get('protocol') and binding.get('descriptor')
                and binding['label'] == f"boom_batch_missing_class_{method['Class']}_{cp}_{op}"
                and bindings.setdefault(key, binding) == binding, 'Wrong terminal resolution binding')
        counts[key] += 1
    require(bool(bindings) != complete_reference
            and counts == Counter(k for k in map(resolution_key, ops.values()) if k in bindings),
            'Incomplete caller resolution operands')
    edges, resolutions = {}, {}
    for pc, op in ops.items():
        code = op['wide_opcode'] or op['opcode']
        require(code not in (168, 169, 201), 'Legacy subroutine requires a separate proof')
        key = resolution_key(op)
        if key in bindings:
            resolutions[pc] = bindings[key]
        if key in bindings and code not in NULLABLE_CASTS:
            successors = set()
        else:
            successors = set(RAW.successors(op, len(body)))
            require(successors <= ops.keys(), 'Branch target outside original instructions')
        successors.update(h['target'] for h in handlers if h['start'] <= pc < h['end'])
        edges[pc] = successors
    seen, pending = set(), [0]
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        op = ops[pc]
        require((pc in resolutions and op['opcode'] not in NULLABLE_CASTS) or op['next'] < len(body)
                or op['opcode'] in (167, 170, 171, 172, 173, 174, 175, 176, 177, 191, 200),
                'Reachable execution falls off original Code')
        pending.extend(edges[pc] - seen)
    stops = {pc: binding for pc, binding in resolutions.items() if pc in seen}
    require((stops or (complete_reference and seen == ops.keys())) and method['emitted_PCs'] == sorted(seen)
            and [r['pc'] for r in method.get('reference_maps', [])] == sorted(seen),
            'Incomplete caller control flow or reference maps')
    return [op for pc, op in ops.items() if pc in seen], stops


def _null_branch(prefix, pc, binding, text):
    """Require the null branch to skip precisely this failing cast."""
    label = f'{prefix}_L{pc}'
    end = f'{prefix}_P{pc}_unresolved_null'
    require(text.count(f'{label}:\n') == 1 and text.count(end) == 2, 'Changed cast labels')
    block = text.split(f'{label}:\n', 1)[1].split('\n' + prefix + '_L', 1)[0] + '\n'
    compare = re.search(rf'^    cmp (QWORD PTR \[rsp\+\d+\]),0\n    je {end}$', block, re.M)
    call = block.find(f"    call {binding['label']}\n")
    after = block.find(f'    jmp {prefix}_throw\n    {end}:\n')
    require(compare and compare.end() < call < after, 'Wrong null branch or cast exception path')
    tail = block.split(end + ':\n', 1)[1].splitlines()
    expected = [f'    mov {compare[1]},0'] if binding['opcode'] == 193 else []
    require(tail == expected, 'Changed null cast result')


def check_emission(method, sites, text, *, complete_reference=False):
    """Match each reachable resolution site and the actual MASM exception dispatcher."""
    live, stops = reachable(method, complete_reference=complete_reference)
    uid = method['UID']
    wanted = [dict(UID=uid, Class=method['Class'], PC=pc, label=b['label'], binding=b,
                   negative_proof_qualified=False) for pc, b in stops.items()]
    require(len(sites) == len(wanted), 'Different number of emitted resolution sites')
    for site, expected in zip(sites, wanted):
        binding = expected['binding']
        if 'resolution_path' not in binding:
            continue
        # The source reader and the bridge independently walk the class graph.
        # Keep the exact path attached to its reachable instruction here.
        path = site.get('definition_path')
        require(isinstance(path, list) and len(path) == len(binding['resolution_path'])
                and all(isinstance(row, dict) and type(row.get('class_id')) is int
                        and row['class_id'] == cid and row.get('internal_name')
                        and row['internal_name'] != binding['protocol']
                        and row.get('defining_loader') in ('bootstrap', 'platform', 'vanilla-application')
                        and re.fullmatch('[0-9a-f]{64}', row.get('class_sha256', ''))
                        for row, cid in zip(path, binding['resolution_path']))
                and path[0]['internal_name'] == binding.get('resolution_owner', binding['descriptor']),
                'Changed or missing definition path for reachable resolution')
        expected['definition_path'] = path
    require(sites == wanted, 'Emitted resolution sites differ from reachable instructions')
    prefix = f'boom_m{uid}_body'
    labels = [int(n) for n in re.findall(rf'^{prefix}_L(\d+):\s*$', text, re.M)]
    refs = {int(n) for n in re.findall(rf'\b{prefix}_L(\d+)\b', text)}
    require(labels == [op['pc'] for op in live] and refs == set(labels),
            'Missing or external bytecode label')
    calls = []
    position = None
    for line in text.splitlines():
        if label := re.fullmatch(rf'{prefix}_L(\d+):', line):
            position = int(label[1])
        elif call := re.fullmatch(r'\s*call (boom_batch_missing_class_\d+_\d+_\d+)\s*', line):
            calls.append((position, call[1]))
    require(calls == [(pc, b['label']) for pc, b in stops.items()], 'Moved or missing terminal call')
    casts = {pc for pc, b in stops.items() if b['opcode'] in NULLABLE_CASTS}
    require(text.count('_unresolved_null') == 2 * len(casts), 'Unexpected resolution bypass')
    for pc in casts:
        _null_branch(prefix, pc, stops[pc], text)
    targets = sorted({h['target'] for h in method['original_handlers']} & refs)
    trigger = '    call boom_exception_match32\n'
    if not method['original_handlers']:
        require(trigger not in text and f'boom_handlers{uid} ' not in text, 'Unexpected exception table')
        return dict(UID=uid, reachable_PCs=labels, handler_targets=[], resolution_PCs=list(stops))
    start = text.find(trigger)
    end = text.find(prefix + '_unhandled:', start)
    require(start >= 0 and end > start and text.count(trigger) == 1, 'Missing exception dispatcher')
    region = text[start:end]
    pairs = re.findall(rf'^    cmp DWORD PTR \[rsp\+\d+\], (\d+)\n    je {prefix}_L(\d+)$', region, re.M)
    require([(int(tag), int(pc)) for tag, pc in pairs] == [(pc + 1, pc) for pc in targets]
            and region.count('    je ') == len(targets), 'Wrong exception handler dispatch')
    return dict(UID=uid, reachable_PCs=labels, handler_targets=targets, resolution_PCs=list(stops))


def original_code(sources, owner, method):
    uid, slot = method['UID'], method['declared_slot']
    raw = sources.raw(owner)
    original = raw.methods[slot]
    code = raw.code(original)
    require(owner['method_ids'][slot] == uid and raw.name == owner['name']
            and original['name'] == method['name'] and original['descriptor'] == method['descriptor']
            and original['access'] == method['access'] and code and code['bytes'].hex() == method['Code_hex']
            and code['handlers'] == method['original_handlers'], 'Original handler method changed')
    return code


def handler_table(sources, owner, method, text):
    """Resolve the entire original table, including rows for unreachable ranges."""
    uid = method['UID']
    code = original_code(sources, owner, method)
    throwable = sources.lookup('bootstrap', 'java/lang/Throwable')
    require(throwable and throwable['origin']['source_id'] == 'jdk:java.base', 'Missing bootstrap Throwable')
    rows = f'boom_handler_rows{uid}'
    result = (f".const\nALIGN 8\nboom_handlers{uid} DWORD 045584348h, 1, {len(code['handlers'])}, 0\n"
              f"    QWORD OFFSET {rows}, OFFSET boom_runtime_type_map, OFFSET boom_t{throwable['id']}\n"
              f"{rows} LABEL BYTE\n")
    for handler in code['handlers']:
        name = handler['catch_type']
        target = '0'
        if name is not None:
            cls = sources.lookup(owner['origin']['loader'], name)
            require(cls and (cls['id'] == throwable['id']
                    or throwable['id'] in sources.types[cls['id']]['ancestors']), 'Catch must resolve to Throwable')
            target = f"OFFSET boom_t{cls['id']}"
        result += (f"    DWORD {handler['start']}, {handler['end']}, {handler['target']}, 0\n"
                   f'    QWORD {target}\n')
    require(text.count('.const\n') == 1 and text.count(result + '.code\n') == 1,
            'Original handler table differs from replay')
    return result


def _original_owner(sources, loader, name):
    cls = sources.lookup(loader, name)
    require(cls and not cls['origin'].get('generated') and not cls['origin'].get('transformed'),
            'Expected original reference owner')
    raw = sources.raw(cls)
    require(raw.name == name, 'Changed reference owner')
    return cls, raw


def _instance_method(sources, owner, ref, opcode):
    """Resolve only direct constructors, superclass calls and unique interface declarations."""
    loader = owner['origin']['loader']
    interface = opcode == 185
    constructor = ref['name'] == '<init>'
    require(ref.get('interface') is interface and (not ref['name'].startswith('<')
            or (constructor and not interface)), 'Unexpected instance method reference')
    if not interface and not constructor:
        require(sources.raw(owner).parent == ref['owner'], 'Expected an immediate superclass reference')
    found, active = {}, set()

    def visit(current_loader, name):
        cls, raw = _original_owner(sources, current_loader, name)
        cid = cls['id']
        require(cid not in active and bool(raw.access & 0x200) == interface,
                'Invalid reference hierarchy')
        active.add(cid)
        matches = [(i, m) for i, m in enumerate(raw.methods)
                   if (m['name'], m['descriptor']) == (ref['name'], ref['descriptor'])]
        if matches:
            require(len(matches) == 1, 'Duplicate instance method declaration')
            found[cid] = cls, *matches[0]
        elif not constructor:
            for parent in (raw.interfaces if interface else [raw.parent] if raw.parent else []):
                visit(cls['origin']['loader'], parent)
        active.remove(cid)

    visit(loader, ref['owner'])
    require(len(found) == 1, 'Missing or ambiguous instance method declaration')
    cls, slot, member = next(iter(found.values()))
    access = member['access']
    if interface:
        require(access & 0xb == 1, 'Expected public instance interface method')
    else:
        same_package = (loader == cls['origin']['loader'] and
                        owner['name'].rpartition('/')[0] == cls['name'].rpartition('/')[0])
        require(not access & 0x50a and (same_package or access & 1 or (not constructor and access & 4)),
                'Expected accessible Java instance target')
    return cls, slot, member


def _instance_field(sources, owner, slot, member, opcode, block):
    # The compiler numbers fields in declaration order, including static slots.
    cid = owner['id']
    require(sources.classes[cid] == owner and not member['access'] & 8 and
            (opcode == 180 or not member['access'] & 16), 'Unexpected instance field access')
    index = sum(len(cls['fields']) for cls in sources.classes[:cid]) + slot
    label = f'boom_field_map{index}'
    if member['descriptor'] == 'Z' and opcode == 180:
        operation = '    movzx eax, BYTE PTR [rax+0]'
    else:
        require(member['descriptor'].startswith(('L', '[')), 'Unsupported instance field type')
        operation = '    mov rax, QWORD PTR [rax+0]' if opcode == 180 else '    mov QWORD PTR [r11+0], rax'
    require(block.splitlines().count(operation) == 1 and
            0 <= block.find(f'    call {label}\n') < block.index(operation), 'Changed instance field access')
    return label


def check_static_forwarder(sources, owner, method, text, imports):
    return _check_complete_forwarder(sources, owner, method, text, imports, instance=False)


def check_instance_forwarder(sources, owner, method, text, imports):
    return _check_complete_forwarder(sources, owner, method, text, imports, instance=True)


def _check_complete_forwarder(sources, owner, method, text, imports, *, instance):
    """Verify complete Code passing unresolved references between declared methods.

    An unavailable descriptor type need not trigger resolution. Preserve both
    branches, exception handlers and all calls to actual instructions.
    """
    code = original_code(sources, owner, method)
    uid, cid = method['UID'], owner['id']
    raw, loader = sources.raw(owner), owner['origin']['loader']
    require(bool(method['access'] & 8) != instance and not method['access'] & 0x500 and method['Class'] == cid,
            'Expected original Java forwarder of matching kind')
    flow = check_emission(method, [], text, complete_reference=True)
    prefix = f'boom_m{uid}_body_L'
    ops = list(RAW.stream(code['bytes']))
    missing, calls, bindings, fields, expected = set(), [], [], set(), []

    allocations = []
    # A static entry can ensure its own class before reaching the first Code label.
    if not instance and f'boom_class{cid}' in imports:
        entry = text.split(f'{prefix}0:\n', 1)[0].splitlines()
        setup = [f'    lea rcx, boom_class{cid}', '    call boom_class_ensure32']
        require([line for line in entry if line in setup] == setup, 'Changed static entry class preparation')
        fields.add(f'boom_class{cid}')
    ordinary = (18, 19, 178, 184, 185)
    allowed = ordinary + (180, 181, 183, 187) if instance else ordinary

    def descriptors(value):
        for desc in re.findall(r'\[*L[^;]+;', value):
            if sources.lookup(loader, desc.lstrip('[')[1:-1]) is None:
                missing.add(desc)

    descriptors(method['descriptor'])
    for op in ops:
        pc, opcode = op['pc'], op['opcode']
        block = text.split(f'{prefix}{pc}:\n', 1)[1].split('\n' + prefix, 1)[0]
        if opcode in (1, 42, 43, 44, 45, 75, 76, 77, 78, 176, 177):
            continue
        if instance and opcode == 89:
            continue
        if opcode in (153, 154) or (instance and opcode == 167):
            branch = {153: 'je', 154: 'jne', 167: 'jmp'}[opcode]
            require(block.splitlines().count(f"    {branch} {prefix}{op['operand']['Branch']}") == 1,
                    'Changed deferred-reference branch')
            continue
        require(opcode in allowed, 'Unsupported deferred reference operation')
        cp = resolution_key(op)[1]
        if opcode == 187:
            require(raw.cp[cp][0] == 7, 'Expected original allocation type')
            cls, target = _original_owner(sources, loader, raw.class_name(cp))
            require(not target.access & 0x600, 'Expected concrete allocation type')
            allocated = cls['id']
            setup = [f'    lea rcx, boom_class{allocated}', '    call boom_class_ensure32',
                     f'    lea rdx, boom_layout{allocated}', '    call boom_object_new']
            lines = block.splitlines()
            require([l for l in lines if l in setup] == setup, 'Changed allocation or class preparation')
            fields.update((f'boom_class{allocated}', f'boom_layout{allocated}'))
            allocations.append(cls['id'])
            continue
        if opcode in (18, 19):
            require(raw.cp[cp][0] == 8, 'Expected original String constant')
            label = f'boom_batch_literal_load_{cid}_{cp}'
            identity = dict(kind='string_literal_resolution', descriptor='Ljava/lang/String;',
                            protocol='java/lang/String', resolved_method=None)
        else:
            ref = raw.member(cp)
            cls, target = _original_owner(sources, loader, ref['owner'])
            descriptors(ref['descriptor'])
            symbolic = cls['id']
            if instance and opcode in (183, 185):
                cls, slot, member = _instance_method(sources, owner, ref, opcode)
                if opcode == 185:
                    args = RAW.descriptor(ref['descriptor'])['parameters']
                    slots = 1 + sum(2 if p in ('Long', 'Double') else 1 for p in args)
                    require(op['operand']['Interface']['count'] == slots, 'Changed interface argument count')
                else:
                    if ref['name'] == '<init>':
                        require(allocations and allocations.pop() == cls['id'], 'Unmatched allocation')
                    callee = cls['method_ids'][slot]
                    calls.append(dict(PC=pc, target=callee))
                    expected.append((pc, f'boom_m{callee}'))
                    continue
            else:
                members = target.fields if opcode in (178, 180, 181) else target.methods
                matches = [(i, r) for i, r in enumerate(members)
                           if r['name'] == ref['name'] and r['descriptor'] == ref['descriptor']]
                require(len(matches) == 1, 'Expected unique declared member')
                slot, member = matches[0]
            if opcode in (180, 181):
                require(raw.cp[cp][0] == 9 and cls['id'] == cid, 'Expected own instance field')
                expected.append((pc, _instance_field(sources, owner, slot, member, opcode, block)))
                continue
            if opcode == 178:
                require(raw.cp[cp][0] == 9 and cls['id'] == cid and member['access'] & 8,
                        'Expected own static field')
                symbol = f'boom_s{cid}_{slot}'
                require(block.count('[' + symbol + ']') == 1, 'Changed static field load')
                fields.add(symbol)
                continue
            callee = cls['method_ids'][slot]
            if opcode == 184:
                require(cls['id'] == cid and ref.get('interface') is False and not ref['name'].startswith('<')
                        and member['access'] & 0x508 == 8, 'Expected own static Java target')
                calls.append(dict(PC=pc, target=callee))
                expected.append((pc, f'boom_m{callee}'))
                continue
            require(ref.get('interface') is True and target.access & 0x200 and member['access'] & 0xb == 1,
                    'Expected original public interface member')
            label = f'boom_batch_call_{cid}_{cp}_185'
            identity = dict(kind='virtual_dispatch', descriptor=ref['descriptor'], resolved_method=callee,
                            dispatch=dict(symbolic_owner=symbolic, receiver_constraint=symbolic,
                                          resolved_owner=cls['id'], resolved_index=slot, interface=True))
        expected.append((pc, label))
        bindings.append(dict(identity, caller_class=cid, caller_method=uid, opcode=opcode, constant=cp,
                             label=label, implemented=False))
    actual, pc = [], None
    for line in text.splitlines():
        if label := re.fullmatch(rf'{prefix}(\d+):', line):
            pc = int(label[1])
        elif call := re.fullmatch(r'\s*call (boom_m\d+|boom_batch_\w+|boom_field_map\d+)', line):
            actual.append((pc, call[1]))
    require(not allocations and expected == actual and bindings == method['bindings']
            and fields | {label for _, label in expected}
            == {n for n in imports if re.fullmatch(r'boom_(m\d+|s\d+_\d+|batch_\w+|field_map\d+|class\d+|layout\d+)', n)},
            'Reference calls, fields or bindings differ')
    deferred = method['deferred_types']
    require(missing and len(deferred) == len(missing) and all(r['initiating_loader'] == loader for r in deferred)
            and {r['descriptor'] for r in deferred} == missing, 'Deferred signature or loader differs')
    return dict(UID=uid, loader=loader, descriptors=sorted(missing), calls=calls,
                handler_targets=flow['handler_targets'], complete_reference=True)


def check_reference_forwarder(sources, owner, method, text, imports):
    """Verify a direct method that transfers a reference with no class-resolution opcode.

    A previous verifier can reject an absent type in a signature. Only accept
    simple forwarding Code here. Verify the exact referenced declarations,
    dispatch choice and call PCs before allowing a fresh paired replay.
    """
    uid = method['UID']
    raw = sources.raw(owner)
    loader = owner['origin']['loader']
    code = original_code(sources, owner, method)
    ops = list(RAW.stream(code['bytes']))
    pcs = [op['pc'] for op in ops]
    require(ops and not method['bindings'] and not code['handlers'] and not method['access'] & 0x508
            and pcs == method['emitted_PCs'] == [r['pc'] for r in method['reference_maps']]
            and ops[-1]['opcode'] in (176, 177), 'Incomplete direct reference method')
    prefix = f'boom_m{uid}_body'
    labels = [int(i) for i in re.findall(rf'^{prefix}_L(\d+):$', text, re.M)]
    require(labels == pcs and 'boom_batch_missing_class_' not in text and '_unresolved_null' not in text,
            'Unexpected direct replay control flow')
    missing, calls = set(), []

    def descriptor_types(descriptor):
        for desc in re.findall(r'\[*L[^;]+;', descriptor):
            if sources.lookup(loader, desc.lstrip('[')[1:-1]) is None:
                missing.add(desc)

    descriptor_types(method['descriptor'])
    for op in ops[:-1]:
        pc, opcode = op['pc'], op['opcode']
        if opcode in (1, 2, 3, 4, 5, 6, 7, 8, 42, 43, 44, 45):
            continue
        require(opcode in (180, 182, 183), 'Unsupported operation in a direct reference method')
        ref = raw.member(op['operand']['Constant'])
        cls = sources.lookup(loader, ref['owner'])
        require(cls and not cls['origin'].get('generated') and not cls['origin'].get('transformed'),
                'Missing or generated member owner')
        target = sources.raw(cls)
        descriptor_types(ref['descriptor'])
        declarations = target.fields if opcode == 180 else target.methods
        matches = [(i, row) for i, row in enumerate(declarations)
                   if (row['name'], row['descriptor']) == (ref['name'], ref['descriptor'])]
        require(len(matches) == 1 and target.name == ref['owner'] and not matches[0][1]['access'] & 8,
                'Missing direct instance member')
        slot, member = matches[0]
        if opcode == 180:
            require(cls['id'] == owner['id'] and 'interface' not in ref, 'Expected an own field')
            continue
        require(ref.get('interface') is False and not member['access'] & 0x500 and (
            (opcode == 183 and ref['name'] == '<init>') or
            (opcode == 182 and not ref['name'].startswith('<') and
             (target.access & 16 or member['access'] & 16))), 'Unverified direct dispatch')
        callee = cls['method_ids'][slot]
        calls.append((pc, callee))
    actual, pc = [], None
    for line in text.splitlines():
        if label := re.fullmatch(rf'{prefix}_L(\d+):', line):
            pc = int(label[1])
        elif call := re.fullmatch(r'\s*call boom_m(\d+)', line):
            actual.append((pc, int(call[1])))
    require(actual == calls and {f'boom_m{n}' for _, n in calls} ==
            {s for s in imports if re.fullmatch(r'boom_m\d+', s)}, 'Changed direct call site or target')
    deferred = method['deferred_types']
    require(missing and len(deferred) == len(missing) and
            all(row['initiating_loader'] == loader for row in deferred) and
            {row['descriptor'] for row in deferred} == missing, 'Deferred signature or loader differs')
    return dict(UID=uid, loader=loader, descriptors=sorted(missing),
                calls=[dict(PC=pc, target=n) for pc, n in calls])


def roots(units, provided):
    """Derive extra selector roots from paired objects, without claiming providers."""
    classes, methods, calls, literals = set(), set(), set(), set()
    for unit in units:
        require(unit['complete_COFF_equal'] is True, 'Paired replay object required')
        for name in set(unit['imports']) - provided:
            if match := re.fullmatch(r'boom_m(\d+)', name):
                methods.add(int(match[1]))
            elif match := re.fullmatch(r'boom_(?:class(\d+)|s(\d+)_\d+)', name):
                classes.add(int(match[1] or match[2]))
            elif re.fullmatch(r'boom_batch_call_\d+_\d+_(182|185)', name):
                calls.add(name)
            elif re.fullmatch(r'boom_batch_literal_load_\d+_\d+', name):
                literals.add(name)
            else:
                require(re.fullmatch(r'boom_batch_missing_class_\d+_\d+_\d+', name),
                        'Unclassified replay import ' + name)
    return dict(classes=sorted(classes), methods=sorted(methods), calls=sorted(calls), literals=sorted(literals))


def unresolved_calls(method, assembly, names, *, complete_reference=False):
    """Account for unselected imports at their live bytecode positions only."""
    uid, cid = method['UID'], method['Class']
    positions, missing = [], set(names)
    live, _ = reachable(method, complete_reference=complete_reference)
    for op in live:
        pc, opcode = op['pc'], op['opcode']
        if opcode in (182, 185):
            cp = resolution_key(op)[1]
            label = f'boom_batch_call_{cid}_{cp}_{opcode}'
            kinds = ('array_clone', 'virtual_dispatch')
        elif opcode in (18, 19):
            cp = op['operand']['Constant']
            label = f'boom_batch_literal_load_{cid}_{cp}'
            kinds = ('literal_resolution', 'string_literal_resolution')
        else:
            continue
        if label not in names:
            continue
        candidates = [b for b in method['bindings'] if b['label'] == label and b['opcode'] == opcode]
        require(candidates and all(b == candidates[0] for b in candidates), 'Conflicting replay call binding')
        b = candidates[0]
        require(b['kind'] in kinds and b['caller_class'] == cid and b['caller_method'] == uid
                and b['constant'] == cp and b['implemented'] is False, 'Changed replay call binding')
        prefix = f'boom_m{uid}_body_L'
        block = assembly.split(f'{prefix}{pc}:\n', 1)[-1].split('\n' + prefix, 1)[0]
        require(f'{prefix}{pc}:\n' in assembly and block.splitlines().count(f'    call {label}') == 1,
                'Replay call moved or absent')
        positions.append(dict(kind=b['kind'], symbol=label, class_id=cid, source_sha256=method['Class_SHA256'],
                              UID=uid, PC=pc, binding=b.copy(), reason='Replay requires a selected call provider'))
        missing.discard(label)
    require(not missing, 'Unmatched replay import')
    return positions
