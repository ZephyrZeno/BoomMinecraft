"""Bind linear reference factories and their accessors to original bytecode and x64 call sites."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('allocation_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


READ = _load('original-int-getter-linked')
LINK = _load('original-thread-local-linked')
INHERITED = _load('original-inherited-field-calls')
IR = READ.FIELDS.IR
require = LINK.require


def _kind(value):
    if isinstance(value, dict) and ('Object' in value or 'Array' in value):
        return 'ref'
    require(value in ('Int', 'Void'), 'Unsupported factory value type')
    return value


def _signature(descriptor):
    signature = IR.descriptor(descriptor)
    args = [_kind(t) for t in signature['parameters']]
    require('Void' not in args, 'Void parameter')
    return args, _kind(signature['result'])


def _invocation(edge, method, raw, index, selected, sites):
    member = raw.member(index)
    uid, op, target = method['UID'], edge['opcode'], edge['target']
    label = edge['label']
    require(edge['member'] == member and not member['interface'], 'Wrong method reference')
    if edge['kind'] == 'virtual-dispatch':
        site = sites.get(label)
        require(site and not site['diagnostic'] and site['label'] == label
                and site['caller_class'] == method['Class'] and uid in site['caller_methods']
                and site['class_sha256'] == method['Class_SHA256'] and site['constant'] == index
                and site['opcode'] == op == 182 and site['resolved_method'] == target
                and site['descriptor'] == member['descriptor'], 'Wrong virtual call adapter')
    else:
        record = selected.get(str(target))
        require(record and edge['kind'] in ('original-code', 'selected') and label == f'boom_m{target}'
                and record['class_id'] == edge['defining_class'] and record['name'] == member['name']
                and record['descriptor'] == member['descriptor'], 'Different direct method')
    return member


def _reference_slot(opcode, index):
    if opcode == 25:  # aload
        return index
    require(42 <= opcode <= 45, 'Expected a reference local')
    return opcode - 42


def plan(method, sources, selection, calls, layouts, maps, *, inherited=False):
    """Keep the uninitialized pair below constructor arguments at each bytecode position.

    Use inherited mode for fields named through the caller. It checks both the
    declaring layout and the offset for the actual subclass receiver.
    """
    resolve_fields = INHERITED.plan if inherited else READ.FIELDS.plan_resolved
    fields = resolve_fields(method, sources, layouts, maps)
    caller = sources.classes[method['Class']]
    uid, code = method['UID'], bytes.fromhex(method['Code_hex'])
    raw = sources.raw(caller)
    original = raw.code(raw.methods[method['declared_slot']])
    ops = list(IR.stream(code))
    require(ops and not method['original_handlers'] and not original['handlers']
            and method['max_stack'] == original['max_stack'] and ops[-1]['opcode'] == 176,
            'Expected straight-line reference return')
    selected = selection['selected_methods']
    sites = selection.get('selected_dispatch_sites', {})
    edges = {r['PC']: r for r in calls}
    require(len(edges) == len(calls) and all(r['caller'] == uid for r in calls),
            'Duplicate PC or wrong caller')
    reads = {f['PC']: f for f in fields}
    locals_, result = _signature(method['descriptor'])
    require(result == 'ref', 'Expected reference factory or accessor')
    if not method['access'] & 8:
        locals_.insert(0, 'ref')
    steps, stack, allocated = [], [], None
    for i, op in enumerate(ops):
        pc, end, opcode = op['pc'], op['next'], op['opcode']
        index = int.from_bytes(code[pc + 1:end], 'big')

        def emit(label):
            steps.append(dict(caller=uid, PC=pc, end_PC=end, label=label))

        if opcode == 187:
            name = raw.class_name(index)
            allocated = sources.lookup(caller['origin']['loader'], name)
            require(i == 0 and allocated and allocated['name'] == name and not name.startswith('[')
                    and allocated == sources.classes[allocated['id']] and not allocated['origin'].get('generated')
                    and not allocated['access'] & 0x600 and ops[1]['opcode'] == 89,
                    'Expected new and dup for one concrete original class')
            emit('boom_class_ensure32')
            emit('boom_object_new')
            stack.append('new')
        elif opcode == 89:
            require(i == 1 and stack == ['new'], 'Unexpected dup')
            stack.append('new')
        elif opcode in (25, 27, 42, 43, 44, 45):  # aload, iload_1, aload_0 through aload_3
            slot = 1 if opcode == 27 else _reference_slot(opcode, index)
            require(slot < len(locals_) and slot < original.get('max_locals', len(locals_))
                    and locals_[slot] == ('Int' if opcode == 27 else 'ref'),
                    'Wrong local type')
            stack.append(locals_[slot])
        elif opcode == 180:
            field = reads.pop(pc, None)
            require(field and field['reference'] and field['constant'] == index and field['end_PC'] == end
                    and stack and stack[-1] == 'ref', 'Expected reference field on initialized receiver')
            emit(field['label'])
        elif opcode in (182, 183, 184):
            edge = edges.pop(pc, None)
            require(edge and edge['opcode'] == opcode and edge['end_PC'] == end
                    and edge['constant'] == index, 'Missing or different invocation')
            member = _invocation(edge, method, raw, index, selected, sites)
            args, ret = _signature(member['descriptor'])
            if opcode == 183:
                require(allocated and i == len(ops) - 2 and stack == ['new', 'new'] + args
                        and ret == 'Void' and member['name'] == '<init>' and member['owner'] == allocated['name']
                        and edge['defining_class'] == allocated['id'], 'Wrong constructor or uninitialized receiver')
                record = selected[str(edge['target'])]
                owner = sources.raw(allocated)
                hits = [j for j, m in enumerate(owner.methods) if m['name'] == '<init>'
                        and m['descriptor'] == member['descriptor'] and not m['access'] & 0x508]
                require(owner.name == allocated['name'] and len(hits) == 1
                        and allocated['method_ids'][hits[0]] == edge['target']
                        and record['source_sha256'] == allocated['origin']['sha256']
                        and record['code_sha256'] == sha256(owner.code(owner.methods[hits[0]])['bytes']).hexdigest(),
                        'Constructor source differs')
                stack = ['ref']
            else:
                operands = (['ref'] if opcode == 182 else []) + args
                start = len(stack) - len(operands)
                require(ret in ('ref', 'Int') and not member['name'].startswith('<') and start >= 0
                        and stack[start:] == operands, 'Wrong factory call inputs or result')
                stack[start:] = [ret]
            emit(edge['label'])
        else:
            require(opcode == 176 and i == len(ops) - 1 and stack == ['ref'], 'Invalid reference return or opcode')
        require(len(stack) <= method['max_stack'], 'Factory stack exceeds Code limit')
    require(steps and not reads and not edges, 'Unused invocation or field site')
    return dict(steps=steps, fields=fields, allocation=allocated['id'] if allocated else None)


def _capture_slots(method):
    """Read constructor argument order from a direct new/dup/aload*/invokespecial/areturn."""
    code = bytes.fromhex(method['Code_hex'])
    ops = list(IR.stream(code))
    require(sha256(code).hexdigest() == method['Code_SHA256'] and not method['original_handlers']
            and [op['pc'] for op in ops] == method['emitted_PCs'] and len(ops) >= 5
            and [op['opcode'] for op in (ops[0], ops[1], ops[-2], ops[-1])] == [187, 89, 183, 176],
            'Expected straight-line constructor captures')
    args, result = _signature(method['descriptor'])
    count = len(args) + int(not method['access'] & 8)
    require(result == 'ref' and all(kind == 'ref' for kind in args)
            and 0 < count == method['max_locals'] <= 16
            and len(ops) - 2 <= method['max_stack'] and len(ops) - 4 <= 7,
            'Expected compact reference arguments')
    slots = []
    for op in ops[2:-2]:
        pc = op['pc']
        local = _reference_slot(op['opcode'], code[pc + 1])
        require(local < count, 'Invalid capture local')
        slots.append(dict(PC=pc, local=local))
    return slots


def _capture_moves(body, method, assembly, call_offset):
    """Check each Win64 argument copy, including repeated and reordered references."""
    slots = _capture_slots(method)
    pcs = method['emitted_PCs']
    spans = READ.STEPS._trace(body, method['UID'], pcs, assembly)
    count = method['max_locals']
    stack = 192 + 8 * count

    def load(offset):
        return bytes.fromhex('488b8424') + offset.to_bytes(4, 'little')

    def save(offset):
        return bytes.fromhex('48898424') + offset.to_bytes(4, 'little')

    def block(pc):
        _, lo, hi = spans[pc]
        return body[lo:hi]

    # The trace frame follows the local and operand slots, so its marker uses disp32.
    first = spans[0][1] - 11
    init = b''.join((bytes.fromhex('488b42') + bytes([8*i]) if i else bytes.fromhex('488b02'))
                    + save(192 + 8*i) for i in range(count))
    require(first >= len(init) and body[first - len(init):first] == init
            and block(0).endswith(save(stack)) and block(pcs[1]) == load(stack) + save(stack + 8),
            'Different factory inputs or allocation slots')
    for i, slot in enumerate(slots):
        require(block(slot['PC']) == load(192 + 8*slot['local']) + save(stack + 16 + 8*i),
                'Wrong constructor capture source or destination')
    outgoing = b''.join(load(stack + 8 + 8*i) + bytes.fromhex('48894424') + bytes([64 + 8*i])
                        for i in range(1 + len(slots)))
    _, lo, hi = spans[pcs[-2]]
    require(body[lo:call_offset] == outgoing + bytes.fromhex('488b4c2430488d542440')
            and body.startswith(load(stack), hi + 11), 'Different constructor arguments or returned object')
    return slots


def verify(image, symbols, material, method, assembly, batch, maps, *, captures=False):
    """Verify traced calls, allocation operands and field maps in the current linked image."""
    actual = READ.STEPS.verify(image, symbols, material, method, assembly, batch['steps'])
    if batch['allocation'] is not None:
        LINK.allocation_references(image, symbols, actual[:2], batch['allocation'])
    records = {m['id']: m['rows'] for m in maps}
    require(len(records) == len(maps), 'Ambiguous receiver map')
    fields = [dict(PC=f['PC'], map_id=f['map_id'], **READ._field_map(image, symbols, f, records[f['map_id']]))
              for f in batch['fields']]
    result = dict(steps=actual, fields=fields, allocation=batch['allocation'], execution_inferred=False)
    if captures:
        require(batch['allocation'] is not None and len(actual) == 3 and not fields
                and actual[-1]['PC'] == method['emitted_PCs'][-2], 'Expected one direct constructor')
        start = symbols[f"boom_m{method['UID']}_body"]
        end, = [hi for lo, hi, _ in material['runtime_functions'] if lo == start]
        result['captures'] = _capture_moves(image.at(start, end - start), method, assembly,
                                            actual[-1]['call_RVA'] - start)
    return result
