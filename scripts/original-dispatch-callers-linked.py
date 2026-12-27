"""Check emitted virtual and interface calls against their original bytecode positions."""
from collections import Counter
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


KINDS = {'virtual-dispatch': 182, 'interface-dispatch': 185}


def require(value, message):
    if not value:
        raise ValueError(message)


def _virtual_reader():
    spec = spec_from_file_location('linked_virtual_reader',
                                   Path(__file__).with_name('original-virtual-receiver-batch.py'))
    virtual = module_from_spec(spec)
    spec.loader.exec_module(virtual)
    return virtual


def _inherited_virtual(sources, method, call, site, selection, retained_dispatch):
    """Resolve a Methodref whose symbolic class inherits the named instance method."""
    require(sources is not None, 'Original hierarchy required for inherited virtual calls')
    caller = sources.classes[method['Class']]
    member = call['member']
    require(caller['origin']['sha256'] == method['Class_SHA256']
            and not caller['origin'].get('generated')
            and sources.raw(caller).member(call['constant']) == member,
            'Inherited call does not match the original constant pool')
    dispatch = site['dispatch']
    cls = sources.lookup(caller['origin']['loader'], member['owner'])
    require(cls and cls['id'] == dispatch['symbolic_owner'], 'Wrong symbolic owner')
    visited, hierarchy = set(), []
    while cls is not None:
        cid, origin = cls['id'], cls['origin']
        require(cid not in visited and not origin.get('generated') and not cls['access'] & 0x200,
                'Expected an acyclic chain of original classes')
        visited.add(cid)
        hierarchy.append(cls)
        raw = sources.raw(cls)
        require(raw.name == cls['name'] and len(raw.methods) == len(cls['method_ids']),
                'Inherited class inventory differs')
        hits = [(i, m) for i, m in enumerate(raw.methods)
                if (m['name'], m['descriptor']) == (member['name'], member['descriptor'])]
        if hits:
            require(len(hits) == 1 and len(visited) > 1, 'Expected a unique inherited declaration')
            slot, target = hits[0]
            break
        if not raw.parent:
            # The class Methodref keeps invokevirtual for both abstract
            # interface declarations and inherited defaults.
            virtual = _virtual_reader()
            cls = virtual._interface_owner(sources, hierarchy, member, dispatch)
            cid, origin = cls['id'], cls['origin']
            require(dispatch['receiver_constraint'] == hierarchy[0]['id'] and not dispatch['interface'],
                    'Interface declaration must preserve the symbolic class receiver')
            raw = sources.raw(cls)
            (slot, target), = [(i, m) for i, m in enumerate(raw.methods)
                               if (m['name'], m['descriptor']) == (member['name'], member['descriptor'])]
            break
        cls = sources.lookup(origin['loader'], raw.parent)
        require(cls and cls['name'] == raw.parent, 'Missing superclass declaration')
    uid = cls['method_ids'][slot]
    require(not target['access'] & (2 | 8)
            and (cid, slot, uid) == (dispatch['resolved_owner'], dispatch['resolved_index'],
                                      site['resolved_method']),
            'Inherited method resolution differs')
    code = raw.code(target)
    chosen = selection['selected_methods'].get(str(uid))
    if target['access'] & 0x400:
        if not cls['access'] & 0x200:
            virtual = _virtual_reader()
        require(raw.access == cls['access'] and not dispatch['interface']
                and dispatch.get('receiver_constraint') == hierarchy[0]['id'],
                'Wrong abstract declaration or symbolic receiver')
        table = selection.get('selected_dispatch_tables', {}).get(str(site['table']))
        require(table and table['id'] == site['table'], 'Missing abstract dispatch table')
        virtual.check_abstract_dispatch(cls, target, code, uid, selection['selected_methods'], table,
                                        caller=caller, hierarchy=hierarchy)
        return dict(owner=cid, method=uid, Code_SHA256=None, selected=False, abstract=True)
    require(code, 'Expected an original Java declaration')
    digest = sha256(code['bytes']).hexdigest()
    if chosen is not None:
        require(chosen == dict(class_id=cid, name=target['name'], descriptor=target['descriptor'],
                               code_sha256=digest, source_sha256=origin['sha256']),
                'Inherited target differs from selected code')
    else:
        # Some complete tables predate the current method group. An inherited
        # declaration in one of them can still lead to an unresolved entry.
        require(retained_dispatch and retained_dispatch['verified']
                and not retained_dispatch['receiver_pruning']
                and uid in retained_dispatch['retained_unselected_target_UIDs'],
                'Unselected inherited target needs retained dispatch evidence')
        table = selection['selected_dispatch_tables'][str(site['table'])]
        require([t['original_table'] for t in retained_dispatch['retained_tables']
                 if t['table_id'] == site['table']] == [table]
                and any(r['target'] == uid for r in table['rows']),
                'Inherited target does not belong to this retained table')
    return dict(owner=cid, method=uid, Code_SHA256=digest, selected=chosen is not None)


def qualify(methods, selection, calls, *, sources=None, retained_dispatch=None):
    """Account for repeated constant-pool references separately at every source PC."""
    by_uid = {method['UID']: method for method in methods}
    require(len(by_uid) == len(methods) and selection['dispatch_rows_pruned'] is False,
            'Distinct original methods with complete receiver tables required')
    bindings = Counter()
    bodies = {}
    for uid, method in by_uid.items():
        selected = selection['selected_methods'][str(uid)]
        code = bytes.fromhex(method['Code_hex'])
        require(sha256(code).hexdigest() == method['Code_SHA256'] == selected['code_sha256']
                and method['Class_SHA256'] == selected['source_sha256']
                and method['Class'] == selected['class_id'], 'Original caller changed')
        bodies[uid] = code, set(method['emitted_PCs'])
        for item in method['bindings']:
            if item['kind'] != 'virtual_dispatch':
                continue
            label = item['label']
            site = selection['selected_dispatch_sites'][label]
            require(item['caller_method'] == uid and site['caller_methods'].count(uid) == 1
                    and item['caller_class'] == method['Class'] and site['class_sha256'] == method['Class_SHA256']
                    and not site['diagnostic'] and item['opcode'] in (182, 185)
                    and item['dispatch']['interface'] is (item['opcode'] == 185)
                    and all(item[k] == site[k] for k in ('label', 'constant', 'caller_class', 'descriptor',
                                                         'opcode', 'dispatch', 'resolved_method')),
                    'Different dispatch binding')
            bindings[uid, label] += 1

    positions = {}
    for call in calls:
        inherited = call['kind'] == 'inherited-or-special-resolution' and call['opcode'] == 182
        if not inherited and call['kind'] not in KINDS:
            continue
        uid, pc = call['caller'], call['PC']
        require(uid in bodies and (uid, pc) not in positions, 'Unknown or repeated bytecode site')
        code, pcs = bodies[uid]
        opcode, cp = (182 if inherited else KINDS[call['kind']]), call['constant']
        end = pc + (5 if opcode == 185 else 3)
        require(call['opcode'] == opcode and pc in pcs and end in pcs and 0 <= pc < end < len(code)
                and code[pc] == opcode and int.from_bytes(code[pc+1:pc+3], 'big') == cp
                and (opcode != 185 or (code[pc+3] and not code[pc+4])), 'Wrong invocation instruction')
        label = f"boom_batch_call_{by_uid[uid]['Class']}_{cp}_{opcode}"
        require(bindings[uid, label] > 0, 'Missing original dispatch binding')
        site = selection['selected_dispatch_sites'][label]
        require(site['descriptor'] == call['member']['descriptor']
                and call['member']['interface'] is (opcode == 185), 'Different original invocation signature')
        bindings[uid, label] -= 1
        positions[uid, pc] = dict(caller=uid, PC=pc, end_PC=end, label=label, table=site['table'])
        if inherited:
            positions[uid, pc]['inherited'] = _inherited_virtual(
                sources, by_uid[uid], call, site, selection, retained_dispatch)
    require(positions and not any(bindings.values()), 'Incomplete virtual or interface call set')
    return [positions[key] for key in sorted(positions)]


def _markers(body, pcs):
    """Index all requested PC boundaries in one pass per x64 stack addressing mode."""
    require(all(type(pc) is int and 0 <= pc <= 0xffffffff for pc in pcs), 'Invalid trace position')
    matches = {}
    for prefix, size in ((b'\xc7\x84\x24', 4), (b'\xc7\x44\x24', 1)):
        offset = body.find(prefix)
        while offset >= 0:
            at = offset + len(prefix)
            end = at + size + 4
            if end <= len(body):
                pc = struct.unpack_from('<I', body, at + size)[0]
                if pc in pcs:
                    require(pc not in matches, 'Missing or ambiguous trace position')
                    slot = int.from_bytes(body[at:at+size], 'little', signed=True)
                    matches[pc] = offset, end, slot
            offset = body.find(prefix, offset + 1)
    require(matches.keys() == pcs, 'Missing or ambiguous trace position')
    return matches


def _marker(body, pc):
    return _markers(body, {pc})[pc]


def verify(image, symbols, materialized, plan):
    """Check direct calls to the expected dispatch adapters within the linked source PC spans."""
    ends = {}
    for start, end, _ in materialized['runtime_functions']:
        require(start not in ends and end > start, 'Invalid method unwind interval')
        ends[start] = end
    plan = list(plan)
    requested = {}
    for row in plan:
        requested.setdefault(row['caller'], set()).update((row['PC'], row['end_PC']))
    bodies, markers, result = {}, {}, []
    for row in plan:
        uid = row['caller']
        start = symbols[f'boom_m{uid}_body']
        require(start in ends and start > 0, 'Caller does not belong to the verified object')
        if uid not in bodies:
            length = ends[start] - start
            require(image.virtual_section(start, length)['flags'] & 0xa0000000 == 0x20000000,
                    'Expected read-only executable caller')
            bodies[uid] = image.at(start, length)
            markers[uid] = _markers(bodies[uid], requested[uid])
        body = bodies[uid]
        _, lo, slot = markers[uid][row['PC']]
        hi, _, end_slot = markers[uid][row['end_PC']]
        target = symbols[row['label']]
        require(0 <= slot == end_slot and lo < hi and target > 0
                and image.virtual_section(target, 1)['flags'] & 0xa0000000 == 0x20000000,
                'Invalid source interval or adapter')
        calls = [start + i for i in range(lo, hi - 4) if body[i] == 232
                 and start + i + 5 + struct.unpack_from('<i', body, i+1)[0] == target]
        require(len(calls) == 1, 'Expected one linked call to ' + row['label'] + ' at PC ' + str(row['PC']))
        if row.get('generated'):
            # Generated instance references also publish the instruction and method
            # to the exception context before passing the receiver argument array.
            context = b'\xc7\x43\x04' + struct.pack('<I', row['PC']) + b'\xc7\x43\x08' + struct.pack('<I', uid)
            setup = context + bytes.fromhex('48 8b cb 48 8d 54 24 40')
            require(row['incoming'] and not row['outgoing'] and slot == 280
                    and body[lo:lo + len(setup)] == setup and calls[0] == start + lo + len(setup),
                    'Different generated dispatch context or argument setup')
        result.append(dict(row, call_RVA=calls[0], adapter_RVA=target))
    require(result and len({x['call_RVA'] for x in result}) == len(result), 'Overlapping call sites')
    return result
