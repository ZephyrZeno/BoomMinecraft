"""Join ordinary Java callers, retained receiver tables and direct calls.

A virtual native declaration can be bound directly only when overriding is
excluded. Keep one call per bytecode position, even for repeated Methodrefs.
The PE check preserves pending overrides and distinguishes them from Code.
"""
from collections import Counter
from hashlib import sha256
import importlib.util
import struct
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('retained_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('original-dispatch-callers-linked')
ADAPTERS = _load('original-dispatch-adapters-linked')
ENTRIES = _load('original-dispatch-entries-linked')
BATCH = _load('original-entry-call-batch')
STUBS = _load('original-diagnostic-retirement-source')
MIXED = _load('original-mixed-call-path')
require = CALLS.require


def native_calls(methods, edges, declarations, provided):
    """Check final invokevirtual bindings against original declarations and emitted instructions."""
    remaining, positions, bindings = {}, {}, Counter()
    for method in methods:
        uid = method['UID']
        body = bytes.fromhex(method['Code_hex'])
        require(uid not in positions and sha256(body).hexdigest() == method['Code_SHA256'],
                'Duplicate or altered Java caller')
        positions[uid] = {op['pc']: op for op in BATCH.IR.stream(body)}
        require(list(positions[uid]) == method['emitted_PCs'], 'Missing original instruction')
        for ref in method['bindings']:
            if ref['kind'] == 'native_declaration':
                require(ref['caller_method'] == uid and ref['caller_class'] == method['Class'],
                        'Native declaration moved to another caller')
                bindings[uid, ref['constant'], ref['opcode'], ref['resolved_method'],
                         ref['descriptor'], ref['label']] += 1
    used = set()
    for edge in edges:
        if edge['kind'] != 'native':
            continue
        uid, pc, target = edge['caller'], edge['PC'], edge['target']
        member, index = edge['member'], edge['constant']
        op = positions.get(uid, {}).get(pc)
        require(op and (uid, pc) not in remaining and op['opcode'] == edge['opcode'] == 182
                and op['operand']['Constant'] == index > 0 and op['next'] in positions[uid],
                'Missing, repeated or changed native invocation')
        decl = declarations.get(target)
        require(decl and decl['UID'] == target and decl['ClassID'] == edge['defining_class']
                and decl['access'] & 0x511 == 0x111 and not decl['access'] & 8
                and decl['Code_SHA256'] is None and member == dict(owner=decl['Class'], name=decl['name'],
                    descriptor=decl['descriptor'], interface=False), 'Expected a final public instance native')
        label = f'boom_m{target}'
        key = uid, index, 182, target, member['descriptor'], label
        require(bindings[key] > 0 and label in provided, 'Missing native binding or provider')
        bindings[key] -= 1
        remaining[uid, pc] = dict(caller=uid, PC=pc, end_PC=op['next'], label=label)
        used.add(target)
    require(not any(bindings.values()) and used == declarations.keys(), 'Unaccounted native declaration')
    return list(remaining.values())


def selected_calls(sources, previous, methods, edges, provided):
    """Check direct calls to selected class methods and resolved interface members."""
    by_uid = {m['UID']: m for m in methods}
    callers, positions = {}, {}
    selected = previous['selected_methods']
    for edge in edges:
        if edge['kind'] != 'selected':
            continue
        uid, pc = edge['caller'], edge['PC']
        require(edge['opcode'] in (182, 183, 184, 185) and uid in by_uid and (uid, pc) not in positions,
                'Expected a unique original direct call')
        if uid not in callers:
            method = by_uid[uid]
            cls = sources.classes[method['Class']]
            require(cls['method_ids'].count(uid) == 1, 'Ambiguous original caller')
            item, raw, code = BATCH._method(sources, cls, cls['method_ids'].index(uid), selected)
            require(code and not item['already_selected_Code'] and code['bytes'] == bytes.fromhex(method['Code_hex'])
                    and item['Code_SHA256'] == method['Code_SHA256']
                    and item['origin']['sha256'] == method['Class_SHA256'], 'Changed direct caller')
            ops = {op['pc']: op for op in BATCH.IR.stream(code['bytes'])}
            require(list(ops) == method['emitted_PCs'], 'Incomplete direct caller')
            callers[uid] = cls, item, raw, ops
        cls, item, raw, ops = callers[uid]
        op = ops.get(pc)
        require(op and op['opcode'] == edge['opcode'] and op['next'] in ops, 'Missing direct Java call')
        if op['opcode'] == 185:
            # Only the defining interface's own private declaration has a
            # fixed entry here. Resolve the member and argument slots again.
            actual, pending = BATCH._resolve(sources, selected, item, raw, op)
            require(not pending and actual.get('private_interface') is True
                    and actual['kind'] == 'selected' and actual['defining_class'] == cls['id']
                    and edge == dict(actual, caller=uid), 'Expected a selected private interface call')
            label = f"boom_m{actual['target']}"
            require({label, label + '_body'} <= provided, 'Missing compiled private interface method')
            positions[uid, pc] = dict(caller=uid, PC=pc, end_PC=op['next'], label=label)
            continue
        static = op['opcode'] == 184
        # A direct superclass invocation uses the same opcode as a constructor.
        # Re-resolve it below so the edge alone cannot authorize a direct call.
        superclass = op['opcode'] == 183 and 'direct_superclass' in edge
        constructor = op['opcode'] == 183 and not superclass
        if constructor:
            member = raw.member(op['operand']['Constant'])
            require(member['name'] == '<init>' and member['descriptor'].endswith(')V')
                    and member['interface'] is False, 'Expected a class constructor')
        else:
            require(not edge['member']['name'].startswith('<'), 'Invalid direct method name')
        # Inherited invokevirtual resolution needs the declaring class of
        # the original method, including its loader and symbolic owner.
        actual, pending = BATCH._resolve(sources, selected, item, raw, op)
        interface = edge['member']['interface']
        require(not pending and dict(actual, caller=uid) == edge and (static or not interface),
                'Original declaration or dispatch changed')
        target = edge['target']
        owner = sources.classes[edge['defining_class']]
        require(owner['method_ids'].count(target) == 1, 'Ambiguous direct target')
        decl, declaring, body = BATCH._method(sources, owner, owner['method_ids'].index(target), selected)
        # A class Methodref can resolve to a default on an interface. _resolve
        # has rechecked the final receiver, its ancestors and the unique declaration.
        default = op['opcode'] == 182 and 'default_interface' in actual
        if default:
            require(not interface and actual['default_interface'] == owner['id'] != actual['final_receiver']
                    and owner['access'] & 0x611 == 0x601 and decl['access'] & 0x53f == 1,
                    'Invalid default for a final receiver')
        else:
            require(bool(owner['access'] & 0x200) is interface, 'Method reference and declaration kind differ')
        if interface:
            # invokestatic resolves the declaration on this exact interface.
            # A same-signature method on a parent is not inherited.
            require(owner['access'] & 0x611 == 0x601 and declaring.access == owner['access']
                    and declaring.name == owner['name'] == edge['member']['owner']
                    and owner['id'] == edge['defining_class'] and not decl['access'] & 0x10,
                    'Invalid public static interface declaration')
        label = f'boom_m{target}'
        chain = actual.get('superclass_chain')
        protected_final = op['opcode'] == 182 and 'protected_final_receiver' in actual
        own_final = (op['opcode'] == 182 and actual.get('final_receiver') == cls['id']
                     and cls['access'] & 0x10 and decl['access'] & 4)
        package_final = op['opcode'] == 182 and 'package_final_receiver' in actual
        allowed = (9,) if static else (1, 4) if superclass else (1,)
        if protected_final or own_final:
            allowed = (4,)
        if package_final:
            allowed = (0,)
        require(body and decl['already_selected_Code'] and decl['access'] & 0x50f in allowed
                and label in provided, 'Missing compiled direct method')
        row = dict(caller=uid, PC=pc, end_PC=op['next'], label=label)
        if static:
            # A static entry must initialize the declaring class. Its callable
            # address is distinct from the method body verified at link time.
            require(owner['access'] & 1 and owner['name'] == edge['member']['owner']
                    and not decl['access'] & 0x20 and label + '_body' in provided,
                    'Expected a compiled public static method')
            row.update(target=target, owner=owner['id'])
        elif constructor:
            require(owner['access'] & 1 and owner['name'] == member['owner'] and decl['name'] == '<init>'
                    and not decl['access'] & ~0x1881, 'Invalid public constructor declaration')
        elif package_final:
            require(actual['package_final_receiver'] == cls['id'] != owner['id']
                    and raw.name == edge['member']['owner'] and decl['access'] & 0x30 == 0x10
                    and label + '_body' in provided, 'Invalid inherited package-private final method')
        elif own_final:
            require(cls['id'] != owner['id'] and raw.name == edge['member']['owner']
                    and not decl['access'] & 0x20 and label + '_body' in provided,
                    'Invalid protected method on a final receiver')
        elif protected_final:
            require(actual['protected_final_receiver'] == cls['id'] != owner['id']
                    and raw.name == edge['member']['owner'] and decl['access'] & 0x30 == 0x10
                    and label + '_body' in provided, 'Invalid inherited protected final method')
        elif superclass and chain:
            require(len(chain) >= 2 and chain[0] == edge['direct_superclass'] and chain[-1] == owner['id']
                    and raw.parent == edge['member']['owner'] and not decl['access'] & 0x20,
                    'Invalid inherited superclass method')
        elif superclass:
            require(owner['id'] == edge['direct_superclass'] and owner['access'] & 1
                    and raw.parent == owner['name'] == edge['member']['owner']
                    and not decl['access'] & 0x20, 'Invalid direct superclass method')
        elif not default:
            require((owner['access'] | decl['access']) & 0x10, 'Overridable virtual target')
        positions[uid, pc] = row
    return list(positions.values())


def selected_sequence(sources, previous, methods, edges, provided):
    """Require a complete sequence of calls to methods already compiled in the parent image."""
    expected = [(m['UID'], op['pc']) for m in methods
                for op in BATCH.IR.stream(bytes.fromhex(m['Code_hex'])) if 182 <= op['opcode'] <= 186]
    require(expected and len({m['UID'] for m in methods}) == len(methods)
            and {uid for uid, _ in expected} == {m['UID'] for m in methods}
            and all(e['kind'] == 'selected' for e in edges),
            'Expected distinct callers with only previously compiled targets')
    calls = selected_calls(sources, previous, methods, edges, provided)
    indexed = {(r['caller'], r['PC']): r for r in calls}
    require(len(calls) == len(edges) == len(expected) and set(expected) == indexed.keys(),
            'Missing or repeated source invocation')
    return [indexed[pos] for pos in expected]


def cast_sites(sources, current, methods):
    """Resolve named checkcast targets from the caller's class file and loader."""
    result, seen = [], set()
    for method in methods:
        uid, slot = method['UID'], method['declared_slot']
        cls = sources.classes[method['Class']]
        require(uid not in seen and 0 <= slot < len(cls['method_ids']) and cls['method_ids'][slot] == uid,
                'Missing or repeated original cast caller')
        seen.add(uid)
        item, raw, code = BATCH._method(sources, cls, slot, current['selected_methods'])
        require(item['already_selected_Code'] and code and item['origin']['sha256'] == method['Class_SHA256']
                and item['Code_SHA256'] == method['Code_SHA256'] and code['bytes'].hex() == method['Code_hex'],
                'Different selected cast caller')
        ops = list(BATCH.IR.stream(code['bytes']))
        require([op['pc'] for op in ops] == method['emitted_PCs'], 'Missing original cast instruction')
        for op in ops:
            if op['opcode'] != 192:
                continue
            pc, end = op['pc'], op['next']
            require(end == pc + 3 and end < len(code['bytes']), 'Invalid checkcast interval')
            constant = int.from_bytes(code['bytes'][pc + 1:end], 'big')
            name = raw.class_name(constant)
            target = sources.lookup(cls['origin']['loader'], name)
            require(target and target['name'] == name and not name.startswith('[')
                    and not target['origin'].get('generated') and type(target['id']) is int
                    and target['id'] > 0, 'Expected a named original checkcast target')
            result.append(dict(caller=uid, PC=pc, end_PC=end, label='boom_runtime_cast',
                               constant=constant, target_name=name, target_type=target['id'],
                               target_sha256=target['origin']['sha256']))
    return result


def verify_casts(image, symbols, materialized, sites):
    """Check the type map, target and context passed to the Win64 cast helper."""
    require(sites and all(s['label'] == 'boom_runtime_cast' for s in sites), 'Expected cast calls')
    records = CALLS.verify(image, symbols, materialized, sites)
    ends = {start: end for start, end, _ in materialized['runtime_functions']}
    for row in records:
        start = symbols[f"boom_m{row['caller']}_body"]
        code = image.at(start, ends[start] - start)
        _, lo, _ = CALLS._marker(code, row['PC'])
        at = row['call_RVA'] - 19
        require(at >= start + lo, 'Cast arguments precede the original instruction')
        data = image.at(at, 19)
        for offset, op, label in ((0, b'\x48\x8d\x15', 'boom_runtime_type_map'),
                                  (7, b'\x4c\x8d\x05', 'boom_t' + str(row['target_type']))):
            address = at + offset + 7 + struct.unpack_from('<i', data, offset + 3)[0]
            require(data[offset:offset + 3] == op and address == symbols[label] > 0,
                    'Wrong linked checkcast argument')
        require(data[14:] == b'\x4c\x8b\x4c\x24\x30', 'Wrong cast context slot')
        row['type_RVA'] = symbols['boom_t' + str(row['target_type'])]
    return records


def check_receivers(table, groups, errors):
    by_target, missing, seen = {}, [], set()
    for row in table['rows']:
        receiver, uid = row['receiver'], row['target']
        require(receiver not in seen, 'Duplicate receiver in retained table')
        seen.add(receiver)
        if uid is None:
            require(row['error'], 'Unresolved receiver without an error')
            missing.append(row)
        else:
            require(not row['error'], 'Receiver has both a target and an error')
            by_target.setdefault(str(uid), []).append(receiver)
    expected = {str(k): v for k, v in groups.items()}
    require(len(expected) == len(groups) and by_target == expected and missing == errors,
            'Different original receiver groups or errors')


def check_inheritance(call, site, binding, table, selected):
    """Keep the declaration chosen by class lookup separate from receiver overrides."""
    actual = call.get('inherited')
    claimed = site.get('inherited')
    if actual is None:
        require(claimed is None, 'Unexpected inherited resolution')
        return
    dispatch = binding['dispatch']
    require(actual['selected'] and binding['opcode'] == 182 and not site['member']['interface']
            and not table['interface'] and not binding['diagnostic'] and not table['diagnostic']
            and actual['owner'] == dispatch['resolved_owner'] != dispatch['symbolic_owner']
            and actual['method'] == binding['resolved_method'] == table['resolved_method']
            and claimed == dict(symbolic_owner=dispatch['symbolic_owner'], resolved_owner=actual['owner'],
                                resolved_index=dispatch['resolved_index'], resolved_method=actual['method']),
            'Inherited declaration differs from original lookup')
    method = selected.get(str(actual['method']))
    require(method and method['class_id'] == actual['owner'] and method['code_sha256'] == actual['Code_SHA256']
            and method['name'] == site['member']['name']
            and method['descriptor'] == site['member']['descriptor'] == binding['descriptor'],
            'Missing or mismatched inherited Code')


def plan(sources, previous, current, request, methods, qualified, provided):
    """Bind an ordinary instance batch with no new receiver tables or substituted calls."""
    roots = {r['UID']: r for r in request['original_method_roots']}
    selected = current['selected_methods']
    require(request['verified'] and not request['execution_inferred'] and not request['deferred_UIDs']
            and not request['dispatch_rows_pruned'] and not previous['dispatch_rows_pruned']
            and not current['dispatch_rows_pruned'] and roots
            and len(roots) == len(request['original_method_roots']) == len(methods)
            and roots.keys() == {m['UID'] for m in methods}
            and set(map(str, roots)) == selected.keys() - previous['selected_methods'].keys(),
            'Unexpected original method batch')
    for method in methods:
        root = roots[method['UID']]
        require(method['name'] == root['name'] not in ('<init>', '<clinit>')
                and method['descriptor'] == root['descriptor'] and method['Class'] == root['ClassID']
                and method['Class_SHA256'] == root['origin']['sha256']
                and method['Code_SHA256'] == root['Code_SHA256'] and not root['access'] & 0x508,
                'Ordinary instance Code required')
    declarations = {}
    edges = request['calls']
    for edge in edges:
        if edge['kind'] != 'native':
            require(edge['kind'] in CALLS.KINDS or edge['kind'] == 'selected' or
                    (edge['kind'] == 'inherited-or-special-resolution' and edge['opcode'] == 182),
                    'Unsupported invocation in retained batch')
            continue
        uid = edge['target']
        cls = sources.classes[edge['defining_class']]
        require(cls['method_ids'].count(uid) == 1, 'Ambiguous native target')
        decl, _, _ = BATCH._method(sources, cls, cls['method_ids'].index(uid), selected)
        require(declarations.setdefault(uid, decl) == decl, 'Conflicting native declarations')
    direct = native_calls(methods, edges, declarations, provided)
    direct.extend(selected_calls(sources, previous, methods, edges, provided))
    calls = CALLS.qualify(methods, current, edges, sources=sources)
    expected = {(m['UID'], op['pc']) for m in methods for op in BATCH.IR.stream(bytes.fromhex(m['Code_hex']))
                if 182 <= op['opcode'] <= 186}
    require(len(expected) == len(edges) and expected == {(e['caller'], e['PC']) for e in edges},
            'Missing or repeated original invocation')
    require(calls == qualified and len(calls) + len(direct) == len(edges), 'Incomplete qualified calls')
    sites, tables, grouped = {}, {}, {}
    for row in request['dispatch_sources']:
        key = row['caller'], row['PC']
        group = grouped.setdefault(key, {})
        require(row['UID'] not in group, 'Duplicate receiver group')
        group[row['UID']] = row['receivers']
    positions = {(r['caller'], r['PC']): r for r in calls}
    members = {(e['caller'], e['PC']): e['member'] for e in edges}
    for site in request['virtual_sites'] + request['verified_interface_calls']:
        pos = site['caller'], site['PC']
        call = positions.pop(pos, None)
        name, key = site['site'], str(site['table'])
        row = current['selected_dispatch_sites'][name]
        old = previous['selected_dispatch_sites'].get(name)
        table = current['selected_dispatch_tables'][key]
        require(call and members[pos] == site['member']
                and (call['label'], call['table']) == (name, site['table'])
                and row['table'] == site['table'] and site['table_selected']
                and table == previous['selected_dispatch_tables'][key]
                and site['site_selected'] == (old is not None), 'Unexpected dispatch site or table')
        if old is not None:
            require(dict(row, caller_methods=old['caller_methods']) == old
                    and set(old['caller_methods']) <= set(row['caller_methods']), 'Existing adapter changed')
        check_inheritance(call, site, row, table, selected)
        groups = site['groups'] if site['member']['interface'] else grouped.pop(pos, None)
        require(groups is not None, 'Missing dispatch targets')
        check_receivers(table, groups, site['error_rows'])
        sites[name], tables[key] = row, table
    require(not grouped and not positions and sites, 'Incomplete retained receiver evidence')
    return dict(ordinary=sorted(roots), sites=sites, tables=tables, native_declarations=declarations,
                calls=sorted(calls + direct, key=lambda r: (r['caller'], r['PC'])), execution_inferred=False)


def _static_entries(image, symbols, calls, objects):
    """A retained helper can belong to a different object than the new callers."""
    frames = {}
    for obj in objects:
        require(obj['verified'], 'Unverified helper object')
        for start, end, _ in obj['runtime_functions']:
            require(0 < start < end and start not in frames, 'Ambiguous helper frame')
            frames[start] = end
    entries = {}
    for call in calls:
        if 'target' not in call:
            continue
        uid = call['target']
        entry = MIXED.static_entry(image, symbols, frames, call)
        require(call['adapter_RVA'] == entry['entry'] and entries.setdefault(uid, entry) == entry,
                'Static call does not reach its class initialization entry')
    return entries


def verify_adapters(image, symbols, calls, sites):
    """Bind each linked invokevirtual or invokeinterface to its table, constraints and runtime jump."""
    dispatch = []
    for call in calls:
        label = call['label']
        site = sites.get(label)
        if site is None:
            require('table' not in call and not label.startswith('boom_batch_call_'),
                    'Missing dispatch metadata for a linked call')
            continue
        require(call.get('table') == site['table'], 'Linked call selects a different table')
        dispatch.append(dict(call, opcode=site['opcode'], constant=site['constant']))
    return ADAPTERS.verify(image, symbols, dispatch, sites)


def verify(image, symbols, materialized, directory, previous_directory, selected, diagnostics, batch,
           *, static_objects=()):
    """Verify the exact caller intervals, entry points, receiver rows and remaining stop records."""
    calls = CALLS.verify(image, symbols, materialized, batch['calls'])
    adapters = verify_adapters(image, symbols, calls, batch['sites'])
    helpers = _static_entries(image, symbols, calls, static_objects)
    entries = ENTRIES.DIRECTORY.verify(image, symbols, directory, batch['ordinary'], selected)
    frames = {a for a, b, _ in materialized['runtime_functions'] if a < b}
    for entry in entries:
        flags = directory['rows'][entry['index']][2]
        entry['route'] = ENTRIES.instance_entry(image, symbols, entry['UID'], flags, frames)
    targets = {str(uid) for table in batch['tables'].values()
               for uid in [table['array_target'], *(r['target'] for r in table['rows'])] if uid is not None}
    ready = {key: selected[key] for key in targets if key in selected}
    missing = targets - ready.keys()
    stubs = {}
    for match in STUBS.STUB.finditer(diagnostics):
        key = match[1].removeprefix('boom_m')
        if key in missing:
            require(key not in stubs, 'Duplicate diagnostic symbol')
            stubs[key] = dict(symbol=match[1], row=int(match[2]))
    retained = [r[0] for r in previous_directory['rows']
                if r[3] == 2 and str(r[0]) in ready and r[0] not in batch['ordinary']]
    mixed = ENTRIES.verify_mixed(image, symbols, directory, batch, ready, {}, stubs,
                                 diagnostics, retained_diagnostics=retained)
    return dict(verified=True, calls=calls, entries=entries, dispatch=mixed, adapters=adapters, static_helpers=helpers,
                new_ordinary_methods=batch['ordinary'], execution_inferred=False)
