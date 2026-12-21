"""Validate mixed method batches from an observed virtual or interface call in a linked Windows image."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def _load(name):
    spec = spec_from_file_location('mixed_methods_' + name, Path(__file__).with_name(name + '.py'))
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BATCH = _load('original-method-batch-linked')
CTOR = _load('original-constructor-family-linked')
STATIC = _load('original-mixed-call-path')
CONCAT = _load('original-concat-linked')
require = BATCH.require


def check_source(methods, plans, selected, constructors, *, concat_sites=None, factory_bindings=None,
                 handlers=(), native_declarations=None):
    """Partition original methods between the two entry directories, including leaves."""
    by_id = {m['UID']: m for m in methods}
    require(by_id and len(by_id) == len(methods) and all(type(k) is int and k >= 0 for k in by_id)
            and plans.keys() == selected.keys() == {str(k) for k in by_id}, 'Different method inventories')
    ordinary, initializers, leaves = [], [], []
    concat_sites = concat_sites or {}
    concat_callers = {label: set() for label in concat_sites}
    factories = {} if factory_bindings is None else factory_bindings
    natives = native_declarations or {}
    used_natives = set()
    labels = {b['label'] for b in factories.values()}
    require(labels.isdisjoint(concat_sites), 'Factory and concat share a constant')
    tables = {m['UID']: m['handlers'] for m in handlers}
    require(len(tables) == len(handlers) and tables.keys() == {m['UID'] for m in methods if m['original_handlers']},
            'Incomplete handler coverage')
    matched = set()
    for uid, m in by_id.items():
        code = bytes.fromhex(m['Code_hex'])
        item = selected[str(uid)]
        require(code and not m['access'] & (0x100 | 0x400)
                and m['name'] != '<clinit>' and m['Code_SHA256'] == sha256(code).hexdigest()
                and (item['class_id'], item['name'], item['descriptor'], item['source_sha256'], item['code_sha256'])
                == (m['Class'], m['name'], m['descriptor'], m['Class_SHA256'], m['Code_SHA256']),
                'Expected selected original Code')
        if m['name'] == '<init>':
            require(not m['access'] & 8 and m['descriptor'].endswith(')V'), 'Invalid constructor')
            initializers.append(uid)
        else:
            ordinary.append(uid)
        ops = list(BATCH.IR.stream(code))
        require([op['pc'] for op in ops] == m['emitted_PCs'], 'Incomplete emitted PC trace')
        if uid in tables:
            boundaries = set(m['emitted_PCs'])
            keys = ('start', 'end', 'target', 'catch_type')
            require([{k: h[k] for k in keys} for h in tables[uid]] == m['original_handlers'],
                    'Original handler range, target, type or order differs')
            for h in tables[uid]:
                require(all(type(h[k]) is int for k in ('start', 'end', 'target'))
                        and h['start'] in boundaries and h['start'] < h['end']
                        and (h['end'] in boundaries or h['end'] == len(code)) and h['target'] in boundaries,
                        'Invalid handler instruction boundary')
        calls = plans[str(uid)]
        pending = [b for b in m.get('bindings', ()) if b.get('label') in labels]
        native_refs = [b for b in m.get('bindings', ()) if b.get('kind') == 'native_declaration']
        invokes = [op for op in ops if 182 <= op['opcode'] <= 186]
        require(len(invokes) == len(calls), 'Missing or extra call')
        if not invokes:
            leaves.append(uid)
        for op, call in zip(invokes, calls):
            pc, opcode = op['pc'], op['opcode']
            cp = int.from_bytes(code[pc + 1:pc + 3], 'big')
            if opcode == 186:
                label = f"boom_batch_call_{m['Class']}_{cp}_186"
                require(call['label'] == label and call['opcode'] == opcode
                        and code[pc + 3:pc + 5] == bytes(2) and call['kind'] == 'invokedynamic'
                        and call['operand'] == op['operand'] and call['caller'] == uid
                        and call['PC'] == pc and call['end_PC'] == op['next'],
                        'Different original invokedynamic call')
                if label in labels:
                    # Shared constants still need a binding at each instruction.
                    key = uid, pc
                    bound = factories.get(key)
                    require(bound and bound in pending and bound['label'] == label
                            and bound['kind'] == 'invokedynamic' and bound['caller_method'] == uid
                            and bound['caller_class'] == m['Class'] and bound['constant'] == cp
                            and bound['opcode'] == opcode and bound['implemented'] is False
                            and bound['resolved_method'] is None,
                            'Different original factory binding')
                    pending.remove(bound)
                    matched.add(key)
                    continue
                site = concat_sites.get(label)
                require(site and site['diagnostic'] is None and site['label'] == label
                        and site['caller_class'] == m['Class'] and site['class_sha256'] == m['Class_SHA256']
                        and site['opcode'] == opcode and site['constant'] == cp,
                        'Unqualified original concat call')
                bindings = [b for b in m['bindings'] if b['label'] == label]
                require(bindings and all(b['kind'] == 'invokedynamic' and b['caller_method'] == uid
                                         and all(b[k] == site[k] for k in
                                                 ('caller_class', 'opcode', 'constant', 'descriptor'))
                                         for b in bindings), 'Mismatched concat binding')
                concat_callers[label].add(uid)
                continue
            require((uid, pc, opcode, op['next'], cp) ==
                    tuple(call[k] for k in ('caller', 'PC', 'opcode', 'end_PC', 'constant')),
                    'Different original call')
            if call['kind'] in ('interface-dispatch', 'virtual-dispatch'):
                require(opcode == (185 if call['kind'] == 'interface-dispatch' else 182)
                        and call['label'] == f"boom_batch_call_{m['Class']}_{cp}_{opcode}",
                        'Wrong dispatch site')
                continue
            target = call['target']
            if call['kind'] == 'native':
                decl = natives.get(str(target))
                require(opcode == 184 and target not in by_id and decl and decl['UID'] == target
                        and decl['ClassID'] == call['defining_class'] and decl['access'] & 0x509 == 0x109
                        and decl['Code_SHA256'] is None and call['label'] == f'boom_m{target}'
                        and call['member'] == dict(owner=decl['Class'], name=decl['name'],
                                                   descriptor=decl['descriptor'], interface=False),
                        'Expected an original public static native declaration')
                ref = dict(kind='native_declaration', caller_method=uid, caller_class=m['Class'],
                           constant=cp, opcode=opcode, resolved_method=target, descriptor=decl['descriptor'],
                           label=call['label'], implemented=False)
                require(ref in native_refs, 'Missing original native binding')
                native_refs.remove(ref)
                used_natives.add(str(target))
                continue
            private = (opcode == 185 and call.get('private_interface') is True
                       and call['member']['interface'] and call['defining_class'] == m['Class'])
            require((opcode in (182, 183, 184) or private) and call['label'] == f'boom_m{target}'
                    and call['kind'] == ('original-code' if target in by_id else 'selected'),
                    'Wrong direct method')
            if target in by_id:
                peer, member = by_id[target], call['member']
                require((peer['Class'], peer['name'], peer['descriptor']) ==
                        (call['defining_class'], member['name'], member['descriptor'])
                        and (not private or peer['access'] & 0x53f == 2)
                        and bool(peer['access'] & 8) == (opcode == 184)
                        and (peer['name'] != '<init>' or opcode == 183), 'Wrong direct method signature')
        require(not pending, 'Unused factory binding in original method')
        require(not native_refs, 'Unused native binding in original method')
    require(used_natives == natives.keys(), 'Unexpected native declarations')
    require(matched == factories.keys(), 'Missing original factory call')
    for label, callers in concat_callers.items():
        expected = concat_sites[label]['caller_methods']
        require(callers and len(set(expected)) == len(expected) and callers == by_id.keys() & set(expected),
                'Missing or unexpected original concat caller')
    sites = constructors['sites']
    require(len(sites) == len(initializers) and {s['row']['method'] for s in sites} == set(initializers),
            'Different constructor inventory')
    for site in sites:
        row = site['row']
        m = by_id[row['method']]
        require(row['available'] and row['target_emitted']
                and (row['owner'], row['descriptor'], row['modifiers'], row['source_sha256'], row['code_sha256']) ==
                (m['Class'], m['descriptor'], m['access'], m['Class_SHA256'], m['Code_SHA256']),
                'Different constructor record')
    return dict(ordinary=ordinary, constructors=initializers, leaves=leaves)


def retained_plan(plans, previous, directory, constructors, machine):
    """Collect reused static methods and constructors, keeping every source call position."""
    require(machine['verified'] and machine['complete_COFF_equal'] and machine['all_imports_resolved']
            and not machine['absent_imports'] and not machine['diagnostic_imports'],
            'Unresolved imports in direct batch')
    return _retained_targets(plans, previous, directory, constructors, set(machine['available_imports']))


def _retained_targets(plans, previous, directory, constructors, available):
    targets, positions, symbols = {}, {}, set()
    for caller, calls in plans.items():
        for call in calls:
            if call['kind'] == 'original-code':
                continue
            require(call['kind'] == 'selected', 'Unsupported retained invocation')
            uid, member = call['target'], call['member']
            label = f'boom_m{uid}'
            method = previous.get(str(uid))
            key = call['caller'], call['PC']
            require(str(key[0]) == str(caller) and key not in positions
                    and call['label'] == label and label in available and method
                    and method['class_id'] == call['defining_class']
                    and all(method[k] == member[k] for k in ('name', 'descriptor')),
                    'Unbound retained call')
            ctor = method['name'] == '<init>'
            require(call['opcode'] == (183 if ctor else 184) and method['name'] != '<clinit>',
                    'Expected a constructor or static method')
            targets[uid] = method
            positions[key] = label
            symbols.update((label, label + '_body', 'boom_class' + str(method['class_id'])))

    static, sites, checked = [], [], set()
    for uid, owner, flags, state, entry, diagnostic in directory['rows']:
        if uid not in targets:
            continue
        method = targets[uid]
        require(uid not in checked and method['name'] != '<init>' and method['class_id'] == owner
                and flags & 8 and not flags & 0x520
                and (state, entry, diagnostic) == (1, f'boom_m{uid}', None),
                'Invalid static method entry')
        static.append(dict(target=uid, label=entry, owner=owner))
        checked.add(uid)
    for index, row in enumerate(constructors['records']):
        uid = row['method']
        if uid not in targets:
            continue
        method = targets[uid]
        require(uid not in checked and method['name'] == '<init>' and method['class_id'] == row['owner']
                and row['available'] and row['target_emitted'] and not row['modifiers'] & 0x528
                and all(method[k] == row[k] for k in ('descriptor', 'code_sha256', 'source_sha256')),
                'Invalid retained constructor')
        sites.append(dict(index=index, row=row))
        symbols.update((CTOR.TABLE, 'boom_layout' + str(row['owner'])))
        symbols.update('boom_t' + str(p['type_id']) for p in row['parameters'] if p['kind'] == 8)
        checked.add(uid)
    require(checked == targets.keys() and checked, 'Missing retained method or constructor')
    if static:
        symbols.update(('boom_mhn_call_target_pool', 'boom_class_ensure32'))
    return dict(static=static, sites=sites, symbols=sorted(symbols),
                calls=[dict(caller=uid, PC=pc, label=name) for (uid, pc), name in positions.items()])


def verify_retained(image, symbols, plan, linked_calls, previous, directory):
    """Resolve each target in the new image and recheck every call, including repeated uses."""
    require(set(plan['symbols']) <= symbols.keys(), 'Incomplete retained entry addresses')
    calls = [r for r in linked_calls if r['kind'] == 'selected']
    expected = {(r['caller'], r['PC']): r['label'] for r in plan['calls']}
    require(len(calls) == len(expected) == len(plan['calls']) == len({r['call_RVA'] for r in calls}),
            'Missing or overlapping retained calls')
    for row in calls:
        label = expected.pop((row['caller'], row['PC']), None)
        require(label and label == row['label'] and symbols[label] == row['adapter_RVA'],
                'Retained call changed after linking')
    ids = [s['target'] for s in plan['static']]
    rows = BATCH.DIRECTORY.verify(image, symbols, directory, ids, previous) if ids else []
    entries = CTOR.verify(image, symbols, plan) if plan['sites'] else []
    starts = {symbols[s['label']] for s in plan['static']}
    starts.update(symbols[s['label'] + '_body'] for s in plan['static'])
    frames = {lo: hi for lo, hi, _ in image.frames if lo in starts}
    wrappers = [STATIC.static_entry(image, symbols, frames, s) for s in plan['static']]
    return dict(methods=rows, constructors=entries, static=wrappers, calls=len(calls), execution_inferred=False)


def _concat_label(call, sites):
    """A local concat thunk is a terminal call, with no Java helper to follow."""
    label = call['label']
    site = sites.get(label)
    require(site and call['kind'] == 'invokedynamic' and call['opcode'] == site['opcode'] == 186
            and call['operand'] == dict(Constant=site['constant']) and site['diagnostic'] is None
            and label == site['label'] == f"boom_batch_call_{site['caller_class']}_{site['constant']}_186"
            and site['caller_methods'].count(call['caller']) == 1, 'Unexpected direct concat site')
    return label


def direct_dependencies(plans, previous, directory, constructor_model, machine, *, concat_sites=None):
    """Bind Java imports and local concat calls to the individual pre-merge objects."""
    sites = concat_sites or {}
    available = set(machine['available_imports'])
    require(machine['verified'] and machine['complete_COFF_equal'] and not machine['diagnostic_imports']
            and machine['all_imports_resolved'] is (not sites)
            and sorted(machine['absent_imports']) == sorted(sites) and available.isdisjoint(sites),
            'Only verified local concat thunks may be missing from the direct method objects')
    units = {str(u['UID']): u for u in machine['units']}
    require(units and units.keys() == plans.keys() and len(units) == len(machine['units']),
            'Missing or repeated caller object')

    def java_imports(names):
        return {name for name in names if re.fullmatch(r'boom_m[0-9]+(?:_body)?', name)}

    external, used_sites, java_calls = set(), set(), {}
    for key, calls in plans.items():
        unit = units[key]
        label = f'boom_m{key}'
        require(unit['complete_COFF_equal'] and sorted(unit['exports']) == [label, label + '_body'],
                'Expected a paired original entry and body')
        expected, local = set(), set()
        java_calls[key] = []
        for call in calls:
            if call['opcode'] == 186:
                require(call['caller'] == unit['UID'], 'Concat call belongs to another method')
                local.add(_concat_label(call, sites))
                continue
            java_calls[key].append(call)
            target = str(call['target'])
            internal = target in units
            require(call['caller'] == unit['UID'] and call['opcode'] in (183, 184)
                    and call['label'] == f'boom_m{target}'
                    and call['kind'] == ('original-code' if internal else 'selected'),
                    'Unexpected direct call target')
            if key != target:
                expected.add(call['label'])
            if not internal:
                external.add(call['label'])
        require(java_imports(unit['imports']) == expected, 'Java imports differ for ' + label)
        require({name for name in unit['imports'] if name.startswith('boom_batch_call_')} == local,
                'Concat imports differ for ' + label)
        used_sites.update(local)
    require(used_sites == sites.keys(), 'Unreferenced direct concat site')
    require(java_imports(available) == external, 'Wrong external Java method set')
    if not external:
        return None
    return _retained_targets(java_calls, previous, directory, constructor_model, available)


def expanded_binding(methods, path_plan, proof, extensions, target):
    """Bind an observed interface call to a path replay with generated receivers.

    The path replay uses original class files. The caller must independently
    reconstruct extensions from the current generated class definitions.
    Preserve the original plan so it can be checked again against the selection.
    """
    previous = proof['linked_dispatch']
    require(proof['verified'] and previous['verified'] and not proof['implementation_observed']
            and not proof['execution_inferred'] and not previous['execution_inferred']
            and not previous['linked_new_body'] and not path_plan['execution_inferred']
            and previous['pending_diagnostic'] == f'boom_m{target}', 'Expected a pending interface target')
    by_id = {m['UID']: m for m in methods}
    require(target in by_id and len(by_id) == len(methods), 'Missing or duplicate target method')
    method = by_id[target]
    site, original = proof['site'], proof['table']
    key, label = str(site['table']), site['label']
    require(site == previous['site'] == path_plan['sites'].get(label)
            and original == path_plan['tables'].get(key) and original['id'] == site['table']
            and original['interface'] and original['resolved_method'] == site['resolved_method']
            and original['diagnostic'] is None and site['diagnostic'] is None,
            'Incoming interface or original table changed')

    invoke, position = previous['invoke'], previous['position']
    caller, pc = invoke['caller'], invoke['PC']
    require((position['UID'], position['PC']) == (caller, pc)
            and caller not in by_id and caller in site['caller_methods']
            and invoke['opcode'] == site['opcode'] == 185 and invoke['end_PC'] == pc + 5
            and invoke['label'] == label and invoke['constant'] == site['constant'],
            'Different observed interface call')
    matched = [r for r in path_plan['calls'] if (r['caller'], r['PC']) == (caller, pc)]
    require(len(matched) == 1 and matched[0]['incoming'] and not matched[0]['outgoing']
            and matched[0]['table'] == site['table'] and matched[0]['label'] == label
            and matched[0]['end_PC'] == invoke['end_PC'], 'Missing or ambiguous incoming path')
    receivers = sorted(r['receiver'] for r in original['rows'] if r['target'] == target and not r['error'])
    member = invoke['member']
    require(receivers and receivers == previous['possible_receivers'] and member['interface']
            and not method['access'] & 0x508 and method['name'] == member['name']
            and method['descriptor'] == member['descriptor'] == site['descriptor'],
            'Interface implementation changed')

    require(extensions.keys() == {key} and extensions[key] == proof['generated']
            and all(r['target'] not in by_id for r in extensions[key]),
            'Unverified generated interface receivers')
    runtime = BATCH.DISPATCH._extended_tables({key: original}, extensions)[key]
    require(runtime == proof['runtime_table'] == previous['table']
            and previous['dispatch'] == dict(tables=1, sites=1, rows=len(runtime['rows'])),
            'Different runtime interface table')
    symbols = set(path_plan['symbols'])
    symbols.update(f"boom_m{row['target']}" for row in extensions[key])
    paths = dict(path_plan, tables={**path_plan['tables'], key: runtime}, symbols=sorted(symbols))
    return paths, dict(verified=True, linked_invoke=invoke, runtime_table=runtime)


def direct_binding(methods, plans, changes, path_plan, binding, target):
    """Bind a direct helper graph to the prior dispatch without inventing new tables."""
    require(not changes['selected_dispatch_sites'] and not changes['selected_dispatch_tables']
            and not changes['selected_dispatch_data_sha256'], 'Missing new dispatch evidence')
    by_id = {m['UID']: m for m in methods}
    require(target in by_id and binding['verified'] and not binding['linked_new_body']
            and not binding['execution_inferred'] and binding['pending_diagnostic'] == f'boom_m{target}',
            'Expected the observed pending method')
    invoke, table, site = binding['invoke'], binding['table'], binding['site']
    position, member = binding['position'], invoke['member']
    require((position['UID'], position['PC']) == (invoke['caller'], invoke['PC'])
            and invoke['caller'] not in by_id and invoke['caller'] in site['caller_methods']
            and invoke['opcode'] == site['opcode'] in (182, 185)
            and invoke['constant'] == site['constant'] and invoke['label'] == site['label']
            and site == path_plan['sites'].get(site['label'])
            and table == path_plan['tables'].get(str(site['table'])) and table['id'] == site['table'],
            'Changed incoming call or receiver table')
    body = by_id[target]
    receivers = sorted(r['receiver'] for r in table['rows'] if not r['error'] and r['target'] == target)
    require(receivers and receivers == binding['possible_receivers']
            and not body['access'] & 8 and body['name'] != '<init>'
            and body['name'] == member['name'] and body['descriptor'] == member['descriptor'] == site['descriptor'],
            'Different receiver implementation')
    # Only the entry is reached by dispatch. Follow static and special calls,
    # including constructors, without inferring that all branches executed.
    pending, seen = [target], set()
    while pending:
        uid = pending.pop()
        if uid in seen:
            continue
        seen.add(uid)
        for call in plans[str(uid)]:
            if call['opcode'] == 186:
                _concat_label(call, changes.get('selected_String_concat_sites', {}))
                continue
            require(call['opcode'] in (183, 184) and call['kind'] in ('original-code', 'selected'),
                    'Missing dispatch evidence for outgoing call')
            if call['kind'] == 'original-code':
                require(call['target'] in by_id, 'Missing direct helper')
                pending.append(call['target'])
    require(seen == by_id.keys(), 'Unreachable method in direct batch')
    return dict(verified=True, linked_invoke=invoke, runtime_table=table)


def _factory_sites(bindings, plan):
    """Join source-qualified factory bindings to the generated methods in this batch."""
    # Each record emits a constructor, a factory calling it, then the SAM bridge.
    edges = plan['targets']
    require(len({uid for uid, _ in edges}) == len(edges) == 3 * len(plan['receivers']),
            'Incomplete generated callback methods')
    targets = set()
    for start in range(0, len(edges), 3):
        ctor, factory, _ = edges[start:start + 3]
        require(factory[1] == f'boom_m{ctor[0]}', 'Factory does not call its constructor')
        targets.add(factory[0])
    seen = set()
    factories = {}
    for site in plan['sites']:
        key = site['caller'], site['PC']
        label, uid = site['label'], site['factory']
        require(key in bindings and key not in seen and bindings[key]['label'] == label
                and site['end_PC'] == site['PC'] + 5 and uid in targets
                and factories.setdefault(label, uid) == uid,
                'Different generated factory or caller position')
        seen.add(key)
    require(seen and seen == bindings.keys() and set(factories.values()) == targets
            and len(factories) == len(targets),
            'Missing or aliased generated factory')


def verify(image, symbols, materialized, assembly, *, methods, changes, directory, constructors,
           dispatch, plans, path_plan, binding, target, concat_data=None, concat_contract=None,
           callbacks=None, handlers=(), throwable_id=None, native_declarations=None):
    """Require executable wrappers, original PC traces and the retained incoming call together."""
    selected = changes['selected_methods']
    concat = changes.get('selected_String_concat_sites', {})
    factory_bindings = factory_plan = None
    if callbacks is not None:
        factory_bindings, factory_plan, factory_object = callbacks
        _factory_sites(factory_bindings, factory_plan)
        callback = _load('original-callback-linked')
        path_plan = callback.expand_paths(path_plan, factory_plan)
    groups = check_source(methods, plans, selected, constructors, concat_sites=concat,
                          factory_bindings=factory_bindings, handlers=handlers, native_declarations=native_declarations)
    require(bool(concat) == (concat_data is not None) == bool(changes.get('selected_concat_data_sha256'))
            and (not concat or concat_contract), 'Missing or unexpected concat data')
    handler_ids = sorted(map(int, changes['selected_handler_data_sha256']))
    require(set(handler_ids) == {m['UID'] for m in handlers}, 'Different handler table inventory')
    if handler_ids:
        handler_rows = BATCH.HANDLERS.verify(image, symbols, handlers, selected, expected_uids=handler_ids,
                                              throwable_id=throwable_id)
    frames = {start: end for start, end, _ in materialized['runtime_functions']}
    require(len(frames) == len(materialized['runtime_functions']), 'Duplicate method frame')
    rows = BATCH.DIRECTORY.verify(image, symbols, directory, groups['ordinary'], selected)
    ctors = CTOR.verify(image, symbols, constructors) if groups['constructors'] else []
    if dispatch is None:
        binding = direct_binding(methods, plans, changes, path_plan, binding, target)
        tables = None
    else:
        tables = BATCH.DISPATCH.verify_linked(image, symbols, dispatch, changes, callback_plan=factory_plan)
    entries, calls = {}, []
    for m in methods:
        uid = m['UID']
        label = f'boom_m{uid}'
        if m['access'] & 8:
            row = dict(target=uid, label=label, owner=m['Class'])
            entries[uid] = STATIC.static_entry(image, symbols, frames, row)
        else:
            entries[uid] = BATCH.ENTRIES.instance_entry(image, symbols, uid, m['access'], frames)
        if uid in groups['leaves']:
            start = symbols[label + '_body']
            size = frames[start] - start
            require(size > 0 and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
                    'Expected an executable leaf')
            BATCH.STEPS._trace(image.at(start, size), uid, m['emitted_PCs'], assembly)
        else:
            calls.extend(BATCH.STEPS.verify(image, symbols, materialized, m, assembly, plans[str(uid)]))
    paths = BATCH.PATHS.verify(image, symbols, path_plan, materialized)
    incoming = BATCH.join(calls, paths['calls'], entries, binding, path_plan['tables'], target)
    result = dict(directory=rows, constructors=ctors, entries=entries, leaves=groups['leaves'], calls=calls,
                  paths=paths, dispatch=tables, retained_call=incoming, execution_inferred=False)
    if handler_ids:
        result['handler_rows'] = handler_rows
    if concat:
        result['concat'] = CONCAT.verify(image, symbols, concat_data, changes, concat_contract)
    if callbacks is not None:
        result['factory'] = callback.verify(image, symbols, factory_plan, calls, factory_object)
    return result


def verify_direct(image, symbols, materialized, assembly, *, methods, changes, directory, constructors,
                  plans, path_plan, binding, target, previous, constructor_model, machine,
                  concat_data=None, concat_contract=None):
    """Check the incoming dispatch, new bodies and all reused direct entries in this image."""
    retained = direct_dependencies(plans, previous, directory, constructor_model, machine,
                                   concat_sites=changes.get('selected_String_concat_sites'))
    result = verify(image, symbols, materialized, assembly, methods=methods, changes=changes,
                    directory=directory, constructors=constructors, dispatch=None, plans=plans,
                    path_plan=path_plan, binding=binding, target=target,
                    concat_data=concat_data, concat_contract=concat_contract)
    if retained is not None:
        result['retained'] = verify_retained(image, symbols, retained, result['calls'], previous, directory)
    return result
