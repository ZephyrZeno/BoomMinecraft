"""Project an import-complete demand batch onto the current physical x64 object list.

This is the symbol check before runtime registration. It never overwrites the
running image or publishes pending classes to the receiver directories.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import shutil


spec = spec_from_file_location('demand_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
F = B._load('boom-aot-feedback')
Z = B._load('boom-aot-metadata')
C = B._load('boom-aot-demand-cache')
R = B._load('boom-aot-runtime')
INC = Z.INC
CTOR, ORDINARY = B.BANKS.CTOR_BANK, B.BANKS.ORDINARY_BANK
checked, read, require = B.checked, B.read, B.require
RESERVE = 2 << 30


def constructor_model(model, prior, physical):
    """Reconstruct the remaining model after the preceding translation's own replacements."""
    removed = set(prior['removed'])
    names = {r['symbol'] for r in model['rows']}
    require(prior['role'] == CTOR and len(names) == len(model['rows'])
            and sorted(removed) == prior['removed'] and removed <= names
            and names - removed == {n for n in physical if B.METHOD.fullmatch(n)},
            'Constructor model differs from installed entries')
    return dict(model, rows=[r for r in model['rows'] if r['symbol'] not in removed])


def observed_factories(factory):
    """Only original, retained factory instructions can replace an observed invokedynamic stop."""
    return checked_factory_rows(factory.get('group', {}), factory.get('observed_factories', {}))


def checked_factory_rows(group, rows):
    if not rows:
        return {}
    records = {g['contract']['binding_label']: g['contract'] for g in group['records']}
    require(rows.keys() <= records.keys() and len({v[0] for v in rows.values()}) == len(rows),
            'Missing or aliased observed factory')
    for name, words in rows.items():
        plan = records[name]
        host, cp = plan['host']['class_id'], plan['constant']
        positions = plan.get('source_instructions', [plan['source_instruction']])
        require(name == f'boom_batch_call_{host}_{cp}_186' and len(words) == 6
                and all(type(w) is int and w >= 0 for w in words)
                and any(words[1:] == [3, host, item['method'], cp, 186] for item in positions),
                'Inconsistent observed factory source')
    return rows


FACTORY_LOOKAHEAD = 8


def factory_diagnostics(factory):
    """Validate observed rows and preserve separate provenance for later instructions."""
    observed = observed_factories(factory)
    added = factory.get('prefetched_factories', {})
    if not added:
        return observed
    plans = {r['contract']['binding_label']: r['contract'] for r in factory['group']['records']}
    require(added.keys().isdisjoint(observed) and added.keys() <= plans.keys(),
            'Repeated or unknown prefetched factory')
    rows = dict(observed)
    counts = {}
    for label, entry in added.items():
        anchor = entry['after']
        counts[anchor] = counts.get(anchor, 0) + 1
        require(anchor in observed and counts[anchor] <= FACTORY_LOOKAHEAD, 'Missing observed factory predecessor')
        source, target = plans[anchor], plans[label]
        first, second = source['source_instruction'], target['source_instruction']
        actual = observed[anchor]
        words = entry['words']
        if target['implementation']['reference_kind'] == 8:
            require(B._load('original-captured-factories').conversion_pair(source, target),
                    'Unrelated prefetched constructor')
            rows[label] = words
            continue
        require(not target['captures'] and target['implementation']['reference_kind'] == 6
                and source.get('source_instructions', [first]) == [first]
                and target.get('source_instructions', [second]) == [second]
                and first['method'] == second['method'] == actual[3]
                and first['code_sha256'] == second['code_sha256'] and first['pc'] < second['pc']
                and source['host'] == target['host'] and words[2:4] == actual[2:4],
                'Unrelated prefetched factory')
        rows[label] = words
    # Apply the same constant, method, row and uniqueness checks to the full retirement set.
    return checked_factory_rows(factory['group'], rows)


def record_bindings(factory):
    """Restore installed ObjectMethods sites separately from Java Lambda classes."""
    records, units = {}, []
    for ref in factory.get('record_adapters', []):
        step = read(ref)
        evidence, unit = step['evidence'], step['unit']
        diagnostics = evidence['diagnostics']
        require(step['verified'] and not any(step[k] for k in B.FLAGS)
                and unit['role'] == 'record-methods' and unit['complete_COFF_equal']
                and step['closure']['all_imports_resolved'] and step['closure']['retire'] == unit['exports']
                and step['retirement']['removed_exports'] == unit['exports'] == sorted(diagnostics)
                and records.keys().isdisjoint(diagnostics)
                and {p['binding_label'] for p in evidence['contracts']} == diagnostics.keys()
                and len(evidence['contracts']) == len(diagnostics)
                and diagnostics[evidence['observed_symbol']] == step['words'],
                'Unrelated or repeated Record adapter')
        for plan in evidence['contracts']:
            label = plan['binding_label']
            cid, cp = plan['host']['class_id'], plan['constant']
            words = diagnostics[label]
            require(label == f'boom_batch_call_{cid}_{cp}_186' and not plan['new_Java_IDs']
                    and not plan['new_Java_classes'] and plan['source']['bootstrap']['owner'] == 'java/lang/runtime/ObjectMethods'
                    and any(words[1:] == [3, cid, call['method'], cp, 186] for call in plan['source_instructions']),
                    'Different installed Record instruction')
            records[label] = words
        units.append(dict(unit, role=f'record-methods-{len(units)}'))
    return records, units


def validate_rows(text, rows, methods, thunks, *, factories=None, records=None):
    """A method or initializer name alone cannot authorize a diagnostic removal."""
    expected = {}
    records = records or {}
    factories = factories or {}
    require({r['symbol'] for r in rows if r['ordinary_factory']} == factories.keys(), 'Wrong factory retirements')
    for row in rows:
        symbol = row['symbol']
        match = B.METHOD.fullmatch(symbol)
        if symbol in factories:
            require(row['ordinary_factory'] and factories[symbol][0] == row['row'], 'Wrong observed factory row')
            fields = factories[symbol][1:]
        elif symbol in records:
            require(not row['ordinary_factory'] and records[symbol][0] == row['row'], 'Wrong Record row')
            fields = records[symbol][1:]
        elif match:
            uid = int(match[1])
            require(uid in methods and symbol == f'boom_m{uid}', 'Missing original method provider')
            fields = [1, methods[uid]['Class'], uid, 0, 0]
        else:
            require(symbol in thunks, 'Missing initializer provider')
            fields = [5, thunks[symbol], 0, 0, 0]
        require(row['row'] not in expected, 'Unexpected diagnostic identity')
        expected[row['row']] = fields
    seen = set()
    for match in F.AUTO.ENTRY.DIAG.ROW.finditer(text):
        index = int(match[1])
        if index in expected:
            require(index not in seen and [int(v) for v in match[2].split(',')] == [index, *expected[index]],
                    'Unexpected original diagnostic row')
            seen.add(index)
    require(seen == expected.keys(), 'Missing original diagnostic row')


def retirement(role, before, labels, methods, thunks, model=None, *, factories=None, records=None):
    ordinary = B.BANKS.ORDINARY
    targets = set(labels)
    factories = factories or {}
    records = records or {}
    require(not records or role == ORDINARY and records.keys() <= targets
            and records.keys().isdisjoint(factories) and records.keys().isdisjoint(thunks), 'Wrong Record bank')
    require(not factories or role == ORDINARY and factories.keys() <= targets and factories.keys().isdisjoint(thunks),
            'Wrong factory bank')
    require(targets and len(targets) == len(labels), 'Empty or duplicate replacements')
    if role == CTOR:
        R.confirm_retirement(role, targets, methods, model)
        text, proof = B.BANKS.CTOR.retire(before, model, sorted(targets))
        kept = [row for row in model['rows'] if row['symbol'] not in targets]
        check = B.BANKS.qualify(role, before, text, proof, targets, parent_model=model, remaining_rows=kept)
        require(check['removed'] == sorted(targets), 'Different pending constructors')
    else:
        require(role == ORDINARY and thunks.keys() <= targets, 'Wrong physical initializer owner')
        R.confirm_retirement(role, targets - thunks.keys() - factories.keys() - records.keys(), methods, None)
        text, proof = ordinary.retire(before, sorted(targets), factories=set(factories), allowed_missing=set())
        validate_rows(before, proof['retired'], methods, thunks, factories=factories, records=records)
        require(ordinary.restore(text, proof) == before, 'Changed other diagnostics')
    return text.encode('ascii'), proof


def bank_inputs(build, banks, ml):
    previous = read(build['previous_build'])
    runtime = read(previous['runtime_adaptation'])
    require(previous['verified'] and runtime['verified'] and runtime['assembler'] == ml,
            'Different physical translation or assembler')
    pending = F.diagnostic_owners(previous)[CTOR]
    ordinary, text, _, _ = F.ordinary_source(build)
    owners = {ORDINARY: ordinary, CTOR: pending}
    require(banks == {u['object']['path']: role for role, u in owners.items()}
            and all(build['objects'].count(u['object']) == 1 for u in owners.values()),
            'Missing diagnostic predecessor')
    for unit in owners.values():
        INC.check_pair(unit, ml)
    return owners, runtime['banks'][CTOR], text


def remaining_constructors(before, model, old, current):
    """Replay the constructor stops already removed by the installed demand image."""
    require(old['role'] == current['role'] == CTOR
            and old['projected_sha256'] == sha256(before.encode('ascii')).hexdigest(),
            'Wrong original constructor bank')
    if current == old:
        return before, model
    removed = current['removed_exports']
    require(current['previous'] == old['object'] and removed and removed == sorted(set(removed)),
            'Detached constructor bank')
    after, edits = B.BANKS.CTOR.retire(before, model, removed)
    require(edits == current['changes'] and B.BANKS.CTOR.restore(after, edits) == before
            and sha256(after.encode('ascii')).hexdigest() == current['projected_sha256'],
            'Different installed constructor removals')
    gone = set(removed)
    remaining = [r for r in model['rows'] if r['symbol'] not in gone]
    require(len(remaining) + len(gone) == len(model['rows']), 'Unknown constructor removal')
    return after, dict(model, rows=remaining)


def installed_constructors(origin, owner, ml):
    """Recover the streamed constructor source from the last complete assembly and checked edits."""
    image = B._load('boom-aot-demand-image')
    _, _, proposal, anchor = image.installed_inputs(origin)
    prior, _, _, _ = F.ordinary_source(anchor)
    owners, runtime = F.callback_owners(anchor, prior)
    old, proof = owners[CTOR], runtime['banks'][CTOR]
    require(image.current_banks(origin, owners, proposal['retirements'])[CTOR] == owner
            and ml == proposal['assembler'] == runtime['assembler'] and proof['after'] == old['projected_sha256'],
            'Different constructor predecessor')
    image.verify_pair(old, ml)
    image.verify_pair(owner, ml)
    names, _ = B.COFF.link_symbols(checked(old['object']))
    model = constructor_model(read(proof['model']), proof, names)
    text, model = remaining_constructors(R.original_text(old), model, old, owner)
    active, _ = B.COFF.link_symbols(checked(owner['object']))
    require({r['symbol'] for r in model['rows']} == {n for n in active if B.METHOD.fullmatch(n)},
            'Different live constructor stops')
    return text, model


def replace_banks(folder, ordinary, owners, prior, ml, labels, methods, thunks, *, factories=None, records=None,
                  constructors=None):
    pending = set(labels)
    result = []
    for role in (ORDINARY, CTOR):
        owner = owners[role]
        names, _ = B.COFF.link_symbols(checked(owner['object']))
        selected = names.intersection(labels)
        if not selected:
            continue
        require(selected <= pending, 'Repeated physical diagnostic')
        model = None
        if role == CTOR and constructors is not None:
            require(prior is None, 'Ambiguous constructor predecessor')
            before, model = constructors
        elif role == CTOR:
            require(prior is not None and prior['after'] == owner['projected_sha256'],
                    'Different physical constructor source')
            model = constructor_model(read(prior['model']), prior, names)
            before = R.original_text(owner)
        else:
            before = ordinary
        data, edits = retirement(role, before, selected, methods, thunks, model,
                                 factories=factories if role == ORDINARY else None,
                                 records=records if role == ORDINARY else None)
        unit = C.streamed(Z, folder, ml, role, data, owner['object'], reserve_bytes=RESERVE,
                          retire=sorted(selected))
        if 'deferred' in unit:
            return unit
        require(not unit['add_exports'] and not unit['add_imports'] and not unit['removed_imports']
                and unit['removed_exports'] == sorted(selected), 'Unexpected replacement object')
        result.append(dict(unit, changes=edits))
        pending -= selected
    require(not pending and all(v in labels for v in thunks), 'Unowned diagnostic entry')
    return result


def pack_key(ml, data):
    return dict(schema=1, role='demand-methods', assembler=ml['digest'],
                source=sha256(data).hexdigest(), source_bytes=len(data))


def check_pack(ml, key, unit):
    for name in ('object', 'canonical_object', 'assembly', 'pair'):
        C.local(unit[name])
    INC.check_pair(unit, ml)
    require(unit['role'] == key['role'] and unit['projected_sha256'] == key['source']
            and unit['assembly']['digest']['size'] == key['source_bytes']
            and B.COFF.link_symbols(checked(unit['object'])) == (set(unit['exports']), set(unit['imports'])),
            'Different cached method pack')


def pair_pack(folder, ml, data, exports, imports):
    key = pack_key(ml, data)
    checked(ml)
    for ref, unit in C.candidates(key, 'methods'):
        try:
            check_pack(ml, key, unit)
            require(unit['exports'] == sorted(exports) and unit['imports'] == sorted(imports),
                    'Different packed method symbols')
            return dict(unit, reused_from=ref)
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError):
            continue
    needed = RESERVE + len(data) + 2 * max(8 << 20, 2 * len(data))
    if shutil.disk_usage(folder).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    unit = F.pair_adapter(folder, key['role'], data.decode('ascii'), exports, imports, ml)
    check_pack(ml, key, unit)
    C.publish(C.directory(key), 'methods', dict(key=key, unit=unit, **B.FLAGS))
    return unit


def pack_methods(folder, sources, methods, units, ml):
    """Join declarations, retain every method, replay exception tables and guard every body."""
    with sources.archive_scope():
        pack = B.PACK.pack(methods, units, lambda ref: checked(ref).read_text('ascii'),
                           B.SPANS.procedure_spans, sources=sources)
    source = pack.pop('assembly').encode('ascii')
    data, policy = F.STACK.project(source, len(methods))
    helper = F.STACK.HELPER.decode('ascii')
    unit = pair_pack(folder, ml, data, pack['exports'], [*pack['imports'], helper])
    if 'deferred' in unit:
        return unit
    require(policy['sites'] == len(methods) and unit['projected_sha256'] == policy['projected_sha256']
            and len(pack['procedure_hashes']) == 2 * len(methods), 'Incomplete guarded original methods')
    return dict(unit, guards=policy, unguarded_sha256=sha256(source).hexdigest(),
                procedures=pack['procedure_hashes'], handlers=pack['handler_sha256'],
                resolved_imports=pack['resolved_imports'])


def symbol_projection(replaced, additions, retired, *, factories=(), records=()):
    """Reconstruct complete symbols from physical objects and the narrow allowed changes."""
    changed, required = [], {}
    removed = set()
    for unit in replaced:
        names, refs = B.COFF.link_symbols(checked(unit['previous']))
        extra, calls = set(unit['add_exports']), set(unit['add_imports'])
        gone = set(unit.get('removed_exports', []))
        require(unit['complete_COFF_equal'] and not unit['removed_imports']
                and gone <= names and gone.isdisjoint(removed) and extra.isdisjoint(names)
                and calls.isdisjoint(refs) and extra.isdisjoint(required)
                and (not gone or unit['role'] in (CTOR, ORDINARY) and not extra and not calls),
                'Conflicting demand replacement symbols')
        changed.append(dict(unit, exports=(names - gone) | extra, imports=refs | calls))
        removed.update(gone)
        required.update(dict.fromkeys(extra, unit['object']))
    destinations = set()
    for unit in additions:
        require(required.keys().isdisjoint(unit['exports']), 'Repeated demand provider')
        required.update(dict.fromkeys(unit['exports'], unit['object']))
        if unit['role'] in ('demand-methods', 'initialize'):
            destinations.update(unit['exports'])
        elif unit['role'] == 'factories':
            destinations.update(set(factories).intersection(unit['exports']))
        elif unit['role'].startswith('record-methods-'):
            require(set(unit['exports']) <= set(records), 'Unverified Record exports')
            destinations.update(unit['exports'])
    require(set(records) <= removed and set(records).isdisjoint(factories), 'Unexpected Record destination')
    require(set(factories) <= removed and all(re.fullmatch(r'boom_batch_call_[0-9]+_[0-9]+_186', k)
                                              for k in factories), 'Unexpected factory destination')
    require(removed == set(retired) and removed <= destinations, 'Missing diagnostic replacement provider')
    return changed + additions, required


def verify_inventory(build, replaced, additions, labels, count, *, factories=(), records=()):
    changed, required = symbol_projection(replaced, additions, labels, factories=factories, records=records)
    return verify_changes(build, changed, required, labels, count)


def verify_changes(build, changed, required, labels, count):
    """Check the whole COFF inventory after the caller has qualified its own replacement policy."""
    require(set(labels) <= required.keys() and len(labels) == len(set(labels)), 'Missing replacement owners')
    guards = INC.guard_plan(build, changed, count)
    previous = read(build['closure'])
    command = checked(build['link_response']).read_text('utf8').splitlines()
    exports = [line[8:] for line in command if line.startswith('/EXPORT:')]
    require(previous['verified'] and previous['objects'] == len(build['objects'])
            and previous['export_count'] == len(exports) and all(re.fullmatch(r'[A-Za-z_]\w*', e, re.ASCII)
                                                                  for e in exports), 'Wrong parent export list')
    result = INC.LINK.verify(guards['objects'], build['libraries'], changed, exports,
                              checked=checked, required_owners=required)
    require(result['verified'] and result['imports'] == previous['imports']
            and result['entry_object'] == previous['entry_object']
            and result['definitions'] == previous['definitions'] + len(required) - len(labels),
            'Unexpected whole-program changes')
    return dict(guards, verified=True), result, required


def ordinary_batch(dispatch, implicit, methods, units):
    """Admit a closed method pack with no class initialization or callback installation pending."""
    closure = dispatch['closure']
    labels = closure['retire']
    methods_by_id = {m['UID']: m for m in methods}
    require(methods and len(methods) == len(methods_by_id) == len(units)
            and methods_by_id.keys() == {u['UID'] for u in units}
            and all(u['complete_COFF_equal'] for u in units), 'Incomplete ordinary method batch')
    require(not any(r[k] for r in (dispatch, implicit) for k in B.FLAGS)
            and not dispatch['deferred_calls'] and closure['all_imports_resolved']
            and not closure['absent_imports'] and not closure['diagnostic_imports']
            and labels == sorted(set(labels)) and set(labels) <= {f'boom_m{uid}' for uid in methods_by_id}
            and not implicit['required_class_states'] and not implicit['required_initializers'],
            'Unresolved ordinary dependencies')
    if dispatch['status'] == 'dispatch_paired':
        require(dispatch['units'] and dispatch.get('selection') and not dispatch['receiver_pruning'],
                'Incomplete ordinary adapters')
    else:
        require(dispatch['status'] == 'no_dispatch' and not dispatch.get('units'), 'Unexpected ordinary dispatch')
    return methods_by_id


def direct_constructors(sources, by_id, units, labels, *, pending=()):
    """Bind new, pack-local constructors to their original invokespecial sites.

    Existing constructor stops require a separate, verified retirement. Class
    initializers need an initialization owner, even if a body is present.
    """
    targets = {f'boom_m{uid}': m for uid, m in by_id.items() if m['name'] == '<init>'}
    require(len(pending) == len(set(pending)) and set(pending) <= targets.keys() & set(labels),
            'Different pending constructor targets')
    if ((targets.keys() & set(labels)) != set(pending) or any(m['name'] == '<clinit>' for m in by_id.values())
            or len(targets) == len(by_id)):
        return None
    if not targets:
        return []
    sites = {m['UID']: [] for m in targets.values()}
    for method in targets.values():
        require(not method['access'] & 0x508 and method['descriptor'].endswith(')V'),
                'Expected an original instance constructor')
    with sources.archive_scope():
        for unit in units:
            calls = targets.keys() & set(unit['imports'])
            if not calls:
                continue
            uid = unit['UID']
            caller = by_id[uid]
            raw = sources.raw(sources.classes[caller['Class']])
            ins = {i['pc']: i for i in B.REPLAY.RAW.stream(bytes.fromhex(caller['Code_hex']))}
            text = checked(unit['assembly']).read_text('ascii')
            pc, found, used = None, set(), set()
            for line in text.splitlines():
                if line.endswith(':'):
                    label = re.fullmatch(fr'boom_m{uid}_body_L(\d+):', line)
                    pc = int(label[1]) if label else None
                instruction, _, name = line.strip().partition(' ')
                if instruction != 'call' or name not in calls:
                    continue
                target = targets[name]
                op = ins.get(pc)
                require(op and op['opcode'] == 183 and pc in caller['emitted_PCs'] and pc not in used,
                        'Constructor call outside invokespecial')
                used.add(pc)
                cp = B.REPLAY.constant_index(op)
                member = raw.symbol(cp).get('Method')
                owner = sources.classes[target['Class']]
                require(member == dict(owner=owner['name'], name='<init>', descriptor=target['descriptor'],
                                       interface=False) and owner['method_ids'][target['declared_slot']] == target['UID']
                        and owner['origin']['sha256'] == target['Class_SHA256'],
                        'Different original constructor call')
                sites[target['UID']].append(dict(caller=uid, PC=pc, constant=cp))
                found.add(name)
            require(found == calls, 'Missing direct constructor call')
    if not all(sites.values()):
        return None
    return [dict(UID=uid, calls=sorted(calls, key=lambda c: (c['caller'], c['PC'])))
            for uid, calls in sorted(sites.items())]


def prepare_ordinary(folder, build, sources, methods, units, dispatch_ref, ml, ordinary, owners):
    """Check the whole COFF inventory before the method and stack frame directories are updated."""
    dispatch = read(dispatch_ref)
    implicit = read(dispatch['implicit'])
    by_id = ordinary_batch(dispatch, implicit, methods, units)
    labels = dispatch['closure']['retire']
    source = owners[ORDINARY]
    origin = C.method_origin(build)
    require(build['verified'] and build['linked'] and build['development_only']
            and not build['actual_graph_installed'] and not build['full_game_ready']
            and origin.get('demand_audit') and (dispatch['status'] == 'no_dispatch'
                                                or origin['demand_audit'] == dispatch['selection'])
            and all(build['objects'].count(u['object']) == 1 for u in owners.values())
            and sha256(ordinary.encode('ascii')).hexdigest() == source['projected_sha256'],
            'Different installed ordinary generation')
    names, _ = B.COFF.link_symbols(checked(source['object']))
    require(set(labels) & names, 'Missing ordinary diagnostic owner')
    pending = sorted(set(labels) - names)
    constructors = direct_constructors(sources, by_id, units, labels, pending=pending)
    if constructors is None:
        return dict(deferred='special_method_registration', **B.FLAGS)
    active = installed_constructors(origin, owners[CTOR], ml) if pending else None
    folder.mkdir()
    pack = pack_methods(folder, sources, methods, units, ml)
    if 'deferred' in pack:
        return pack
    additions = [pack, *dispatch.get('units', [])]
    for unit in additions:
        INC.check_pair(unit, ml)
    retired = replace_banks(folder, ordinary, owners, None, ml, labels, by_id, {}, constructors=active)
    if isinstance(retired, dict):
        return retired
    guards, result, required = verify_inventory(build, retired, additions, labels, len(methods))
    print('ordinary COFF inputs', result['objects'], 'changed', result['changed_units'],
          'retired', len(labels), 'guards', guards['sites'], 'registration pending', flush=True)
    return B.write(folder / 'verification.json', dict(verified=True, dispatch=dispatch_ref, assembler=ml,
                   previous_image=build['EXE'], previous_guards=build['guard_plan'], original_methods=sorted(by_id),
                   direct_constructors=constructors, pack=pack, retirements=retired, symbol_owners=required, coff=result,
                   guards=B.write(folder / 'guards.json', guards), runtime_metadata_installed=False, **B.FLAGS))


def prepare(folder, build, banks, sources, methods, units, factory_ref, ml):
    factory = read(factory_ref)
    init = read(factory['initializers'])
    dispatch = read(factory['dispatch'])
    storage = read(init['storage'])
    closure = factory['closure']
    labels = closure['retire']
    diagnostics = factory_diagnostics(factory)
    records, adapters = record_bindings(factory)
    require(build['verified'] and build['linked'] and build['development_only']
            and not build['actual_graph_installed'] and factory['verified'] and storage['verified']
            and storage['dispatch'] == factory['dispatch'] and init['verified'] and not init['pending_initializers']
            and dispatch['status'] == 'dispatch_paired' and not dispatch['receiver_pruning']
            and not any(v[k] for v in (init, factory, dispatch, storage) for k in B.FLAGS)
            and not factory['runtime_metadata_installed'] and not factory['failure_roots_registered']
            and not factory['deferred_calls'] and closure['all_imports_resolved']
            and not closure['absent_imports'] and not closure['diagnostic_imports']
            and labels == sorted(set(labels)) == sorted(init['closure']['retire'] + list(diagnostics) + list(records)),
            'Incomplete proposal for symbol check')
    states = read(dispatch['implicit'])['required_class_states']
    thunks = {f"boom_batch_initialize_{s['class_id']}": s['class_id'] for s in states}
    require(sorted(thunks) == storage['initializer_stops'] == init['unit']['exports']
            and storage['checks']['classes'] == sorted(thunks.values()), 'Different initializer inventory')
    # Keep room for both manifests. Each actual cache miss checks its own object sizes.
    needed = RESERVE + (6 << 20)
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    owners, prior, ordinary = bank_inputs(build, banks, ml)
    folder.mkdir()
    pack = pack_methods(folder, sources, methods, units, ml)
    if 'deferred' in pack:
        return pack
    group = factory['group']
    additions = [pack, *dispatch['units'], init['unit'], *adapters, *[
        dict(u, guards=group['guards']) if u['role'] == 'factories' else u for u in group['units']]]
    for unit in additions:
        INC.check_pair(unit, ml)
    frame = factory['frames']['unit']
    for unit in [storage['unit'], frame]:
        key = C.object_key(ml, unit['role'], unit['projected_sha256'], unit['streamed_pair']['source_bytes'],
                           unit['previous'])
        C.verify_unit(key, unit['previous'], unit)
    count = len(methods) + sum(len(record['methods']) for record in group['records'])
    require(count == len(methods) + group['guards']['sites'] and len(group['records']) == len(factory['accepted']),
            'Missing Lambda guards')
    retired = replace_banks(folder, ordinary, owners, prior, ml, labels, {m['UID']: m for m in methods},
                             thunks, factories=diagnostics, records=records)
    if isinstance(retired, dict):
        return retired
    static = B._load('boom-aot-demand-static').prepare(folder, build, sources, states, storage, ml, RESERVE)
    if 'deferred' in static:
        return static
    replaced = [*retired, storage['unit'], frame, static['unit']]
    guards, result, required = verify_inventory(build, replaced, additions, labels, count, factories=diagnostics, records=records)
    print('demand COFF inputs', result['objects'], 'changed', result['changed_units'],
          'retired', len(labels), 'guards', guards['sites'], 'registration pending', flush=True)
    return B.write(folder / 'verification.json', dict(verified=True, factory=factory_ref, assembler=ml,
                   previous_image=build['EXE'], previous_guards=build['guard_plan'], original_methods=len(methods),
                   pack=pack, retirements=retired, static=static, symbol_owners=required, coff=result,
                   guards=B.write(folder / 'guards.json', guards), runtime_metadata_installed=False, **B.FLAGS))
