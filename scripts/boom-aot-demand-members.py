"""Rebuild mixed callback and original method directories from the active, guarded image."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('demand_members', Path(__file__).with_name('boom-aot-members.py'))
A = module_from_spec(spec)
spec.loader.exec_module(A)
B, R, P = A.B, A.R, A.P
Z = B._load('boom-aot-metadata')
D = B._load('boom-aot-demand-roots')
F = B._load('boom-aot-demand-factories')
C = B._load('boom-aot-demand-cache')
read, write, require, checked = B.read, B.write, B.require, B.checked
ROLES = (*A.ROLES.values(), A.VIRTUAL_ROLE)


def original_procedures(methods, units, selection, pack):
    """Only ordinary methods belong in MHCT. Bind both procedures to the paired pack."""
    by_id = {u['UID']: u for u in units}
    require(len(methods) == len(units) == len(by_id) == len({m['UID'] for m in methods})
            and by_id.keys() == {m['UID'] for m in methods}, 'Different original procedure cohort')
    procedures, ordinary, special = {}, [], {'<init>': [], '<clinit>': []}
    for method in sorted(methods, key=lambda m: m['UID']):
        uid, name = method['UID'], method['name']
        unit = by_id[uid]
        require(unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == method['assembly_SHA256'],
                'Original method changed after pairing')
        text = checked(unit['assembly']).read_text('ascii')
        spans = B.SPANS.procedure_spans(text)
        require(set(spans) == {f'boom_m{uid}', f'boom_m{uid}_body'}, 'Expected entry and body')
        for label, (start, end) in spans.items():
            code = text[start:end]
            require(sha256(code.encode('ascii')).hexdigest() == pack['procedures'][label]
                    == selection['selected_function_sha256'][label], 'Entry or body not in the verified pack')
            if name not in special:
                procedures[label] = code
        if name in special:
            special[name].append(uid)
        else:
            ordinary.append(method)
    require(len(pack['procedures']) == len(units) * 2 and ordinary, 'Incomplete ordinary method pack')
    return ordinary, procedures, special


def checkpoint_methods(files, inventory, feedback, build, proposal):
    inputs = feedback['inputs']
    checkpoint = read(feedback['checkpoint'])
    state = checkpoint['key']
    require(state['inputs'] == [r['digest'] for r in inputs] and state['inventory'] ==
            feedback['inventory']['digest'] and state['executable'] == build['EXE']['digest']
            and state['callback'] == build['callback_audit']['digest'] and state['diagnostic'] == feedback['words']
            and state['bank'] == feedback['bank']['digest'] and state['link_map'] == build['current_link_map']['digest']
            and inputs[1] == proposal['assembler'] and not any(checkpoint[k] for k in B.FLAGS),
            'Stale method checkpoint')
    groups = [read(ref) for ref in checkpoint['groups']]
    require(C.inventory_of(groups) == checkpoint['methods'] == proposal['original_methods'],
            'Partial demand checkpoint')
    methods, units = [], []
    for group in groups:
        replay, paired = C.restore(group, files, inputs, inventory)
        require(not replay['failed_methods'], 'Incomplete original Code replay')
        methods.extend(replay['original_methods'])
        units.extend(paired['units'])
    return methods, units


def selected_methods(files, inventory, feedback, build, record, proposal, factory):
    methods, units = checkpoint_methods(files, inventory, feedback, build, proposal)
    before = R.Q.PATCH.restore(read(record['selection']), read=lambda ref: R.Q.PATCH.restore(read(ref), read=read))
    dispatch = read(factory['dispatch'])
    init = read(factory['initializers'])
    states = read(dispatch['implicit'])['required_class_states']
    require(dispatch['selection'] == record['selection'] and init['verified'] and not init['pending_initializers'],
            'Different method or class selection')
    selection = F.candidates(before, files, methods, units, states, init['unit'], dispatch['plan'])
    return (selection, *original_procedures(methods, units, selection, proposal['pack']))


def restore(files, record, state, proof, owners, active, runtime, old):
    """Replay the installed single-callback transition before extending the batch."""
    with files.archive_scope():
        methods, procs = R.method_bodies(files, read(record['methods']), read(record['factory']))
        base_calls, previous, detail = A.promote(runtime, record, owners[P.DIRECTORY], methods, procs)
    require(detail == proof['promoted'], 'Different installed target transition')
    components = read(proof['components'])['components']
    sources = {}
    reflection, unguarded = A.reflection_source(state, owners[A.REFLECTION])
    for kind, role in A.ROLES.items():
        if kind == 'NMTH':
            source = reflection.decode('ascii')
        elif kind == 'MHRM':
            source = R.member_source(record['previous_members'], record['previous_namespace'],
                                     owners[R.MHRM]).decode('ascii')
        else:
            source = base_calls
        text = R.MEMBERS.MEMBERS.materialize(kind, source, components[kind])
        require(sha256(text.encode('ascii')).hexdigest() == active[role]['projected_sha256']
                and R.MEMBERS.MEMBERS.restore(kind, text, components[kind]) == source,
                'Wrong installed member assembly ' + kind)
        sources[kind] = text
    current = sources['NMTH'].encode('ascii')
    raw, policy = R.MEMBERS.before_guards(unguarded, reflection, current, owners[A.REFLECTION]['policy'])
    require(policy == proof['reflection_policy'] == active[A.REFLECTION]['policy'], 'Different reflection guards')
    capacities = dict(original_method_capacity=old['method_capacity'], original_Class_count=old['type_capacity'])
    targets = dict(previous, **capacities, rows=previous['rows'] + proof['new_target_rows'], row_counts=proof['counts'])
    P.READY.validated_prefix(sources['MHCT'], targets)
    virtual = A.virtual_history(state)
    virtual.update(capacities, rows=virtual['rows'] + proof['new_virtual_rows'], normal_method_rows=proof['normal_methods'])
    require(sha256(A.VIRTUAL.render(virtual)[0].encode('ascii')).hexdigest()
            == active[A.VIRTUAL_ROLE]['projected_sha256'], 'Different virtual identity table')
    return sources, targets, virtual, raw, policy


def prepare_sources(files, prefix, inventory, feedback, build, record, proposal, factory, members, old, ns, active):
    prior = read(record['parent'])
    runtime = read(prior['runtime_adaptation'])
    pairs = read(record['previous_members'])
    state = read(pairs['source'])
    owners = A.physical_owners(prior, runtime, state)
    proof = members['proof']
    require(proof['previous_members'] == record['previous_members'] and pairs['verified'] and state['verified']
            and pairs['namespace'] == record['previous_namespace'] == state['namespace']
            and all(active[k]['previous'] == owners[k]['object'] for k in ROLES),
            'Mismatched member predecessor')
    sources, targets, virtual, raw, policy = restore(files, record, state, proof, owners, active, runtime, old)
    print('validated current method directories', len(targets['rows']), flush=True)
    selection, ordinary, procedures, special = selected_methods(files, inventory, feedback, build, record,
                                                               proposal, factory)
    calls, ready, transition = P.READY.project(sources['MHCT'], targets, selection, ordinary, procedures)
    del procedures, selection
    added = transition['promoted']
    require([r['UID'] for r in added] == [m['UID'] for m in ordinary]
            and ready['row_counts']['ready'] == targets['row_counts']['ready'] + len(added),
            'Unmatched ordinary methods')
    sources['MHCT'] = calls
    print('verified ordinary entries', len(added), flush=True)
    with files.archive_scope():
        model, bindings = A.member_model(state, files, prefix, old, ns, sources)
    patch = R.MEMBERS.MEMBERS.project(model, sources)
    texts = {}
    for kind, source in sources.items():
        part = patch['components'][kind]
        updated = R.MEMBERS.MEMBERS.materialize(kind, source, part)
        require(R.MEMBERS.MEMBERS.restore(kind, updated, part) == source, 'Non-reversible member extension')
        R.verify_unchanged_procedures(source, updated)
        texts[A.ROLES[kind]] = updated
    _, policy = R.MEMBERS.before_guards(raw, sources['NMTH'].encode('ascii'), texts[A.REFLECTION].encode('ascii'),
                                       policy)
    identities, calls = A.TARGETS.project(ns, model, virtual, ready, sources['NMTH'], texts[A.REFLECTION],
                                          factory['group']['units'][0]['exports'])
    P.READY.validated_prefix(texts[P.DIRECTORY], calls)
    texts[A.VIRTUAL_ROLE] = A.VIRTUAL.render(identities)[0]
    promoted = {k: transition[k] for k in ('promoted', 'old_row_counts', 'row_counts', 'previous_SHA256',
                                            'candidate_SHA256', 'added_imports')}
    result = dict(bindings=bindings, promoted=promoted, separate=special, counts=calls['row_counts'],
                  new_virtual_rows=identities['rows'][len(virtual['rows']):], normal_methods=identities['normal_method_rows'],
                  new_target_rows=calls['rows'][len(ready['rows']):], reflection_policy=policy)
    return texts, result, patch, model, virtual, identities, calls


def target_imports(proof, proposal, factory):
    generated = factory['group']['records']
    rows = [[m['id'], r['type_id'], m['access'] & 0x1dff, 1, f"boom_m{m['id']}", None]
            for r in generated for m in r['methods'][1:]]
    require(proof['new_target_rows'] == rows and proof['new_virtual_rows'] == [
        [m['id'], r['type_id'], i, 0, 0, 0] for r in generated for i, m in enumerate(r['methods'])],
        'Invalid generated target or virtual identity')
    owners = proposal['symbol_owners']
    require(all(owners[row[4]] == factory['group']['units'][0]['object'] for row in rows),
            'Unpaired callback target')
    extra = {row[4] for row in rows}
    promoted = proof['promoted']['promoted']
    for row in promoted:
        uid = row['UID']
        name = f'boom_m{uid}'
        before = row['old_row']
        require(before[0] == uid and before[3] in (0, 2) and before[4:] == [None, name if before[3] else None]
                and row['new_row'] == before[:3] + [1, name, None] and owners[name] == proposal['pack']['object'],
                'Wrong pending or gap target')
        if before[3] == 0:
            extra.add(name)
    return sorted(extra)


def prepare(folder, feedback):
    ref = feedback['demand_receivers']
    receivers = read(ref)
    types = read(receivers['types'])
    roots = read(types['roots'])
    old = read(roots['previous_namespace'])
    ns = D.restore(old, read(roots['namespace_delta']))
    actual = read(roots['observation'])
    build = read(actual['actual_build'])
    audit = read(build['callback_audit'])
    metadata = read(audit['metadata'])
    record = read(metadata['source'])
    proposal = read(roots['proposal'])
    factory = read(proposal['factory'])
    members = read(audit['members'])
    previous = read(receivers['guards'])
    ml = proposal['assembler']
    require(all(v['verified'] for v in (previous, receivers, types, roots, actual, build, audit, metadata, record,
                                        proposal, factory, members)) and not receivers['runtime_metadata_installed']
            and not any(r[k] for r in (receivers, feedback, proposal, factory) for k in B.FLAGS)
            and roots['observation'] == feedback['observation'] and types['roots'] == feedback['demand_roots']
            and roots['proposal'] == feedback['expansion']['proposal'] and receivers['types'] == feedback['demand_types']
            and members['source'] == audit['metadata'] and metadata['assembler'] == ml == record['assembler']
            and audit['namespace'] == roots['previous_namespace'] == record['namespace']
            and build['EXE'] == proposal['previous_image'] and build['development_only']
            and feedback['inventory'] == read(build['translation'])['inventory'], 'Different receiver or member receipt')
    D.exact_group(factory['group'], proposal, ns)
    active = {u['role']: u for u in members['units']}
    for role in ROLES:
        owner = active[role]
        require(owner['complete_COFF_equal'] and previous['objects'].count(owner['object']) == 1
                and build['objects'].count(owner['object']) == 1 and owner['streamed_pair']['normalized_sha256']
                == B.PAIR._normalized(checked(owner['object'])), 'Unverified directory owner')
    reserve = 2 << 30
    needed = reserve + (32 << 20) + sum(active[k]['object']['digest']['size'] for k in ROLES)
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    inventory = read(feedback['inventory'])
    files = R.Q.Sources(inventory)
    try:
        prefix = R.original_domain(files, old, inventory)
        texts, proof, patch, model, virtual, identities, calls = prepare_sources(
            files, prefix, inventory, feedback, build, record, proposal, factory, members, old, ns, active)
    finally:
        files.close()
    del files
    imports = target_imports(proof, proposal, factory)
    units = {}
    folder.mkdir()
    for role in ROLES:
        data = texts.pop(role).encode('ascii')
        unit = C.streamed(Z, folder, ml, role, data, active[role]['object'], reserve_bytes=reserve)
        if 'deferred' in unit:
            return unit
        if role == A.REFLECTION:
            require(unit['projected_sha256'] == proof['reflection_policy']['projected_sha256']
                    and P.GUARDS.STACK.HELPER.decode('ascii') in B.COFF.link_symbols(checked(unit['object']))[1],
                    'Reflection stack protection changed')
            unit = dict(unit, policy=proof['reflection_policy'])
        require(not unit['add_exports'] and not unit['removed_imports']
                and unit['add_imports'] == (imports if role == P.DIRECTORY else []), 'Different member imports')
        units[role] = unit
        print('paired demand directory', role, len(unit['add_imports']), flush=True)
    target = A.TARGET_COFF.verify(A.T.Object(checked(units[P.DIRECTORY]['object']).read_bytes()), calls)
    count = A.VIRTUAL_COFF.virtual(A.T.Object(checked(units[A.VIRTUAL_ROLE]['object']).read_bytes()), identities, virtual)
    require(target['ready'] == proof['counts']['ready'] and count == ns['method_capacity'],
            'Different virtual identities or target count')
    guards = P.GUARDS.compose(previous, list(units.values()), required_roles=set(ROLES), additions=[])
    guards.pop('selection')
    require(guards['sites'] == previous['sites'] and len(guards['objects']) == len(previous['objects']),
            'Unexpected guard count or slot change')
    proof.update(components=write(folder / 'components.json', patch), model=write(folder / 'model.json', model))
    return write(folder / 'verification.json', dict(verified=True, receivers=ref, previous_members=audit['members'],
                 checkpoint=feedback['checkpoint'], units=list(units.values()), proof=proof, targets=target,
                 virtual_rows=count, guards=write(folder / 'guards.json', dict(guards, verified=True)),
                 runtime_metadata_installed=False, **B.FLAGS))
