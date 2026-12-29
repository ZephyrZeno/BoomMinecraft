"""Promote ordinary original call targets after linking a complete BoomAOT demand batch."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('ordinary_image', Path(__file__).with_name('boom-aot-demand-image.py'))
I = module_from_spec(spec)
spec.loader.exec_module(I)
B, X, E = I.B, I.X, I.E
M = B._load('boom-aot-demand-members')
C, A, P, R = M.C, M.A, M.P, M.R
read, write, checked, require = I.read, I.write, I.checked, I.require


def extend(text, model, proof, namespace, unit):
    """Apply only the call target component and verify it against its physical owner."""
    part = read(proof['components'])['components']['MHCT']
    updated = R.MEMBERS.MEMBERS.materialize('MHCT', text, part)
    require(sha256(updated.encode('ascii')).hexdigest() == unit['projected_sha256']
            and R.MEMBERS.MEMBERS.restore('MHCT', updated, part) == text,
            'Changed call target directory')
    targets = dict(model, original_method_capacity=namespace['method_capacity'],
                   original_Class_count=namespace['type_capacity'], row_counts=proof['counts'],
                   rows=model['rows'] + proof['new_target_rows'])
    P.READY.validated_prefix(updated, targets)
    return updated, targets


def owner(build, ctx):
    prior = ctx.installed[P.DIRECTORY]
    current, = [u for u in ctx.members['units'] if u['role'] == P.DIRECTORY]
    old, new = prior['object'], current['object']
    require(prior['complete_COFF_equal'] and ctx.build['objects'].count(old) == 1 and current['previous'] == old
            and build['objects'].count(new) == 1 and old not in build['objects']
            and ctx.build['objects'].index(old) == build['objects'].index(new)
            and ctx.previous['objects'][build['objects'].index(new)] == new, 'Wrong installed target slot')
    for unit in (prior, current):
        I.verify_pair(unit, ctx.assembler)
    return prior, current


def installed(files, inventory, ctx, prior, current):
    record = ctx.active.record
    base = read(record['parent'])
    runtime = read(base['runtime_adaptation'])
    state = read(read(record['previous_members'])['source'])
    owners = A.physical_owners(base, runtime, state)
    require(owners[P.DIRECTORY]['object'] == prior['previous'], 'Unexpected original target owner')
    with files.archive_scope():
        originals, procedures = R.method_bodies(files, read(record['methods']), read(record['factory']))
        text, model, step = A.promote(runtime, record, owners[P.DIRECTORY], originals, procedures)
    require(step == ctx.original_members['proof']['promoted'], 'Stale callback target promotion')
    text, model = extend(text, model, ctx.original_members['proof'], ctx.old, prior)
    selection, ordinary, procedures, _ = M.selected_methods(
        files, inventory, ctx.feedback, ctx.build, record, ctx.proposal, ctx.factory)
    text, model, step = P.READY.project(text, model, selection, ordinary, procedures)
    require(all(step[k] == v for k, v in ctx.members['proof']['promoted'].items()),
            'Stale installed target promotion')
    text, model = extend(text, model, ctx.members['proof'], ctx.new, current)
    A.TARGET_COFF.verify(A.T.Object(checked(current['object']).read_bytes()), model)
    return text, model, selection


def replay(files, inventory, build, feedback, proposal):
    checkpoint = read(feedback['checkpoint'])
    key = C.identity(build, feedback['words'], dict(object=feedback['bank']), feedback['inputs'], feedback['inventory'])
    require(checkpoint['key'] == key and not any(checkpoint[k] for k in B.FLAGS)
            and checkpoint['methods'] == len(proposal['original_methods'])
            and feedback['inputs'][1] == proposal['assembler'], 'Unrelated ordinary checkpoint')
    groups = [C.restore(read(g), files, feedback['inputs'], inventory) for g in checkpoint['groups']]
    methods = [m for result, _ in groups for m in result['original_methods']]
    units = [u for _, group in groups for u in group['units']]
    require(not any(r['failed_methods'] for r, _ in groups)
            and sorted(m['UID'] for m in methods) == proposal['original_methods'], 'Incomplete ordinary checkpoint')
    dispatch = read(proposal['dispatch'])
    by_id = I.P.ordinary_batch(dispatch, read(dispatch['implicit']), methods, units)
    pending = []
    changes = [u for u in proposal['retirements'] if u['role'] == I.P.CTOR]
    if changes:
        change, = changes
        pending = change['removed_exports']
        require(pending and change['previous'] in build['objects'] and change['complete_COFF_equal'],
                'Detached constructor replacement')
        I.P.R.confirm_retirement(I.P.CTOR, set(pending), by_id, dict(rows=change['changes']['retired']))
    constructors = I.P.direct_constructors(files, by_id, units, dispatch['closure']['retire'], pending=pending)
    require(constructors is not None and constructors == proposal.get('direct_constructors', []),
            'Different direct constructor sites')
    return methods, units


def originals(files, inventory, build, feedback, proposal, selection):
    methods, units = replay(files, inventory, build, feedback, proposal)
    updated = M.F.A.include_callers(selection, methods, units, files.classes)
    procedures = proposal['pack']['procedures']
    require(updated['selected_function_sha256'].keys().isdisjoint(procedures), 'Overlapping original functions')
    updated['selected_function_sha256'] = {**updated['selected_function_sha256'], **procedures}
    ordinary, bodies, special = M.original_procedures(methods, units, updated, proposal['pack'])
    require(not special['<clinit>'] and special['<init>'] == [r['UID'] for r in proposal.get('direct_constructors', [])],
            'Unexpected special targets')
    return updated, ordinary, bodies


def imports(step, proposal):
    """A pending entry already imports the public name. A gap needs a new relocation."""
    rows = step['promoted']
    ids = [r['UID'] for r in rows]
    # Constructors have direct procedure bindings and stack frames, never ordinary MHCT entries.
    constructors = proposal.get('direct_constructors', [])
    separate = [c['UID'] for c in constructors]
    require(ids and ids == sorted(set(ids)) and separate == sorted(set(separate))
            and set(ids).isdisjoint(separate) and sorted(ids + separate) == proposal['original_methods'],
            'Incomplete ordinary promotions')
    for ctor in constructors:
        symbol = f"boom_m{ctor['UID']}"
        pack = proposal['pack']
        require(symbol in pack['resolved_imports'] and ctor['calls']
                and all(site['caller'] in proposal['original_methods'] for site in ctor['calls'])
                and all(proposal['symbol_owners'].get(label) == pack['object'] for label in (symbol, symbol + '_body')),
                'Wrong direct constructor binding')
    extra = []
    for row in rows:
        uid, before = row['UID'], row['old_row']
        name = f'boom_m{uid}'
        require(before[0] == uid and before[3] in (0, 2) and before[4:] == [None, name if before[3] else None]
                and row['new_row'] == before[:3] + [1, name, None]
                and proposal['symbol_owners'][name] == proposal['pack']['object'], 'Wrong ordinary call target')
        if before[3] == 0:
            extra.append(name)
    return sorted(extra)


def prepare(folder, feedback):
    observation = read(feedback['observation'])
    build = read(observation['actual_build'])
    batch = feedback['expansion']['ordinary_symbols']
    proposal = read(batch)
    _, case, _, _ = I.installed_inputs(C.method_origin(build))
    ctx = X.Context(case)
    guards = read(proposal['guards'])
    require(observation['verified'] and observation['process_exit'] == 86 and observation['natural_termination']
            and not observation['timed_out'] and observation['main_source_row'] == feedback['words'][0]
            and feedback['previous_feedback'] == C.previous_feedback(build) and feedback['inventory'] == case['inventory']
            and proposal['verified'] and not proposal['runtime_metadata_installed'] and proposal['coff']['verified']
            and proposal['dispatch'] == feedback['expansion']['adapters'] and proposal['assembler'] == ctx.assembler
            and proposal['previous_image'] == build['EXE'] and proposal['previous_guards'] == build['guard_plan']
            and proposal['coff']['objects'] == len(guards['objects'])
            and guards['objects'].count(proposal['pack']['object']) == 1
            and not any(r[k] for r in (proposal, feedback) for k in B.FLAGS), 'Unrelated ordinary symbol plan')
    prior, current = owner(build, ctx)
    I.verify_pair(proposal['pack'], ctx.assembler)
    reserve = 2 << 30
    needed = reserve + current['object']['digest']['size'] + (16 << 20)
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    inventory = read(feedback['inventory'])
    files = R.Q.Sources(inventory)
    try:
        R.original_domain(files, ctx.new, inventory)
        before, model, selection = installed(files, inventory, ctx, prior, current)
        selected, methods, procedures = originals(files, inventory, build, feedback, proposal, selection)
        text, targets, proof = P.READY.project(before, model, selected, methods, procedures)
        require(P.READY.restore(text, targets, proof) == before, 'Different target inverse')
    finally:
        files.close()
    extra = imports(proof, proposal)
    folder.mkdir()
    unit = C.streamed(M.Z, folder, ctx.assembler, P.DIRECTORY, text.encode('ascii'),
                      current['object'], reserve_bytes=reserve)
    if 'deferred' in unit:
        return unit
    E.physical_symbols(unit, ctx.assembler, A.SYMBOLS[P.DIRECTORY], imports=extra)
    result = A.TARGET_COFF.verify(A.T.Object(checked(unit['object']).read_bytes()), targets)
    require(result['ready'] == model['row_counts']['ready'] + len(methods), 'Wrong ordinary target count')
    plan = E.guard_plan(guards, [unit], [P.DIRECTORY])
    print('ordinary call targets', len(methods), 'ready', result['ready'], flush=True)
    detail = {k: proof[k] for k in ('promoted', 'previous_SHA256', 'candidate_SHA256', 'row_counts', 'old_row_counts')}
    return write(folder / 'verification.json', dict(verified=True, batch=batch, observation=feedback['observation'],
                 checkpoint=feedback['checkpoint'], guards=write(folder / 'guards.json', plan), promotion=detail,
                 unit=unit, targets=result, runtime_metadata_installed=False, **B.FLAGS))
