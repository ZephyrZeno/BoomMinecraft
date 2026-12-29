"""Append original frames and dispatch bindings without changing the installed class namespace."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import shutil
import tempfile


spec = spec_from_file_location('ordinary_targets', Path(__file__).with_name('boom-aot-ordinary-runtime.py'))
O = module_from_spec(spec)
spec.loader.exec_module(O)
B, X, I, E, P, A, R = O.B, O.X, O.I, O.E, O.P, O.A, O.R
F = B._load('boom-aot-demand-frames')
S = B._load('boom-aot-demand-dispatch')
D = S.D
read, write, checked, require = O.read, O.write, O.checked, O.require
CALLERS = B._load('boom-aot-caller-frames')
SYMBOLS = {**F.SYMBOLS, **S.SYMBOLS, **CALLERS.SYMBOLS}


def installed(ctx, build, runtime, role):
    current, = [unit for unit in runtime['units'] if unit['role'] == role]
    previous = ctx.owner(role)['object']
    require(current['previous'] == previous and previous not in build['objects']
            and build['objects'].count(current['object']) == 1
            and ctx.build['objects'].index(previous) == build['objects'].index(current['object']),
            'Different original runtime slot for ' + role)
    I.verify_pair(current, ctx.assembler)
    return current


def pair(ctx, current, data, *, imports=(), exports=()):
    role = current['role']
    unit = O.C.streamed(O.M.Z, ctx.folder, ctx.assembler, role, data, current['object'], reserve_bytes=ctx.reserve)
    if 'deferred' in unit:
        raise X.Deferred(unit)
    E.physical_symbols(unit, ctx.assembler, SYMBOLS[role], imports=imports, exports=exports)
    return unit


def frame_labels(records, methods):
    require(methods and [r['uid'] for r in records] == sorted(methods)
            and all((r['class_id'], r['code_sha256']) == (methods[r['uid']]['Class'],
                                                          methods[r['uid']]['Code_SHA256']) for r in records),
            'Original trace or method identity changed')
    return sorted(f'boom_trace_method{uid}' for uid in methods)


def frames(ctx, build, runtime, feedback, proposal):
    current = installed(ctx, build, runtime, P.ROM)
    prior = read(runtime['details']['frames'])
    before, proof, trace, _ = F.source(ctx)
    require(prior['verified'] and prior['proof'] == proof and prior['checkpoint'] == ctx.feedback['checkpoint']
            and prior['trace'] == ctx.factory['frames']['unit']['object'] and build['objects'].count(prior['trace']) == 1
            and sha256(before.encode('ascii')).hexdigest() == current['projected_sha256'],
            'Installed stack frame source differs')
    inventory = read(feedback['inventory'])
    files = R.Q.Sources(inventory)
    try:
        R.original_domain(files, ctx.new, inventory)
        methods, _ = O.replay(files, inventory, build, feedback, proposal)
        originals = {m['UID']: m for m in methods}
        rows = P.TRACE.original_trace_rows(trace.decode('ascii'), list(originals))
        with files.archive_scope(), tempfile.TemporaryDirectory(dir=ctx.folder, prefix='frames-') as tmp:
            contracts = P.frame_contracts(rows, originals, files.classes, files.files.read)
            rom = dict(current, assembly=R.save_bytes(Path(tmp) / 'base.asm', before.encode('ascii')))
            plan, records = P.STE.project(rom, contracts)
    finally:
        files.close()
    labels = frame_labels(records, originals)
    detail = plan['detail']
    require(detail['added_UIDs'] == sorted(originals) and detail['old_rows'] == prior['coff']['total']
            and set(labels) <= B.COFF.link_symbols(checked(prior['trace']))[0]
            and plan['replaced_object'] == current['object'] and plan['exact_complete_source_inverse'],
            'Wrong original frame predecessor or trace')
    unit = pair(ctx, current, plan['text'].encode('ascii'), imports=labels)
    old = A.T.Object(checked(current['object']).read_bytes())
    new = A.T.Object(checked(unit['object']).read_bytes())
    result = A.STACK_COFF.verify(old, new, records)
    require(result['verified'] and result['retained'] == detail['old_rows'] and result['added'] == len(labels)
            and result['total'] == detail['new_rows'], 'Wrong ordinary stack frame delta')
    return unit, dict(coff=result, previous=runtime['details']['frames'], records=records,
                      trace=prior['trace'], imports=labels)


def dispatch(ctx, build, runtime, proposal):
    source = read(proposal['dispatch'])
    prior = read(runtime['details']['dispatch'])
    require(prior['verified'] and prior['dispatch'] == ctx.factory['dispatch']
            and not any(prior[k] for k in B.FLAGS), 'Different installed MethodHandle dispatch')
    additions = {}
    if source['status'] == 'dispatch_paired':
        require(source['selection'] == I.C.method_origin(build)['demand_audit'] and source['namespace'] == ctx.feedback['demand_roots']
                and not source['receiver_pruning'], 'Unrelated ordinary dispatch')
        additions = source['plan']['additions']
    else:
        require(source['status'] == 'no_dispatch' and not source.get('units'), 'Unexpected dispatch status')
    extra = additions.get('selected_dispatch_tables', {})
    state = S.project(ctx)
    extended = S.selection_for(state.selection, additions, proposal['symbol_owners'])
    if source['status'] == 'dispatch_paired':
        S.table_owner(SimpleNamespace(previous=read(proposal['guards']), proposal=proposal,
                                      assembler=ctx.assembler), source, extra)
    if extra:
        index = B.local(read(read(ctx.feedback['inventory'])['batch'])['dispatch']['index'], B.PAIR.ROOT)
        D.qualify(index, extra)
        for key, rows in D.declarations(read(ctx.new['base_prefix'])['base'], extra).items():
            for name, row in rows.items():
                require(state.declarations[key].setdefault(name, row) == row, 'Conflicting ordinary declaration')
    models, added = D.A.project(extended, state.declarations, state.virtual, ctx.new, state.models,
                                 table_ids=extended['selected_dispatch_tables'].keys(), class_symbols=state.classes)
    ordinary = S.disposition(extra, added, models, state.virtual)
    changes, counts = [], {}
    for kind, role in D.ROLES.items():
        current = installed(ctx, build, runtime, role)
        old, new = state.models[kind], models[kind]
        require(sha256(D.A.assembly(kind, old).encode('ascii')).hexdigest() == current['projected_sha256']
                and prior['results'][kind]['rows'] == len(old['rows'])
                and B.COFF.link_symbols(checked(current['object'])) == D.symbols(kind, old),
                'Different installed MethodHandle directory')
        delta = D.delta(kind, old, new)
        if added[kind]:
            unit = pair(ctx, current, D.A.assembly(kind, new).encode('ascii'), **delta)
            changes.append(unit)
        else:
            require(new == old and not any(delta.values()), 'Changed retained dispatch directory')
            unit = current
        require(B.COFF.link_symbols(checked(unit['object'])) == D.symbols(kind, new), 'Changed dispatch names')
        D.physical(A.T.Object(checked(unit['object']).read_bytes()), kind, new)
        counts[kind] = dict(rows=len(new['rows']), added=[row['method_uid'] for row in added[kind]])
    return changes, dict(previous=runtime['details']['dispatch'], ordinary=ordinary, extra=sorted(extra), **counts)


def prepare(folder, feedback):
    targets = read(feedback['ordinary_targets'])
    build = read(read(feedback['observation'])['actual_build'])
    audit, case, _, _ = I.installed_inputs(I.C.method_origin(build))
    proposal = read(targets['batch'])
    ctx = X.Context(case)
    runtime = read(case['demand_runtime'])
    guards = read(targets['guards'])
    require(all(r['verified'] and not r['runtime_metadata_installed'] and not any(r[k] for k in B.FLAGS)
                for r in (targets, proposal, runtime))
            and feedback['previous_feedback'] == I.C.previous_feedback(build) and feedback['inventory'] == case['inventory']
            and targets['batch'] == feedback['expansion']['ordinary_symbols']
            and targets['checkpoint'] == feedback['checkpoint'] and targets['observation'] == feedback['observation']
            and proposal['assembler'] == ctx.assembler and proposal['previous_image'] == build['EXE']
            and read(audit['constants'])['source'] == case['demand_constants']
            and read(case['demand_constants'])['runtime'] == case['demand_runtime']
            and guards == E.guard_plan(read(proposal['guards']), [targets['unit']], [P.DIRECTORY]),
            'Mismatched ordinary runtime generation')
    ctx.folder, ctx.reserve = folder, 2 << 30
    needed = ctx.reserve + (288 << 20) + sum(u['object']['digest']['size'] for u in runtime['units']
                                             if u['role'] in SYMBOLS)
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    folder.mkdir()
    try:
        frame, proof = frames(ctx, build, runtime, feedback, proposal)
        print('ordinary frames', proof['coff'], flush=True)
        units, bindings = dispatch(ctx, build, runtime, proposal)
        extra = {}
        if CALLERS.provider(ctx.stack, dict(units=[])) is None:
            # Older demand images still carry the original fixed-size service.
            caller, proof_for_callers = CALLERS.prepare(folder, build, ctx.new, ctx.assembler, ctx.reserve)
            if 'deferred' in caller:
                return caller
            units.append(caller)
            extra['caller_frames'] = proof_for_callers
    except X.Deferred as exc:
        return exc.args[0]
    units.insert(0, frame)
    plan = E.guard_plan(guards, units, [u['role'] for u in units])
    print('ordinary dispatch', bindings['virtual'], bindings['interface'], flush=True)
    return write(folder / 'verification.json', dict(verified=True, targets=feedback['ordinary_targets'],
                 guards=write(folder / 'guards.json', plan), units=units, frames=proof, dispatch=bindings,
                 runtime_metadata_installed=False, **extra, **B.FLAGS))
