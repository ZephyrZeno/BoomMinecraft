"""Materialize one complete post-diagnostic batch and link it against the exact running image."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('demand_context', Path(__file__).with_name('boom-aot-demand-runtime.py'))
X = module_from_spec(spec)
spec.loader.exec_module(X)
B, E, R, C = X.B, X.E, X.R, X.C
P = B._load('boom-aot-demand-link')
K = B._load('boom-aot-demand-constants')
RL = B._load('boom-aot-relink')
HEAP = B._load('boom-aot-heap')
read, require, checked, write, artifact = B.read, B.require, B.checked, B.write, B.artifact


def named_inputs(ctx):
    labels = {
        R.ENTRY: ['boom_selected_provider_root_spans', 'boom_selected_provider_root_span_count',
                  'boom_selected_provider_root_cell_count'],
        R.DISPATCH: ['boom_probe_static_root_count', 'boom_probe_static_roots', 'boom_java_class_initialization_map',
                     'boom_provider_constructor_selected_sites'],
        X.Z.GLOBALS: ['boom_batch_type_descriptors', 'boom_runtime_type_map'],
        X.Z.ROWS: ['boom_batch_runtime_rows'],
        X.Z.CLASSES: ['boom_java_class_root_count', 'boom_java_class_roots'],
    }
    for group in ('members', 'storage', 'stackwalk', 'constant-pool'):
        labels.update(B._load('boom-aot-' + group).SYMBOLS)
    for name in X.GROUPS:
        step = B._load('boom-aot-demand-' + name)
        current = step.bind(ctx) if hasattr(step, 'bind') else step
        labels.update(current.SYMBOLS)
    require(labels.keys() == ctx.installed.keys(), 'Missing installed directory coverage')
    if 'caller_frames' in ctx.stack:
        callers = B._load('boom-aot-caller-frames')
        require(labels.keys().isdisjoint(callers.SYMBOLS), 'Duplicate caller service role')
        labels.update(callers.SYMBOLS)
    for change in ctx.receivers['sources']:
        role = change['role']
        unit, = [u for u in ctx.receivers['units'] if u['role'] == role]
        obj = X.T.Object(checked(unit['object']).read_bytes())
        # Static row labels are verified by their section-relative address, never as global LINK owners.
        tables = change['tables']
        if tables:
            prefixes = X.T.dispatch_prefixes(obj, tables, appended=True)
            require({str(k): v for k, v in prefixes.items()} == change['prefixes'],
                    'Changed dispatch prefixes')
        for row in tables:
            labels.setdefault(role, []).append('boom_batch_vtable' + str(row['id']))
            key = 'boom_batch_vrows' + str(row['id'])
            if key in obj.public:
                labels[role].append(key)
    return labels


def verify_pair(unit, assembler):
    if 'streamed_pair' in unit:
        key = C.object_key(assembler, unit['role'], unit['projected_sha256'],
                           unit['streamed_pair']['source_bytes'], unit['previous'])
        C.verify_unit(key, unit['previous'], unit, retire=unit.get('removed_exports', ()))
        if 'policy' in unit:
            require(unit['policy']['projected_sha256'] == unit['projected_sha256'], 'Detached guard policy')
    elif 'pair' in unit:
        R.INC.check_pair(unit, assembler)
        require(B.COFF.link_symbols(checked(unit['object'])) == (set(unit['exports']), set(unit['imports'])),
                'Different physical symbols for ' + unit['role'])
    else:
        require(unit['role'] == K.K.ROM and unit['complete_byte_stream_digest_equal']
                and unit['object']['digest'] == unit['object_digest'], 'Unconfirmed runtime object')


def proposal(ctx):
    p, factory, build = ctx.proposal, ctx.factory, ctx.build
    dispatch, init = read(factory['dispatch']), read(factory['initializers'])
    storage = read(init['storage'])
    require(p['previous_guards'] == build['guard_plan'] and p['previous_image'] == build['EXE']
            and init['verified'] and not init['pending_initializers'] and storage['verified']
            and storage['dispatch'] == factory['dispatch'] and dispatch['status'] == 'dispatch_paired'
            and not dispatch['receiver_pruning'] and not any(r[k] for r in (storage, dispatch, init) for k in B.FLAGS),
            'Mismatched original method inputs')
    group = factory['group']
    replaced = [*p['retirements'], storage['unit'], factory['frames']['unit'], p['static']['unit']]
    records, adapters = P.record_bindings(factory)
    added = [p['pack'], *dispatch['units'], init['unit'], *adapters, *[
        dict(u, guards=group['guards']) if u['role'] == 'factories' else u for u in group['units']]]
    for unit in replaced + added:
        verify_pair(unit, ctx.assembler)
    changes, owners = P.symbol_projection(replaced, added, factory['closure']['retire'],
                                          factories=P.factory_diagnostics(factory), records=records)
    guards = R.INC.guard_plan(build, changes, p['original_methods'] + group['guards']['sites'])
    require(dict(guards, verified=True) == read(p['guards']) and owners == p['symbol_owners']
            and p['original_methods'] == ctx.feedback['expansion']['methods'], 'Changed initial guard or symbol plan')
    return dict(guards, verified=True), changes, owners


def combine(current, unit, labels, owners):
    """Collapse a successive replacement only when it consumes the preceding output of the same role."""
    role, old, obj = unit['role'], unit['previous'], unit['object']
    previous = old
    if role in current:
        prior = current[role]
        require(prior['object'] == old and prior.get('previous'), 'Disjoint replacements for ' + role)
        previous = prior['previous']
    exports, imports = B.COFF.link_symbols(checked(obj))
    names = set(labels) | set(unit.get('add_exports', []))
    for name, ref in list(owners.items()):
        if ref == old:
            names.add(name)
    require(names <= exports and all(owners.get(name, old) == old for name in names), 'Unexpected symbol owner ' + role)
    owners.update(dict.fromkeys(names, obj))
    current[role] = dict(role=role, previous=previous, object=obj, complete_COFF_equal=True,
                         exports=exports, imports=imports)


def compose(ctx, runtime, constants):
    roots = read(ctx.types['roots'])
    stages = [([roots['roots']['unit']], roots['guard_plan'])]
    stages.extend((step['units'], step['guards']) for step in (
        ctx.types, ctx.receivers, ctx.members, ctx.storage, ctx.stack, runtime, constants))
    labels = named_inputs(ctx)
    plan, changes, owners = proposal(ctx)
    current = {u['role']: u for u in changes}
    require(len(current) == len(changes), 'Repeated initial roles')
    seen = set()
    for units, guard_ref in stages:
        roles = [u['role'] for u in units]
        require(len(set(roles)) == len(roles) and seen.isdisjoint(roles), 'Repeated directory replacement')
        plan = E.guard_plan(plan, units, roles)
        require(plan == read(guard_ref), 'Different intermediate guard plan')
        for unit in units:
            role = unit['role']
            verify_pair(unit, ctx.assembler)
            combine(current, unit, labels[role], owners)
            if role in ctx.installed:
                require(current[role]['previous'] == ctx.installed[role]['object'], 'Wrong physical directory ' + role)
        seen.update(roles)
    require(seen == labels.keys(), 'Unpaired runtime directory')
    frames = read(runtime['details']['frames'])
    trace = ctx.factory['frames']['unit']['object']
    names = {f"boom_trace_method{r['uid']}" for r in frames['proof']['records']}
    require(frames['trace'] == trace and names <= B.COFF.link_symbols(checked(trace))[0]
            and all(owners.get(n, trace) == trace for n in names), 'Missing trace owner')
    owners.update(dict.fromkeys(names, trace))
    physical = RL.physical_plan(ctx.build, plan, list(current.values()))
    return plan, physical, owners


def prepare(candidate, feedback, folder, *, reserve_bytes=1 << 30):
    case = read(feedback)
    if 'cumulative' in case:
        require(B._load('boom-aot-cumulative').verify(case) == candidate, 'Different cumulative link origin')
    ctx = X.Context(case)
    build = ctx.build
    observation = read(case['observation'])
    require(bool(P.observed_factories(ctx.factory)) == ('cumulative' in case), 'Missing observed factory provenance')
    runtime, pools = read(case['demand_runtime']), read(case['demand_constants'])
    require(observation['actual_build'] == candidate and observation['process_exit'] == 86
            and observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and case['status'] == 'method_dependencies_paired' and not any(case[k] for k in B.FLAGS)
            and runtime['details'].keys() == set(X.GROUPS) and pools['runtime'] == case['demand_runtime']
            and runtime['stackwalk'] == pools['stackwalk'] == case['demand_stackwalk']
            and build['server_argument'] == 'nogui' and build['tool'] == 'BoomAOT'
            and build['development_only'] and not build['full_game_ready'] and not build.get('demand_audit'),
            'Expected an observed development-only demand batch')
    origin = HEAP.validate(build)[0] if 'heap_transition' in build else build
    require(origin['EXE']['digest'] == build['EXE']['digest'] and origin['objects'] == build['objects']
            and origin['guard_plan'] == build['guard_plan'], 'Different link response owner')
    prior = read(build['closure'])
    needed = RL.required_space(build, read(runtime['guards']), reserve_bytes) + pools['rom_digest']['size']
    free = shutil.disk_usage(folder.parent).free
    if free < needed:
        return dict(deferred='disk_space', free_bytes=free, required_bytes=needed)
    folder.mkdir()
    ref = K.materialize(folder / 'pool', case['demand_constants'], reserve_bytes=reserve_bytes)
    if 'deferred' in ref:
        return ref
    constants = read(ref)
    plan, physical, owners = compose(ctx, runtime, constants)
    guard_ref, heap_inputs, profile = constants['guards'], [], {}
    if 'cumulative' in case and 'heap_transition' in build:
        carry = B._load('boom-aot-heap-continuation')
        inherited = carry.prepare(ctx, candidate, feedback, constants, physical, owners, folder / 'heap')
        if inherited:
            plan, physical, owners = inherited['guards'], inherited['physical'], inherited['owners']
            guard_ref, heap_inputs = inherited['guard_ref'], inherited['refs']
            profile['heap_continuation'] = inherited['profile']
            build = dict(build, runtime=inherited['runtime'], heap_budget=inherited['budget'])
    exe = folder / 'boom-vm-entry.exe'
    response, report = RL.L.LINK.prepare(dict(origin, export_count=prior['export_count']), physical,
                                       build['libraries'], exe, checked=checked, required_owners=owners)
    first = ctx.proposal['coff']
    expected = sum(len(u.get('add_exports', [])) for u in runtime['units'])
    require(report['verified'] and report['definitions'] == first['definitions'] + expected
            and all(report[k] == first[k] for k in ('objects', 'libraries', 'entry_object', 'export_count', 'imports'))
            and all(report['required_owners'][k] == i for k, i in first['required_owners'].items()),
            'Unexpected whole-image symbol change')
    details = dict(verified=True, parent=candidate, feedback=feedback, constants=ref, guards=guard_ref,
                   guard_sites=plan['sites'], directories=len(ctx.installed), coff=report, symbol_owners=owners,
                   runtime_metadata_installed=False, **profile, **B.FLAGS)
    audit = write(folder / 'admission.json', details)
    print('verified demand image', report['objects'], 'objects', report['changed_units'], 'changed',
          len(owners), 'owners', plan['sites'], 'guard sites', flush=True)
    return dict(audit=audit, response=response, build=build, assembler=ctx.assembler, guards=plan,
                heap_inputs=heap_inputs)


def link(candidate, feedback, folder, *, reserve_bytes=1 << 30):
    selected = prepare(candidate, feedback, folder, reserve_bytes=reserve_bytes)
    return emit(candidate, feedback, folder, selected, reserve_bytes, 'demand_audit')


def emit(candidate, feedback, folder, selected, reserve_bytes, generation):
    """Use the same checked linker, heap and PE contract for both incremental image kinds."""
    metadata_keys = dict(demand_audit='constants', ordinary_audit='ordinary_directories', record_audit='record')
    require(generation in metadata_keys, 'Unknown incremental image kind')
    if 'deferred' in selected:
        return selected
    audit, build, guards = selected['audit'], selected['build'], selected['guards']
    proof = read(audit)
    tool = build['linker']
    require(checked(tool).name.lower() == 'link.exe' and checked(tool).parent == checked(selected['assembler']).parent,
            'Different assembler and linker installation')
    needed = RL.required_space(build, guards, reserve_bytes)
    free = shutil.disk_usage(folder).free
    if free < needed:
        return dict(deferred='disk_space', required_bytes=needed, free_bytes=free, audit=audit)
    metadata = proof[metadata_keys[generation]]
    refs = [candidate, feedback, audit, metadata, proof['guards'], tool, build['link_response'],
            build['closure'], build['main_owner'], build['runtime'], build['EXE'], build['current_link_map'],
            *build['libraries'], artifact(RL.L.LINK.LINK.ENTRY_MANIFEST), *guards['objects'],
            *selected.get('heap_inputs', [])]
    for ref in refs:
        checked(ref)
    kernel, = [lib for lib in build['libraries'] if Path(lib['path']).name.lower() == 'kernel32.lib']
    env = RL.L.VM.native_link_environment(checked(kernel))
    env['TMP'] = env['TEMP'] = str(folder)
    exe = folder / 'boom-vm-entry.exe'
    index, projection, recipe, manifest = RL.L.emit_image(exe, selected['response'], tool, env)
    runtime = folder / 'boom-runtime.dll'
    shutil.copyfile(checked(build['runtime']), runtime)
    copy = artifact(runtime)
    require(copy['digest'] == build['runtime']['digest'], 'Demand runtime changed')
    for ref in [*refs, recipe]:
        checked(ref)
    image = {k: build[k] for k in ('tool', 'main_owner', 'server_argument', 'heap_budget', 'parent_PE',
                                   'translation', 'linker', 'runtime', 'parent', 'libraries')}
    image.update(verified=True, linked=True, executed=False, full_game_ready=False, development_only=True,
                 actual_graph_installed=False, inputs_before_after_equal=True,
                 previous_build=candidate, objects=guards['objects'], guard_plan=proof['guards'],
                 guard_sites=guards['sites'], closure=write(folder / 'coff.json', proof['coff']), runtime_copy=copy,
                 EXE=artifact(exe), current_link_map=artifact(index), map_projection=projection,
                 link_response=recipe, link_log=artifact(folder / 'link.log'), manifest=manifest)
    image[generation] = audit
    return dict(candidate=write(folder / 'verification.json', image), audit=audit)


def guard_inputs(result, parent, guards, closure, previous_inputs):
    """Validate the actual callback predecessor, including the separately verified assembly heap."""
    audit = read(result['demand_audit'])
    if 'heap_retry' in audit:
        require('heap_continuation' not in audit, 'Ambiguous heap provenance')
        source, extra = B._load('boom-aot-heap-retry').validate(result, audit, guards, closure)
        return extra + previous_inputs(source, parent, read(source['guard_plan']), read(source['closure']))
    previous = read(result['previous_build'])
    require(audit['verified'] and not audit['runtime_metadata_installed'] and not any(audit[k] for k in B.FLAGS)
            and audit['parent'] == result['previous_build'] and audit['guards'] == result['guard_plan']
            and audit['coff'] == closure and audit['guard_sites'] == guards['sites']
            and previous['linked'] and previous['verified'] and previous['inputs_before_after_equal']
            and previous['development_only'] and previous.get('callback_audit') and not previous.get('demand_audit')
            and all(previous[k] == result[k] for k in ('parent', 'parent_PE', 'main_owner', 'libraries',
                                                        'server_argument', 'translation', 'linker'))
            and result['objects'][-1] == previous['objects'][-1], 'Wrong demand predecessor')
    case = read(audit['feedback'])
    materialized = read(audit['constants'])
    require(read(case['observation'])['actual_build'] == audit['parent'] and materialized['verified']
            and materialized['source'] == case['demand_constants'], 'Different feedback or constant pool generation')
    extra = []
    if 'heap_continuation' in audit:
        require('cumulative' in case and 'heap_transition' in previous, 'Missing heap continuation base')
        extra = B._load('boom-aot-heap-continuation').validate(result, audit, guards, closure, case, materialized)
    else:
        require(materialized['guards'] == audit['guards'] and result['runtime'] == previous['runtime']
                and result['heap_budget'] == previous['heap_budget'], 'Unexpected heap or constant pool generation')
    origin, heap = HEAP.validate(previous) if 'heap_transition' in previous else (previous, [])
    require(origin['runtime'] == parent['runtime'], 'Wrong original heap')
    base = previous_inputs(origin, parent, read(origin['guard_plan']), read(origin['closure']))
    return [result['demand_audit'], result['previous_build'], audit['feedback'], audit['constants'],
            previous['guard_plan'], previous['closure'], *base, *heap, *extra]


def installed_inputs(build):
    audit = read(build['demand_audit'])
    case = read(audit['feedback'])
    proposal = read(case['expansion']['proposal'])
    parent = read(build['previous_build'])
    require(audit['verified'] and proposal['verified'] and not any(audit[k] for k in B.FLAGS)
            and audit['parent'] == build['previous_build'] == read(case['observation'])['actual_build']
            and audit['guards'] == build['guard_plan'] and proposal['previous_image'] == parent['EXE']
            and case['inputs'][1] == proposal['assembler'] and build['translation'] == parent['translation']
            and build['verified'] and build['linked'] and build['inputs_before_after_equal']
            and build['development_only'] and not build['full_game_ready'], 'Different installed demand batch')
    return audit, case, proposal, parent


def current_banks(build, owners, changes):
    result = owners.copy()
    roles = [change['role'] for change in changes]
    require(len(set(roles)) == len(roles) and set(roles) <= owners.keys(), 'Invalid diagnostic retirements')
    for change in changes:
        role = change['role']
        require(owners[role]['object'] == change['previous'] and change['previous'] not in build['objects']
                and change['complete_COFF_equal'], 'Detached diagnostic retirement')
        result[role] = change
    require(all(build['objects'].count(unit['object']) == 1 for unit in result.values()),
            'Missing installed diagnostic owner')
    return result


def surviving(build, earlier, before, retirements):
    """Replay the exact removals while preserving all unrelated stop identities."""
    changes = [u for u in retirements if u['role'] == P.ORDINARY]
    if changes:
        change, = changes
        factories = {r['symbol'] for r in change['changes']['retired'] if r['ordinary_factory']}
        text, replay = B.BANKS.ORDINARY.retire(before, change['removed_exports'], factories=factories, allowed_missing=set())
        require(change['previous'] == earlier['object'] and replay == change['changes']
                and B.BANKS.ORDINARY.restore(text, replay) == before
                and sha256(text.encode('ascii')).hexdigest() == change['projected_sha256'],
                'Different installed demand diagnostics')
    else:
        change, text = earlier, before
    require(build['objects'].count(change['object']) == 1, 'Missing installed diagnostic owner')
    return change, text


def observation(build, fields, output, receipt=None):
    """Reconstruct both installed banks before compiling the next original method."""
    audit, _, proposal, parent = installed_inputs(build)
    earlier, before, _, _ = P.F.ordinary_source(parent)
    change, text = surviving(build, earlier, before, proposal['retirements'])
    words = P.F.ordinary_stop(fields, text)
    status = dict(status='demand_observed')
    method = words and words[1] == 1 and words[4:] == [0, 0]
    factory = words and words[1] == 3 and words[5] == 186 and receipt is not None
    if (method or factory) and not fields['distinct']:
        previous, runtime = P.F.callback_owners(parent, earlier)
        owners = current_banks(build, previous, proposal['retirements'])
        require(owners[P.ORDINARY] == change and runtime['assembler'] == proposal['assembler'],
                'Different installed assembler or diagnostic owner')
        for unit in proposal['retirements']:
            verify_pair(unit, proposal['assembler'])
        if factory:
            demand = B._load('boom-aot-factory-demand')
            stage = demand.prepare(output, receipt, build, owners, runtime, words, text)
            if 'record' in stage:
                status['record'] = stage['record']
                if 'path' in stage['record']:
                    status['status'] = 'record_objects_paired'
            else:
                status['factory_symbols'] = stage
                if 'path' in stage:
                    status['status'] = 'factory_dependencies_paired'
        else:
            demand = B._load('boom-aot-method-demand')
            status = demand.compile_observed(output, build, words, P.F.Sources, owners, runtime, ordinary=text,
                                             receipt=receipt)
    return dict(status, diagnostic=fields, words=words, bank=change['object'],
                previous_feedback=audit['feedback'], **B.FLAGS)
