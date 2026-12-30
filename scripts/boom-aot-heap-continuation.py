"""Carry a proven expanded MASM heap into a cumulative link without running a smaller EXE first."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('heap_retry', Path(__file__).with_name('boom-aot-heap-retry.py'))
H = module_from_spec(spec)
spec.loader.exec_module(H)
B, read, checked, require, write = H.B, H.read, H.checked, H.require, H.write
# These units depend on the generated runtime, the entry or guard projections.
REBUILD = ('process_entry', 'array_table', 'access_table', 'windows_seed')


def demand_owner(build, history):
    """Recover the expanded heap owner after an ordinary batch and its next factory stop."""
    if 'ordinary_audit' not in build:
        return build, []
    require('demand_audit' not in build and 'factory_symbols' in history and 'method_batch' not in history,
            'Ambiguous ordinary heap history')
    parent = build['previous_build']
    step = read(build['ordinary_audit'])
    latest = read(history['factory_symbols'])
    case = read(step['feedback'])
    owner, _, _, directories = B._load('boom-aot-ordinary-image').records(parent, case)
    require(step['verified'] and step['parent'] == parent
            and step['guards'] == directories['guards'] == build['guard_plan']
            and step['ordinary_directories'] == case['ordinary_directories']
            and step['feedback'] == latest['previous_feedback'] and latest['verified']
            and latest['observation'] == history['observation']
            and latest['previous_image'] == build['EXE'] and latest['previous_guards'] == build['guard_plan']
            and all(build[k] == owner[k] for k in ('runtime', 'heap_budget', 'linker', 'libraries',
                                                   'main_owner', 'server_argument', 'translation')),
            'Unrelated ordinary heap owner or factory stop')
    return owner, [parent, build['ordinary_audit'], step['feedback'], step['ordinary_directories'],
                   history['factory_symbols']]


def predecessor(parent, history):
    """Bind the previous expanded launch and the original exhaustion to this exact base."""
    observation = read(history['observation'])
    candidate = observation['actual_build']
    build = read(candidate)
    if build['heap_budget'] != H.EXPANDED:
        return None
    owner, via = demand_owner(build, history)
    if 'demand_audit' not in owner:
        return None
    audit = read(owner['demand_audit'])
    keys = audit.keys() & {'heap_retry', 'heap_continuation'}
    require(len(keys) == 1 and owner['previous_build'] == audit['parent'] == parent
            and audit['feedback'] == history['previous'] and build['verified'] and build['linked']
            and build['inputs_before_after_equal'] and build['development_only'] and not build['full_game_ready']
            and build['server_argument'] == 'nogui', 'Unrelated expanded predecessor')
    profile_ref = audit[keys.pop()]
    profile = read(profile_ref)
    hit = profile['evidence']
    initial = read(hit['candidate'])
    require(profile['verified'] and profile['budget'] == H.EXPANDED and not profile['full_game_ready']
            and profile['runtime'] == profile['linked']['object']['dll'] == build['runtime']
            and initial['previous_build'] == parent and H.evidence(hit['candidate'], hit['execution']) == hit,
            'Different original exhaustion or expanded runtime')
    run, pe = read(observation['execution']), read(observation['actual_PE'])
    require(observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and not observation['full_game_ready'] and run['verified'] and pe['verified'] and pe['complete_named_relocation_closure']
            and run['actual_build'] == pe['actual_build'] == candidate and run['actual_PE'] == observation['actual_PE']
            and run['EXE'] == pe['EXE'] == build['EXE'] and pe['heap']['budget'] == H.EXPANDED
            and run['Native_executed'] and run['input_artifacts_verified_before_and_after']
            and not run['account_or_token_files_read'] and not run['full_game_ready'] and not run['entry_progress_error']
            and run['natural_termination'] and not run['timed_out'] and observation['process_exit'] == run['process_exit'] == 86
            and observation['Main_stages'] == run['entry_progress']['Main_stages'] == [1, 1, 0],
            'Missing completed expanded launch')
    report, = [ref for ref in run['reports'] if Path(ref['path']).name == 'entry-heap.bin']
    counters = H.PROFILE.decode(checked(report).read_bytes(), H.EXPANDED)
    require(counters['Main'] == observation['Main_stages'] and counters['exit_before_reports'] == 86
            and counters['diagnostic'] == observation['first_diagnostic_row'] == observation['main_source_row']
            and counters['diagnostic'] and not counters['native_error'] and not counters['directory_report_status'],
            'Different expanded heap stop')
    refs = [history['previous'], history['observation'], observation['actual_PE'], observation['execution'], candidate, build['EXE'],
            *via, owner['demand_audit'], profile_ref, hit['candidate'], hit['execution'], hit['pe'], hit['report'], report]
    return profile_ref, profile, refs


def collapse(original, heap):
    """Follow each projected replacement back to the actual object in the retained link."""
    items = {u['object']['path']: u for u in original}
    require(len(items) == len(original), 'Repeated source projection')
    for unit in heap:
        source, obj = unit['previous'], unit['object']
        prior = items.pop(source['path'], None)
        if prior:
            require(prior['object'] == source and prior['complete_COFF_equal']
                    and prior['previous'], 'Changed intermediate heap owner')
            unit = dict(unit, previous=prior['previous'])
        require(obj['path'] not in items, 'Repeated heap replacement')
        items[obj['path']] = unit
    return list(items.values())


def project(ctx, parent, feedback, constants, physical, owners, prior, folder, *, saved=None):
    """Use the current unlinked object list. Recheck both builds of every retained unit and DLL."""
    image = B._load('boom-aot-demand-image')
    profile_ref, profile, refs = prior
    base = ctx.build
    layout = dict(guard_plan=constants['guards'], objects=physical['objects'],
                  linker=base['linker'], runtime=base['runtime'])
    entry = read(base['closure'])['entry_object']
    require(base['heap_budget'] == H.INITIAL and read(parent) == base
            and read(layout['guard_plan'])['objects'] == layout['objects'], 'Changed input heap or directories')
    ml, objects, libs, old, sources, recipe = H.projected_origins(
        base, layout, dict(feedback=feedback), entry, folder, create=saved is None)
    require(ml == profile['assembler'] == ctx.assembler and old.keys() == profile['units'].keys()
            and (saved is None or saved['units'].keys() == old.keys()), 'Changed heap tools or roles')
    units = {}
    for role in (*H.DLL_ROLES, *H.EXE_ROLES):
        if role not in REBUILD:
            unit = profile['units'][role]
        elif saved is not None:
            unit = saved['units'][role]
        else:
            unit = H.component(folder, ml, role, old[role], sources[role])
        require(unit['role'] == role, 'Wrong heap component')
        refs.extend(H.verify_unit(unit, ml, old[role], sources[role]))
        units[role] = unit
    refs.extend(H.verify_runtime(layout, recipe, objects, libs, units, profile['linked']))
    guards, updated, replacements = H.plan(image, layout, dict(symbol_owners=owners), units)
    changes = collapse(physical['protected_units'], replacements['protected_units'])
    combined = image.RL.physical_plan(base, guards, changes)
    proof = dict(verified=True, inherited_from=profile_ref, evidence=profile['evidence'], units=units,
                 linked=profile['linked'], runtime=profile['runtime'], budget=H.EXPANDED, assembler=ml,
                 full_game_ready=False)
    require(saved is None or proof == saved, 'Changed inherited heap proof')
    return guards, combined, updated, proof, refs


def prepare(ctx, parent, feedback, constants, physical, owners, folder):
    prior = predecessor(parent, ctx.feedback['cumulative'])
    if not prior:
        return None
    folder.mkdir()
    guards, combined, updated, proof, refs = project(ctx, parent, feedback, constants, physical, owners, prior, folder)
    record = write(folder / 'profile.json', proof)
    guard_ref = write(folder / 'guards.json', guards)
    print('carried expanded heap', proof['budget'], 'rebuilt', len(REBUILD), flush=True)
    return dict(guards=guards, physical=combined, owners=updated, guard_ref=guard_ref, profile=record,
                refs=[*refs, record, constants['guards']], runtime=proof['runtime'], budget=proof['budget'])


def validate(result, audit, guards, closure, case, constants):
    """Reconstruct the entire current plan and compare the final LINK inputs before execution."""
    image = B._load('boom-aot-demand-image')
    parent = result['previous_build']
    prior = predecessor(parent, case['cumulative'])
    record = audit['heap_continuation']
    saved = read(record)
    require(prior and result['heap_budget'] == saved['budget'] == H.EXPANDED and result['runtime'] == saved['runtime']
            and B._load('boom-aot-cumulative').verify(case) == parent, 'Unrelated heap continuation')
    ctx = image.X.Context(case)
    initial, physical, owners = image.compose(ctx, read(case['demand_runtime']), constants)
    require(initial == read(constants['guards']), 'Changed original cumulative guards')
    expected, combined, updated, _, refs = project(ctx, parent, audit['feedback'], constants, physical, owners,
                                                  prior, checked(record).parent, saved=saved)
    require(guards == expected and audit['symbol_owners'] == updated, 'Changed carried heap guards or owners')
    origin = image.HEAP.validate(ctx.build)[0]
    link = image.RL.L.LINK
    original = dict(origin, export_count=read(ctx.build['closure'])['export_count'])
    exe = checked(result['EXE'])
    response, report = link.prepare(original, combined, result['libraries'], exe, checked=checked, required_owners=updated)
    expected_map = link._map_output(result)
    require(report == closure and (response.rpartition('/MAP:')[0] + '/MAP:"' + expected_map + '"\n').encode('utf8')
            == checked(result['link_response']).read_bytes(), 'Different carried heap link or input order')
    return [*refs, record, constants['guards'], result['link_response']]
