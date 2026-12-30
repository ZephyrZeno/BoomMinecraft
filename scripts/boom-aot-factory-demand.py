"""Resolve observed noncapturing factories on an installed demand image.

The implementation may have no symbol at all. Derive the method request from
the original handle and keep the actual invokedynamic diagnostic intact until
its implementation, constructors and generated receiver can be linked together.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('installed_factory', Path(__file__).with_name('boom-aot-installed-factory.py'))
Q = module_from_spec(spec)
spec.loader.exec_module(Q)
B, I, P, G, F = Q.B, Q.I, Q.P, Q.D, Q.F
D = B._load('boom-aot-method-demand')
C = I.C
read, write, require = B.read, B.write, B.require


def bind(files, words, diagnostic):
    try:
        plan = G.CAP.site(files, files.classes[words[2]], words[4])
        Q.origins(plan, words, diagnostic)
    except ValueError as error:
        if type(error).__name__ != 'Deferred':
            raise
        return dict(deferred=str(error))
    if plan['captures'] or not (plan['implementation']['reference_kind'] == 6 or G.CAP.boolean_function(plan)):
        return dict(deferred='requires_additional_factory_bindings')
    D.requested_method(words, plan)
    require(G.CAP.domain(plan), 'Unsupported factory contract')
    return plan


def requirements(expansion):
    """Keep proposed class storage and dynamic calls together until cumulative replay."""
    if expansion['closure']['all_imports_resolved'] and not expansion.get('classes'):
        return [], {}
    if not expansion.get('adapters'):
        return None
    dispatch = read(expansion['adapters'])
    implicit = read(dispatch['implicit'])
    if (dispatch['closure'] != expansion['closure'] or dispatch.get('receiver_pruning')
            or dispatch['status'] not in ('dispatch_paired', 'no_dispatch')
            or any(r[key] for r in (dispatch, implicit) for key in B.FLAGS)):
        return None
    states = implicit['required_class_states']
    if states or implicit['required_initializers'] or expansion.get('classes'):
        storage = (expansion.get('classes') or {}).get('storage') or {}
        if (not states or storage.get('deferred') != 'demand_class_storage' or 'path' in storage
                or any(r.get(k) for r in (expansion['classes'], storage) for k in B.FLAGS)):
            return None
        initializers = [s['initializer']['method'] for s in states if s['initializer']]
        if (len({s['class_id'] for s in states}) != len(states)
                or len(set(initializers)) != len(initializers) or sorted(initializers) != implicit['required_initializers']
                or any(s.get('vm_post_initializer') or s['diagnostic'] is not None for s in states)):
            return None
        if not dispatch['deferred_calls']:
            closure = dispatch['closure']
            if closure['diagnostic_imports'] or set(closure['absent_imports']) - G.storage_symbols(states):
                return None
            return states, {}
    labels = G.nested_calls(dispatch, implicit, with_storage=bool(states))
    if not labels:
        return None
    return states, {label: implicit['dynamic']['sites'][label] for label in sorted(labels)}


def nested_sites(expansion):
    result = requirements(expansion)
    return result[1] if result else {}


def confirm_nested(group, observed, batch, ids, *, prefetched=()):
    """Keep the process diagnostic distinct from the implementation's internal calls."""
    result = requirements(batch['expansion'])
    require(result is not None, 'Incomplete factory dependency set')
    states, sites = result
    require({s['initializer']['method'] for s in states if s['initializer']} <= ids,
            'Missing factory class initializer')
    plans = {r['contract']['binding_label']: r['contract'] for r in group['records']}
    require(len(plans) == len(group['records']) == 1 + len(sites) + len(prefetched)
            and set(plans) == {observed, *sites, *prefetched}, 'Different factory dependency set')
    for label, site in sites.items():
        plan = plans[label]
        G.original_calls(label, site, plan)
        require(G.CAP.domain(plan) and {row['caller'] for row in site['positions']} <= ids,
                'Unrelated nested factory caller')
    return set(sites)


def ready(result):
    expansion = result.get('expansion') or {}
    return (result['status'] == 'method_dependencies_paired' and result.get('checkpoint') is not None
            and expansion.get('reason') == 'no_new_methods' and not expansion['boundary']
            and not expansion['factories'] and not expansion['proposal'] and requirements(expansion) is not None)


def extend(files, inventory, build, selected, batch):
    """Replay each new body and keep every real dispatch row and constructor."""
    state = read(batch['checkpoint'])
    identity = C.identity(build, batch['words'], dict(object=batch['bank']), batch['inputs'], batch['inventory'])
    require(ready(batch) and state['key'] == identity and not any(state[k] for k in B.FLAGS),
            'Unrelated implementation checkpoint')
    records = [read(g) for g in state['groups']]
    require(C.inventory_of(records) == state['methods'] == batch['expansion']['methods'],
            'Missing implementation dependency')
    groups = [C.restore(g, files, batch['inputs'], inventory) for g in records]
    methods = [m for result, _ in groups for m in result['original_methods']]
    units = [u for _, machine in groups for u in machine['units']]
    dispatch = read(batch['expansion']['adapters'])
    states, nested = requirements(batch['expansion'])
    if states:
        paired, pending = B._load('boom-aot-demand-initializers').bodies(states, methods, units)
        require(not pending and paired == read(dispatch['implicit'])['required_initializers'],
                'Incomplete factory class initializers')
    if nested or states:
        targets = {m['UID'] for m in methods}
        require(len(targets) == len(methods) == len(units)
                and targets == {u['UID'] for u in units} and all(u['complete_COFF_equal'] for u in units)
                and {f'boom_m{uid}' for uid in targets} >= set(dispatch['closure']['retire'])
                and {n for u in units for n in u['imports'] if n in nested} == set(nested),
                'Different nested factory object coverage')
    else:
        targets = P.ordinary_batch(dispatch, read(dispatch['implicit']), methods, units)
    require(batch['method'] in targets and not any(r['failed_methods'] for r, _ in groups)
            and dispatch['closure'] == batch['expansion']['closure']
            and (dispatch['status'] == 'no_dispatch' or dispatch['selection'] == build['demand_audit']),
            'Incomplete factory target selection')
    return G.candidates(selected, files, methods, units, states, None, dispatch.get('plan', dict(additions={})))


def prepare(folder, receipt, build, owners, runtime, words, text):
    audit, case, previous, _ = I.installed_inputs(build)
    observation = read(receipt)
    ml = previous['assembler']
    owner = owners[P.ORDINARY]
    require(observation['verified'] and observation['process_exit'] == 86 and observation['natural_termination']
            and not observation['timed_out'] and observation['first_diagnostic_row'] == observation['main_source_row'] == words[0]
            and read(observation['actual_build']) == build and runtime['assembler'] == ml
            and case['inventory'] == read(build['translation'])['inventory'], 'Unrelated installed factory stop')
    label = f'boom_batch_call_{words[2]}_{words[4]}_186'
    diagnostic = F.LAMBDA._diagnostics(text, owner, {label: words[2:5]})[label]
    require(diagnostic['DWORDs'] == words, 'Wrong observed factory diagnostic')
    minimum = P.RESERVE + (128 << 20)
    if shutil.disk_usage(folder.parent).free < minimum:
        return dict(deferred='disk_space', required_bytes=minimum)
    inventory = read(case['inventory'])
    files = F.Sources(inventory)
    try:
        raw = files.raw(files.classes[words[2]])
        if raw.symbol(words[4])['InvokeDynamic']['bootstrap']['owner'] == 'java/lang/runtime/ObjectMethods':
            records = B._load('boom-aot-record-image')
            return dict(record=records.prepare(folder, receipt, build, build, case['inventory'], files,
                                               owners, words, text, ml))
        # Resolve the original JDK catalog under the current project root before reading wrapper classes.
        context = G.A.context(build, inventory, files, ml)
        with files.archive_scope():
            plan = bind(files, words, diagnostic)
        if 'deferred' in plan:
            return plan
        selected = context[2]
        with files.archive_scope():
            G.CAP.PROFILE.selected_callers(files, plan, selected)
        uid = plan['implementation_member']['method']
        symbols = {f'boom_m{uid}', f'boom_m{uid}_body'}
        installed = symbols.intersection(selected['selected_function_sha256'])
        require(not installed or installed == symbols, 'Partially installed factory implementation')
        folder.mkdir()
        batch = None
        if not installed:
            result = D.compile_methods(folder / 'implementation', build, words, F.Sources, owners, runtime, factory=plan)
            request = dict(result, observation=receipt, words=words, bank=owner['object'])
            batch = write(folder / 'methods.json', request)
            if not ready(request):
                return dict(deferred='incomplete_factory_dependencies', methods=batch)
            selected = extend(files, inventory, build, selected, request)
        with files.archive_scope():
            source = Q.source(files, selected, words, diagnostic)
            if 'deferred' in source:
                return source
            sites = nested_sites(request['expansion']) if batch else {}
            extra = []
            if sites:
                extra, pending = G.classify(files, selected, set(sites), sites)
                if pending:
                    return dict(deferred='unsupported_nested_factory', pending=pending, methods=batch)
            group, ahead = Q.emit_group(folder, files, context, selected, ml, source, words, owner, text,
                                        installed=context[2], extra=extra, nested=sites)
            if sites:
                state = read(request['checkpoint'])
                ids = {u['UID'] for ref in state['groups'] for u in read(ref)['units']}
                confirm_nested(group, label, request, ids, prefetched=ahead)
    finally:
        files.close()
    return write(folder / 'verification.json', dict(verified=True, observation=receipt, assembler=ml,
                 previous_feedback=audit['feedback'], previous_guards=build['guard_plan'], previous_image=build['EXE'],
                 inventory=case['inventory'], diagnostic=diagnostic, group=group, method_batch=batch,
                 **(dict(prefetched_factories=ahead) if ahead else {}),
                 failure_roots_registered=False, runtime_metadata_installed=False, **B.FLAGS))
