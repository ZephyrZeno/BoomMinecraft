"""Replay all observed method and factory batches from one verified image.

A later factory can add a class to a generation that already replaced the type,
dispatch and member tables. Use the recorded compiler products, regenerate the
combined tables, and retain each previously assigned ID. The latest observation
and the physical image used as link input have distinct identities.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('cumulative_ordinary', Path(__file__).with_name('boom-aot-ordinary-image.py'))
O = module_from_spec(spec)
spec.loader.exec_module(O)
I, P, B = O.I, O.P, O.B
C, F = I.C, P.F
D = B._load('boom-aot-method-demand')
G = B._load('boom-aot-demand-factories')
read, require, checked, write = I.read, I.require, I.checked, I.write


def checkpoint(case, build, size):
    state = read(case['checkpoint'])
    key = C.identity(build, case['words'], dict(object=case['bank']), case['inputs'], case['inventory'])
    require(state['key'] == key and state['methods'] == size and not any(state[k] for k in B.FLAGS),
            'Different installed checkpoint')
    return state


def dispatch_union(prior, added):
    result = prior.copy()
    for k, rows in added.items():
        original = prior.get(k, {})
        require(original.keys().isdisjoint(rows), 'Overlapping installed dispatch positions')
        result[k] = {**original, **rows}
    return result


def retired(*batches):
    rows = [label for units in batches for unit in units for label in unit['removed_exports']]
    require(len(rows) == len(set(rows)), 'Repeated physical diagnostic')
    return sorted(rows)


def target_increment(latest, base, build, surviving, states, additions):
    """Include the method closure of a static handle that had no installed target."""
    diagnostic = latest['diagnostic']
    observed = diagnostic['canonical_symbol']
    plans = [row['contract'] for row in latest['group']['records']]
    plan, = [p for p in plans if p['binding_label'] == observed]
    ahead = latest.get('prefetched_factories', {})
    require(latest['method_batch'] or len(plans) == 1 + len(ahead), 'Unexpected nested factory without methods')
    words = diagnostic['DWORDs']
    _, uid = D.requested_method(words, plan)
    labels = [observed, *ahead]
    require(surviving['object'] == diagnostic['actual_owner']['object'] and 'demand_audit' in build,
            'Different physical owner of the observed factory')
    if latest['method_batch']:
        batch = read(latest['method_batch'])
        expansion = batch['expansion']
        dispatch = read(expansion['adapters'])
        demand = B._load('boom-aot-factory-demand')
        require(demand.ready(batch)
                and batch['observation'] == latest['observation'] and batch['words'] == words
                and batch['method'] == uid and batch['bank'] == surviving['object']
                and batch['inputs'] == base['inputs'] and batch['inventory'] == base['inventory']
                and dispatch['closure'] == expansion['closure']
                and (not dispatch['deferred_calls'] or demand.nested_sites(expansion))
                and (dispatch['status'] == 'no_dispatch' or dispatch['status'] == 'dispatch_paired'
                     and not dispatch['receiver_pruning'] and dispatch['selection'] == build['demand_audit']),
                'Unrelated implementation batch')
        state = checkpoint(batch, build, expansion['methods'])
        ids = {unit['UID'] for group in state['groups'] for unit in read(group)['units']}
        require(uid in ids, 'Missing factory implementation')
        demand.confirm_nested(latest['group'], observed, batch, ids, prefetched=ahead)
        states.append(state)
        labels.extend(dispatch['closure']['retire'])
        classes, _ = demand.requirements(expansion)
        labels.extend(f"boom_batch_initialize_{s['class_id']}" for s in classes)
        additions = dispatch_union(additions, dispatch.get('plan', {}).get('additions', {}))
    return dict(removed_exports=labels), additions


def replay_base(demand):
    """Reconstruct the linked bank and retain any adapters added since directory generation."""
    origin = C.method_origin(demand)
    audit, base, proposal, anchor = I.installed_inputs(origin)
    original = read(proposal['factory'])
    owner, text, _, _ = F.ordinary_source(anchor)
    owners, runtime = F.callback_owners(anchor, owner)
    require(owner['object'] == base['bank'] and runtime['assembler'] == proposal['assembler']
            and original['verified'] and original['closure']['all_imports_resolved']
            and anchor['translation'] == demand['translation'] and base['inputs'][1] == proposal['assembler'],
            'Mismatched original diagnostic owner')
    surviving, text = I.surviving(origin, owner, text, proposal['retirements'])
    removed = [proposal['retirements']]
    records = list(original.get('record_adapters', []))
    changes = []
    current = demand
    while 'record_audit' in current:
        ref = read(current['record_audit'])['record']
        changes.append((current, ref))
        current = read(current['previous_build'])
    for image, ref in reversed(changes):
        step = read(ref)
        require(step['assembler'] == runtime['assembler'] and step['inventory'] == base['inventory']
                and image['objects'].count(step['unit']['object']) == 1, 'Detached installed Record')
        for unit in [step['unit'], step['retirement']]:
            I.verify_pair(unit, step['assembler'])
        records.append(ref)
        removed.append([step['retirement']])
        surviving, text = I.surviving(image, surviving, text, removed[-1])
    return audit, base, proposal, anchor, original, owners, surviving, text, removed, records


def merge_checkpoints(states):
    combined = dict(groups=[r for s in states for r in s['groups']], methods=sum(s['methods'] for s in states),
                    key=states[0]['key'], **B.FLAGS)
    require(C.inventory_of([read(g) for g in combined['groups']]) == combined['methods'],
            'Partial cumulative checkpoint')
    return combined


def class_batch(expansion):
    """Only repeat a complete method request whose remaining storage needs are known."""
    storage = (expansion.get('classes') or {}).get('storage') or {}
    if storage.get('deferred') != 'demand_class_storage' or expansion.get('reason') != 'no_new_methods':
        return False
    dispatch = read(expansion['adapters'])
    work = read(dispatch['implicit'])
    states = work['required_class_states']
    if not states or expansion['boundary'] or dispatch['deferred_calls'] or dispatch.get('receiver_pruning'):
        return False
    storage_names = G.storage_symbols(states)
    closure = dispatch['closure']
    return (not closure['diagnostic_imports'] and set(closure['absent_imports']) <= storage_names
            and dispatch['status'] in ('dispatch_paired', 'no_dispatch') and closure == expansion['closure'])


def nested_group(expansion, prior, ids):
    """Check the new caller positions and preserve every existing type, method and field ID."""
    addition = read(expansion['nested_factories'])
    dispatch = read(expansion['adapters'])
    evidence = read(dispatch['implicit'])
    labels = G.nested_calls(dispatch, evidence)
    group = addition['group']
    records = group['records']
    require(expansion['reason'] == 'no_new_methods' and not expansion['boundary']
            and not expansion.get('classes') and not expansion.get('factories') and not expansion.get('proposal')
            and expansion['closure'] == dispatch['closure'] and addition['dispatch'] == expansion['adapters']
            and not any(addition[k] for k in B.FLAGS) and not any(dispatch[k] for k in B.FLAGS)
            and labels and len(records) == len(labels) and group['mirror_index'] == prior['mirror_index']
            and {r['contract']['binding_label'] for r in records} == labels
            and labels.isdisjoint(r['contract']['binding_label'] for r in prior['records']),
            'Different nested factory coverage')
    for record in records:
        plan = record['contract']
        label = plan['binding_label']
        site = evidence['dynamic']['sites'][label]
        G.original_calls(label, site, plan)
        require({p['caller'] for p in site['positions']} <= ids, 'Unrelated nested factory caller')
    check_appended(prior, group)
    return group


def check_appended(prior, group):
    capacity = prior['capacities'].copy()
    for record in group['records']:
        plan = record['contract']
        fields = record['layout']['fields']
        require(G.CAP.domain(plan) and record['type_id'] == record['class_id'] == capacity['type_capacity']
                and [m['id'] for m in record['methods']] == [capacity['method_capacity'] + i for i in range(3)]
                and [f['id'] for f in fields] == [capacity['field_capacity'] + i for i in range(len(plan['captures']))]
                and checked(record['class_file']).read_bytes() == G.CAP.PROFILE.generated_class(plan),
                'Different nested factory declaration or ID')
        capacity['type_capacity'] += 1
        capacity['method_capacity'] += 3
        capacity['field_capacity'] += len(fields)
    require(group['capacities'] == capacity, 'Different nested factory capacities')


def method_inputs(receipt, symbols):
    observation, latest = read(receipt), read(symbols)
    build = read(observation['actual_build'])
    audit, base, proposal, anchor, original, owners, surviving, text, removed, records = replay_base(build)
    words, expansion = latest['words'], latest['expansion']
    nested = 'nested_factories' in expansion
    require(observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and observation['process_exit'] == 86 and observation['Main_stages'] == [1, 1, 0]
            and observation['first_diagnostic_row'] == observation['main_source_row'] == words[0]
            and latest['observation'] == receipt and latest['status'] == 'method_dependencies_paired'
            and latest['previous_feedback'] == C.previous_feedback(build) and not any(latest[k] for k in B.FLAGS)
            and latest['inputs'] == base['inputs'] and latest['inventory'] == base['inventory']
            and latest['inventory'] == read(build['translation'])['inventory']
            and latest['bank'] == surviving['object'] and latest['method'] == D.requested_method(words)[1]
            and F.ordinary_stop(dict(main=words[0]), text) == words and (nested or class_batch(expansion)),
            'Unrelated method batch')
    dispatch = read(expansion['adapters'])
    active = C.method_origin(build)
    require(dispatch['status'] == 'no_dispatch' or dispatch['selection'] == active['demand_audit']
            and dispatch['namespace'] == base['demand_roots'], 'Different original dispatch generation')
    extra = read(dispatch['implicit'])
    states = [checkpoint(base, anchor, proposal['original_methods']), checkpoint(latest, build, expansion['methods'])]
    ids = {u['UID'] for ref in states[1]['groups'] for u in read(ref)['units']}
    require(latest['method'] in ids and set(extra['required_initializers']) <= ids,
            'Missing observed method or original initializer')
    thunks = [f"boom_batch_initialize_{s['class_id']}" for s in extra['required_class_states']]
    labels = dispatch['closure']['retire']
    require(f"boom_m{latest['method']}" in labels and set(labels) <= {f'boom_m{i}' for i in ids},
            'Invalid method replacements')
    removed.append([dict(removed_exports=labels + thunks)])
    additions = dispatch_union(read(original['dispatch'])['plan']['additions'],
                               dispatch.get('plan', {}).get('additions', {}))
    groups = [original['group']]
    if nested:
        groups.append(nested_group(expansion, groups[0], ids))
    replay = dict(groups=groups, observed=P.observed_factories(original), record_adapters=records,
                  prefetched=original.get('prefetched_factories', {}))
    history = dict(observation=receipt, method_batch=symbols, previous=audit['feedback'],
                   checkpoints=[base['checkpoint'], latest['checkpoint']])
    return dict(base=base, anchor=anchor, banks={unit['object']['path']: k for k, unit in owners.items()},
                dispatch=additions, replay=replay, combined=merge_checkpoints(states), history=history,
                removed=retired(*removed), capacity=groups[-1]['capacities'])


def installed_labels(latest):
    """The installed batch may add only the observed call and proven lookahead sites."""
    diagnostic = latest['diagnostic']
    label = diagnostic['canonical_symbol']
    rows = P.factory_diagnostics(dict(group=latest['group'], observed_factories={label: diagnostic['DWORDs']},
                                      prefetched_factories=latest.get('prefetched_factories', {})))
    labels = sorted(r['contract']['binding_label'] for r in latest['group']['records'])
    require(latest['closure']['all_imports_resolved'] and latest['coff']['verified']
            and latest['closure']['retire'] == latest['retirement']['removed_exports'] == labels == sorted(rows),
            'Unrelated factory symbol projection')
    return labels


def inputs(receipt, symbols):
    actual = read(receipt)
    build = read(actual['actual_build'])
    latest = read(symbols)
    diagnostic = latest['diagnostic']
    direct = 'method_batch' in latest
    words = diagnostic['DWORDs']
    label = diagnostic['canonical_symbol']
    require(actual['verified'] and actual['natural_termination'] and actual['process_exit'] == 86
            and not actual['timed_out'] and actual['first_diagnostic_row'] == actual['main_source_row'] == words[0]
            and actual['Main_stages'] == [1, 1, 0] and build['verified'] and build['linked']
            and build['development_only'] and not build['full_game_ready'] and build['inputs_before_after_equal']
            and latest['verified'] and not latest['failure_roots_registered'] and not latest['runtime_metadata_installed']
            and not any(latest[k] for k in B.FLAGS) and latest['previous_image'] == build['EXE']
            and latest['previous_guards'] == build['guard_plan'] and latest['observation'] == receipt,
            'Unrelated latest factory or process observation')
    if direct:
        require('demand_audit' in build and 'ordinary_audit' not in build and 'retirement' not in latest,
                'Unrelated direct factory')
    else:
        require('ordinary_audit' in build and 'demand_audit' not in build, 'Missing ordinary factory input')
        installed_labels(latest)
    added = []
    if 'ordinary_audit' in build:
        audit = read(build['ordinary_audit'])
        case = read(audit['feedback'])
        demand, batch, _, _ = O.records(build['previous_build'], case)
        require(audit['verified'] and audit['feedback'] == latest['previous_feedback']
                and audit['guards'] == build['guard_plan'] and audit['parent'] == build['previous_build']
                and case['inventory'] == latest['inventory'], 'Unrelated ordinary image')
        added.append((case, batch))
    else:
        demand = build
        require(read(build['demand_audit'])['feedback'] == latest['previous_feedback'],
                'Different installed demand feedback')
    audit, base, proposal, anchor, original, owners, surviving, text, removed, records = replay_base(demand)
    require(anchor['translation'] == demand['translation'] == build['translation']
            and read(build['translation'])['inventory'] == latest['inventory'] == base['inventory']
            and base['inputs'][1] == latest['assembler'] == proposal['assembler']
            and all(c['inputs'] == base['inputs'] for c, _ in added)
            and original['verified'] and original['closure']['all_imports_resolved'],
            'Different original inputs or translation')
    extra = [] if direct else [latest['retirement'], latest['frames']['unit']]
    for unit in [*latest['group']['units'], *extra]:
        I.verify_pair(unit, latest['assembler'])
    states = [checkpoint(base, anchor, proposal['original_methods'])]
    additions = read(original['dispatch'])['plan']['additions']
    for case, batch in added:
        surviving, text = I.surviving(build, surviving, text, batch['retirements'])
        states.append(checkpoint(case, demand, len(batch['original_methods'])))
        removed.append(batch['retirements'])
        additions = dispatch_union(additions, read(batch['dispatch'])['plan']['additions'])
    if direct:
        change, additions = target_increment(latest, base, build, surviving, states, additions)
    else:
        change = latest['retirement']
        require(surviving['object'] == change['previous'], 'Different factory retirement')
    require(F.LAMBDA._diagnostics(text, surviving, {label: words[2:5]})[label] == diagnostic,
            'Factory no longer belongs to the surviving image')
    observed = dict(P.observed_factories(original))
    ahead = latest.get('prefetched_factories', {})
    retained = original.get('prefetched_factories', {})
    if ahead:
        require(ahead.keys().isdisjoint(retained), 'Repeated factory lookahead')
        source = dict(group=latest['group'], observed_factories={label: words}, prefetched_factories=ahead)
        rows = P.factory_diagnostics(source)
        expected = {name: rows[name][2:5] for name in ahead}
        actual = F.LAMBDA._diagnostics(text, surviving, expected)
        require(all(actual[name]['DWORDs'] == rows[name] for name in ahead), 'Changed prefetched diagnostic')
    labels = [r['contract']['binding_label'] for r in latest['group']['records']]
    require(label in labels and len(labels) == len(set(labels))
            and set(labels).isdisjoint(r['contract']['binding_label'] for r in original['group']['records'])
            and label not in observed, 'Repeated or foreign factory')
    if len(labels) > 1:
        check_appended(original['group'], latest['group'])
    observed[label] = words
    replay = dict(groups=[original['group'], latest['group']], observed=observed, record_adapters=records,
                  prefetched={**retained, **ahead})
    combined = merge_checkpoints(states)
    history = dict(observation=receipt, factory_symbols=symbols, previous=audit['feedback'],
                   checkpoints=[base['checkpoint'], *[c['checkpoint'] for c, _ in added]])
    if direct and latest['method_batch']:
        history['checkpoints'].append(read(latest['method_batch'])['checkpoint'])
    return dict(base=base, anchor=anchor, banks={unit['object']['path']: k for k, unit in owners.items()},
                dispatch=additions, replay=replay, combined=combined, history=history,
                removed=retired(*removed, [change]), capacity=latest['group']['capacities'])


def project(folder, spec, files, inventory):
    base, build, banks = spec['base'], spec['anchor'], spec['banks']
    ml = base['inputs'][1]
    groups = [C.restore(read(g), files, base['inputs'], inventory) for g in spec['combined']['groups']]
    methods = [m for result, _ in groups for m in result['original_methods']]
    units = [u for _, group in groups for u in group['units']]
    require(not any(r['failed_methods'] for r, _ in groups) and len(methods) == len(units) == spec['combined']['methods'],
            'Incomplete cumulative method replay')
    context = G.A.context(build, inventory, files, ml)
    lookup = D.ProviderIndex(build, banks)
    known, stubs = D.providers(build, banks, units, lookup)
    pairs = dict(B.ASM.classify(units, known, stubs), units=units)
    implicit = B._load('boom-aot-demand-implicit')
    extra = implicit.discover(F.LAMBDA, files, context[2], groups, pairs['available_imports'])
    path = folder / 'dispatch'
    path.mkdir()
    dispatch = G.A.prepare(path, build, files, context, methods, pairs, banks, ml, lookup,
                           extra['dynamic']['sites'])
    require(dispatch['status'] == 'dispatch_paired' and not dispatch['receiver_pruning']
            and dispatch['plan']['additions'] == spec['dispatch'], 'Changed installed dispatch bindings')
    dispatch['implicit'] = write(path / 'implicit.json', extra)
    adapters = write(path / 'verification.json', dispatch)
    storage = B._load('boom-aot-demand-storage').prepare(folder / 'storage', build, banks, files, context,
                                                          adapters, ml, lookup=lookup)
    if not storage or 'path' not in storage:
        return storage or dict(deferred='no_class_storage')
    initializers = B._load('boom-aot-demand-initializers').prepare(
        folder / 'initializers', storage, build, banks, files, ml, methods, units, lookup=lookup)
    if 'path' not in initializers:
        return initializers
    factories = G.prepare(folder / 'factories', build, banks, files, context, methods, units,
                          adapters, initializers, ml, lookup=lookup, replay=spec['replay'])
    lookup.verify()
    if 'path' not in factories:
        return factories
    group = read(factories)
    require(group['closure']['all_imports_resolved'] and group['closure']['retire'] == spec['removed']
            and group['group']['capacities'] == spec['capacity'], 'Incomplete cumulative factory closure')
    proposal = P.prepare(folder / 'proposal', build, banks, files, methods, units, factories, ml)
    if 'path' not in proposal:
        return proposal
    return dict(methods=len(methods), adapters=adapters, factories=factories, proposal=proposal, **B.FLAGS)


def prepare(folder, receipt, symbols, *, methods=False):
    # Reserve enough space for the small method and factory outputs. Streamed directories
    # and the final linker each check their own scratch budgets before materialization.
    minimum = P.RESERVE + (128 << 20)
    if shutil.disk_usage(folder.parent).free < minimum:
        return dict(deferred='disk_space', required_bytes=minimum)
    spec = method_inputs(receipt, symbols) if methods else inputs(receipt, symbols)
    base = spec['base']
    inventory = read(base['inventory'])
    folder.mkdir()
    files = F.Sources(inventory)
    try:
        expansion = project(folder, spec, files, inventory)
    finally:
        files.close()
    if 'proposal' not in expansion:
        return expansion
    checkpoint_ref = write(folder / 'checkpoint.json', spec['combined'])
    result = dict(status='method_dependencies_paired', checkpoint=checkpoint_ref, cumulative=spec['history'],
                  expansion=expansion, **{k: base[k] for k in ('words', 'bank', 'inputs', 'inventory', 'method')},
                  **B.FLAGS)
    return write(folder / 'case.json', dict(result, observation=base['observation']))


def verify(case):
    """Bind the new image to the latest stop as well as to the original link inputs."""
    history = case['cumulative']
    spec = (method_inputs(history['observation'], history['method_batch']) if 'method_batch' in history
            else inputs(history['observation'], history['factory_symbols']))
    first, expansion = spec['base'], case['expansion']
    proposal = read(expansion['proposal'])
    factories = read(expansion['factories'])
    require(spec['history'] == history and read(case['checkpoint']) == spec['combined']
            and all(case[k] == first[k] for k in ('observation', 'words', 'bank', 'inputs', 'inventory', 'method'))
            and proposal['verified'] and proposal['original_methods'] == spec['combined']['methods'] == expansion['methods']
            and proposal['factory'] == expansion['factories'] and factories['dispatch'] == expansion['adapters']
            and read(expansion['adapters'])['plan']['additions'] == spec['dispatch']
            and P.observed_factories(factories) == spec['replay']['observed']
            and factories.get('prefetched_factories', {}) == spec['replay']['prefetched']
            and factories.get('record_adapters', []) == spec['replay']['record_adapters']
            and retired(proposal['retirements']) == factories['closure']['retire'] == spec['removed']
            and factories['group']['records'] == [r for group in spec['replay']['groups'] for r in group['records']]
            and factories['group']['capacities'] == spec['capacity'], 'Different cumulative batch')
    return read(first['observation'])['actual_build']
