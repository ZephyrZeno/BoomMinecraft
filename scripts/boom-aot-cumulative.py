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
    plan, = [row['contract'] for row in latest['group']['records']]
    words = diagnostic['DWORDs']
    _, uid = D.requested_method(words, plan)
    labels = [diagnostic['canonical_symbol']]
    require(surviving['object'] == diagnostic['actual_owner']['object'] and 'demand_audit' in build,
            'Different physical owner of the observed factory')
    if latest['method_batch']:
        batch = read(latest['method_batch'])
        expansion = batch['expansion']
        dispatch = read(expansion['adapters'])
        require(B._load('boom-aot-factory-demand').ready(batch)
                and batch['observation'] == latest['observation'] and batch['words'] == words
                and batch['method'] == uid and batch['bank'] == surviving['object']
                and batch['inputs'] == base['inputs'] and batch['inventory'] == base['inventory']
                and dispatch['closure'] == expansion['closure'] and not dispatch['deferred_calls']
                and (dispatch['status'] == 'no_dispatch' or dispatch['status'] == 'dispatch_paired'
                     and not dispatch['receiver_pruning'] and dispatch['selection'] == build['demand_audit']),
                'Unrelated implementation batch')
        state = checkpoint(batch, build, expansion['methods'])
        require(uid in {unit['UID'] for group in state['groups'] for unit in read(group)['units']},
                'Missing factory implementation')
        states.append(state)
        labels.extend(dispatch['closure']['retire'])
        additions = dispatch_union(additions, dispatch.get('plan', {}).get('additions', {}))
    return dict(removed_exports=labels), additions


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
        require(latest['closure']['all_imports_resolved'] and latest['closure']['retire'] == [label]
                and latest['coff']['verified'] and latest['retirement']['removed_exports'] == [label],
                'Unrelated factory symbol projection')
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
    audit, base, proposal, anchor = I.installed_inputs(demand)
    original = read(proposal['factory'])
    require(anchor['translation'] == demand['translation'] == build['translation']
            and read(build['translation'])['inventory'] == latest['inventory'] == base['inventory']
            and base['inputs'][1] == latest['assembler'] == proposal['assembler']
            and all(c['inputs'] == base['inputs'] for c, _ in added)
            and original['verified'] and original['closure']['all_imports_resolved'],
            'Different original inputs or translation')
    extra = [] if direct else [latest['retirement'], latest['frames']['unit']]
    for unit in [*latest['group']['units'], *extra]:
        I.verify_pair(unit, latest['assembler'])
    owner, text, _, _ = F.ordinary_source(anchor)
    owners, runtime = F.callback_owners(anchor, owner)
    require(owner['object'] == base['bank'] and runtime['assembler'] == latest['assembler'],
            'Mismatched original diagnostic owner')
    surviving, text = I.surviving(demand, owner, text, proposal['retirements'])
    states = [checkpoint(base, anchor, proposal['original_methods'])]
    removed = [proposal['retirements']]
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
    require(label not in observed and len(latest['group']['records']) == 1
            and latest['group']['records'][0]['contract']['binding_label'] == label, 'Repeated or foreign factory')
    observed[label] = words
    replay = dict(groups=[original['group'], latest['group']], observed=observed)
    combined = dict(groups=[r for s in states for r in s['groups']], methods=sum(s['methods'] for s in states),
                    key=states[0]['key'], **B.FLAGS)
    require(C.inventory_of([read(g) for g in combined['groups']]) == combined['methods'],
            'Partial cumulative checkpoint')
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


def prepare(folder, receipt, symbols):
    # Reserve enough space for the small method and factory outputs. Streamed directories
    # and the final linker each check their own scratch budgets before materialization.
    minimum = P.RESERVE + (128 << 20)
    if shutil.disk_usage(folder.parent).free < minimum:
        return dict(deferred='disk_space', required_bytes=minimum)
    spec = inputs(receipt, symbols)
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
    spec = inputs(history['observation'], history['factory_symbols'])
    first, expansion = spec['base'], case['expansion']
    proposal = read(expansion['proposal'])
    factories = read(expansion['factories'])
    require(spec['history'] == history and read(case['checkpoint']) == spec['combined']
            and all(case[k] == first[k] for k in ('observation', 'words', 'bank', 'inputs', 'inventory', 'method'))
            and proposal['verified'] and proposal['original_methods'] == spec['combined']['methods'] == expansion['methods']
            and proposal['factory'] == expansion['factories'] and factories['dispatch'] == expansion['adapters']
            and read(expansion['adapters'])['plan']['additions'] == spec['dispatch']
            and P.observed_factories(factories) == spec['replay']['observed']
            and retired(proposal['retirements']) == factories['closure']['retire'] == spec['removed']
            and factories['group']['records'] == [r for group in spec['replay']['groups'] for r in group['records']]
            and factories['group']['capacities'] == spec['capacity'], 'Different cumulative batch')
    return read(first['observation'])['actual_build']
