"""Project original Record bootstrap operations onto the installed assembly image.

The Java callers, guarded entries and class directories already exist. Replace
only the old call diagnostics and add one paired assembly unit for the Record.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('record_image', Path(__file__).with_name('boom-aot-demand-image.py'))
I = module_from_spec(spec)
spec.loader.exec_module(I)
B, P, F, RL = I.B, I.P, I.P.F, I.RL
R = B._load('original-entry-record-batch')
A = B._load('boom-aot-demand-adapters')
read, write, checked, require = B.read, B.write, B.checked, B.require


def position(observation, words, plan):
    """An initialization error can propagate to several classes from one instruction."""
    row, kind, cid, uid, cp, opcode = words
    require(observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and observation['process_exit'] == 86 and observation['Main_stages'] == [1, 1, 0]
            and observation['main_source_row'] == observation['first_diagnostic_row'] == row
            and (kind, cid, cp, opcode) == (3, plan['host']['class_id'], plan['constant'], 186),
            'Different Record process or bootstrap')
    context = observation['original_Context']
    failures = observation['class_failures']['rows']
    if failures:
        depth = max(r['depth'] for r in failures)
        require(depth > context['depth'], 'Wrong Record initialization depth')
        sites = [r for r in failures if r['depth'] == depth]
    else:
        sites = [context]
    locations = {(r['kind'], r['UID'], r['PC']) for r in sites}
    require(len(locations) == 1 and all(r['kind'] == 0xb001 for r in failures),
            'Ambiguous Record instruction')
    kind, method, pc = locations.pop()
    require(kind == 0xb001 and method == uid and sum(r['method'] == method and r['pc'] == pc
            for r in plan['source_instructions']) == 1, 'Unrelated Record caller')
    return dict(method=method, pc=pc)


def installed(build):
    """Recover the unchanged method selection and replay each physical removal in order."""
    root, overlays = build, []
    while 'record_audit' in root:
        audit = read(root['record_audit'])
        step = read(audit['record'])
        require(audit['verified'] and step['verified'] and audit['parent'] == root['previous_build'] == step['parent']
                and audit['guards'] == root['guard_plan'] and root['objects'].count(step['unit']['object']) == 1,
                'Detached Record adapter')
        overlays.append((root, step))
        root = read(root['previous_build'])
    audit, case, proposal, parent = I.installed_inputs(root)
    prior, text, _, _ = F.ordinary_source(parent)
    previous, runtime = F.callback_owners(parent, prior)
    owner, text = I.surviving(root, prior, text, proposal['retirements'])
    owners = I.current_banks(root, previous, proposal['retirements'])
    for image, step in reversed(overlays):
        require(step['assembler'] == runtime['assembler'] and step['inventory'] == case['inventory'],
                'Different Record generation')
        owner, text = I.surviving(image, owner, text, [step['retirement']])
        owners = I.current_banks(image, owners, [step['retirement']])
    require(owners[P.ORDINARY] == owner and runtime['assembler'] == proposal['assembler'],
            'Detached Record diagnostics')
    return root, case['inventory'], owners, text, runtime['assembler']


def contracts(files, selection, owner, text, words, observation):
    host = files.classes[words[2]]
    raw = files.raw(host)
    plans = []
    for cp, item in enumerate(raw.cp):
        if not item or item[0] != 18 or f"PUBLIC boom_batch_call_{host['id']}_{cp}_186\n" not in text:
            continue
        if raw.symbol(cp)['InvokeDynamic']['bootstrap']['owner'] != R.RECORD.F.OWNER:
            continue
        plan = R.RECORD.F.site(files, host, cp)
        R._qualify(plan, selection)
        plans.append(plan)
    labels = {p['binding_label']: [host['id'], p['source_instructions'][0]['method'], p['constant']] for p in plans}
    callers = {p['binding_label']: {r['method'] for r in p['source_instructions']} for p in plans}
    rows = F.LAMBDA._diagnostics(text, owner, labels, origins=callers)
    trigger, = [p for p in plans if p['constant'] == words[4]]
    label = trigger['binding_label']
    site = position(observation, words, trigger)
    require(rows[label]['DWORDs'] == words and len(labels) == len(plans)
            and all(not p['new_Java_IDs'] and not p['new_Java_classes'] for p in plans),
            'Unrelated Record diagnostic or new directory entries')
    rendered = R.RECORD.render(files, plans)
    require(set(rendered['exports']) == labels.keys() and len(rendered['backend_proofs']) == len(plans)
            and all(p['normal_Java_envelope_retained'] and p['bootstrap_initialization_required']
                    and p['Context_kind_and_pending_checked'] for p in rendered['backend_proofs']),
            'Missing Record method envelopes')
    evidence = dict(contracts=plans, observed_symbol=label, instruction=site, backend=rendered['backend_proofs'],
                    diagnostics={k: r['DWORDs'] for k, r in rows.items()})
    return evidence, rendered


def removal(text, evidence):
    rows = evidence['diagnostics']
    after, undo = R.RETIRE.retire(text, sorted(rows), factories=set(), allowed_missing=set())
    require({r['symbol']: r['row'] for r in undo['retired']} == {k: w[0] for k, w in rows.items()}
            and all(not r['ordinary_factory'] for r in undo['retired'])
            and R.RETIRE.restore(after, undo) == text, 'Unexpected Record diagnostic changes')
    return after.encode('ascii'), undo


def prepare(folder, receipt, build, root, inventory_ref, files, owners, words, text, ml):
    observation = read(receipt)
    require(read(observation['actual_build']) == build and build['verified'] and build['linked']
            and build['development_only'] and not build['actual_graph_installed'] and not build['full_game_ready']
            and build['translation'] == root['translation'] and inventory_ref == read(build['translation'])['inventory'],
            'Unrelated Record image')
    minimum = P.RESERVE + (128 << 20)
    if shutil.disk_usage(folder.parent).free < minimum:
        return dict(deferred='disk_space', required_bytes=minimum)
    metadata = files.summary['runtime_metadata']
    metadata['index'] = B.local(metadata['index'], B.PAIR.ROOT)
    selection = A.context(root, read(inventory_ref), files, ml)[2]
    owner = owners[P.ORDINARY]
    try:
        with files.archive_scope():
            evidence, rendered = contracts(files, selection, owner, text, words, observation)
    except ValueError as error:
        if type(error).__name__ != 'Deferred':
            raise
        return dict(deferred=str(error))
    checked(metadata['index'])
    folder.mkdir()
    unit = F.pair_adapter(folder, 'record-methods', rendered['assembly'], rendered['exports'], rendered['imports'], ml)
    I.verify_pair(unit, ml)
    banks = {u['object']['path']: k for k, u in owners.items()}
    known, stops = B.active_providers(build, banks, set(unit['imports'] + unit['exports']))
    closure = F.dependencies([], [unit], known, stops)
    require(closure['retire'] == unit['exports'], 'Missing installed Record diagnostic')
    if not closure['all_imports_resolved']:
        return dict(deferred='unresolved_record_imports', closure=closure)
    projected, undo = removal(text, evidence)
    bank = I.C.streamed(P.Z, folder, ml, P.ORDINARY, projected, owner['object'], reserve_bytes=P.RESERVE,
                        retire=unit['exports'])
    if 'deferred' in bank:
        return bank
    I.verify_pair(bank, ml)
    return write(folder / 'verification.json', dict(verified=True, observation=receipt, parent=observation['actual_build'],
                 inventory=inventory_ref, metadata=metadata['index'], assembler=ml, words=words, evidence=evidence,
                 retirement=dict(bank, changes=undo), unit=unit, closure=closure, **B.FLAGS))


def proposal(build, result):
    step = read(result['record'])
    observation = read(result['observation'])
    require(result['status'] == 'record_objects_paired' and not any(result[k] for k in B.FLAGS)
            and observation['actual_build'] == step['parent'] and read(step['parent']) == build
            and step['verified'] and not any(step[k] for k in B.FLAGS)
            and step['observation'] == result['observation'] and step['words'] == result['words'],
            'Different Record launch proof')
    root, inventory_ref, owners, text, ml = installed(build)
    owner = owners[P.ORDINARY]
    files = F.Sources(read(inventory_ref))
    try:
        metadata = files.summary['runtime_metadata']
        metadata['index'] = B.local(metadata['index'], B.PAIR.ROOT)
        require(step['assembler'] == ml and step['inventory'] == inventory_ref and metadata['index'] == step['metadata']
                and result['bank'] == owner['object'], 'Different original Record inputs')
        selection = A.context(root, read(inventory_ref), files, ml)[2]
        with files.archive_scope():
            evidence, rendered = contracts(files, selection, owner, text, step['words'], observation)
    finally:
        files.close()
    unit, bank = step['unit'], step['retirement']
    labels = sorted(evidence['diagnostics'])
    data, undo = removal(text, evidence)
    require(evidence == step['evidence'] and unit['role'] == 'record-methods'
            and checked(unit['assembly']).read_bytes() == rendered['assembly'].encode('ascii')
            and unit['exports'] == bank['removed_exports'] == labels
            and unit['imports'] == sorted(rendered['imports']) and bank['role'] == P.ORDINARY
            and bank['previous'] == owner['object'] and bank['changes'] == undo
            and bank['projected_sha256'] == sha256(data).hexdigest(),
            'Changed Record assembly, fields or diagnostic replacements')
    for u in (bank, unit):
        I.verify_pair(u, ml)
    banks = {u['object']['path']: role for role, u in owners.items()}
    known, stops = B.active_providers(build, banks, set(unit['imports'] + labels))
    closure = F.dependencies([], [unit], known, stops)
    require(closure == step['closure'] and closure['all_imports_resolved'] and closure['retire'] == labels,
            'Unresolved Record adapter')
    names, refs = B.COFF.link_symbols(checked(bank['previous']))
    changes = [dict(bank, exports=names - set(labels), imports=refs), unit]
    # These adapters have no Java entry. Their original callers retain their depth checks.
    plan = dict(P.INC.guard_plan(build, changes, 0), verified=True)
    return plan, changes, dict.fromkeys(labels, unit['object']), ml


def link(candidate, feedback, folder, *, reserve_bytes=1 << 30):
    result, build = read(feedback), read(candidate)
    require(read(result['observation'])['actual_build'] == candidate, 'Record trigger belongs to another launch')
    plan, changes, owners, ml = proposal(build, result)
    needed = RL.required_space(build, plan, reserve_bytes)
    free = shutil.disk_usage(folder.parent).free
    if free < needed:
        return dict(deferred='disk_space', required_bytes=needed, free_bytes=free)
    physical = RL.physical_plan(build, plan, changes)
    previous = read(build['closure'])
    folder.mkdir()
    response, report = RL.L.LINK.prepare(dict(build, export_count=previous['export_count']), physical,
                                         build['libraries'], folder / 'boom-vm-entry.exe', checked=checked,
                                         required_owners=owners)
    require(report['verified'] and report['objects'] == len(build['objects']) + 1 and report['changed_units'] == 2
            and all(report[k] == previous[k] for k in ('definitions', 'libraries', 'entry_object', 'export_count', 'imports'))
            and plan['sites'] == build['guard_sites'], 'Unexpected Record symbol or guard change')
    audit = write(folder / 'admission.json', dict(verified=True, parent=candidate, feedback=feedback, record=result['record'],
                  guards=write(folder / 'guards.json', plan), guard_sites=plan['sites'], coff=report,
                  symbol_owners=owners, runtime_metadata_installed=False, **B.FLAGS))
    selected = dict(audit=audit, response=response, build=build, assembler=ml, guards=plan)
    return I.emit(candidate, feedback, folder, selected, reserve_bytes, 'record_audit')


def guard_inputs(result, parent, guards, closure, previous_inputs):
    audit = read(result['record_audit'])
    previous = read(result['previous_build'])
    case = read(audit['feedback'])
    step = read(audit['record'])
    require(audit['verified'] and not audit['runtime_metadata_installed'] and not any(audit[k] for k in B.FLAGS)
            and audit['record'] == case['record'] and step['observation'] == case['observation']
            and audit['parent'] == result['previous_build'] == step['parent'] and audit['guards'] == result['guard_plan']
            and audit['coff'] == closure and audit['guard_sites'] == guards['sites'] == previous['guard_sites']
            and previous['verified'] and previous['linked'] and previous['inputs_before_after_equal']
            and previous['development_only'] and ('demand_audit' in previous or 'record_audit' in previous)
            and all(previous[k] == result[k] for k in ('parent', 'parent_PE', 'runtime', 'main_owner', 'libraries',
                                                        'server_argument', 'heap_budget', 'translation', 'linker'))
            and result['objects'][-1] == previous['objects'][-1], 'Different Record predecessor')
    bank, unit = step['retirement'], step['unit']
    expected = list(previous['objects'])
    expected[expected.index(bank['previous'])] = bank['object']
    expected.insert(-1, unit['object'])
    require(expected == result['objects'] == guards['objects']
            and audit['symbol_owners'] == dict.fromkeys(bank['removed_exports'], unit['object'])
            and unit['exports'] == bank['removed_exports'], 'Different installed Record adapter')
    base = previous_inputs(previous, parent, read(previous['guard_plan']), read(previous['closure']))
    return [result['record_audit'], result['previous_build'], audit['feedback'], audit['record'], step['metadata'],
            step['observation'], previous['guard_plan'], previous['closure'], *base]


def observation(build, fields, output, receipt):
    root, inventory, owners, text, ml = installed(build)
    words = F.ordinary_stop(fields, text)
    result = dict(status='record_observed', bank=owners[P.ORDINARY]['object'], diagnostic=fields,
                  previous_feedback=read(build['record_audit'])['feedback'], words=words, **B.FLAGS)
    if words and words[1] == 1 and words[4:] == [0, 0] and not fields['distinct']:
        _, _, _, parent = I.installed_inputs(root)
        earlier, _, _, _ = F.ordinary_source(parent)
        _, runtime = F.callback_owners(parent, earlier)
        require(runtime['assembler'] == ml and I.C.method_origin(build) == root, 'Different method generation')
        demand = B._load('boom-aot-method-demand')
        result.update(demand.compile_observed(output, build, words, F.Sources, owners, runtime, ordinary=text,
                                              receipt=receipt))
    elif words and words[1] == 3 and words[5] == 186 and not fields['distinct']:
        files = F.Sources(read(inventory))
        try:
            raw = files.raw(files.classes[words[2]])
            if raw.symbol(words[4])['InvokeDynamic']['bootstrap']['owner'] == R.RECORD.F.OWNER:
                stage = prepare(output, receipt, build, root, inventory, files, owners, words, text, ml)
                result['record'] = stage
                if 'path' in stage:
                    result['status'] = 'record_objects_paired'
        finally:
            files.close()
    return result
