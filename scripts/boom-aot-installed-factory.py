"""Derive a factory-only batch from a real ordinary-image invokedynamic stop.

Every occurrence of the original constant must have selected Code. The target
already has a physical provider. Publish no type until the runtime directories
and persistent roots have also been extended.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('ordinary_replay', Path(__file__).with_name('boom-aot-ordinary-directories.py'))
N = module_from_spec(spec)
spec.loader.exec_module(N)
I, O, W = N.I, N.O, N.F.W
B, P = I.B, I.P
D = B._load('boom-aot-demand-factories')
CAP, F = D.CAP, D.F
read, write, checked, require = B.read, B.write, B.checked, B.require


def selected_calls(selection, dispatch):
    """Keep the method and dispatch generations together without altering the prior selection."""
    require(dispatch['closure']['all_imports_resolved'] and not dispatch['deferred_calls']
            and not dispatch.get('receiver_pruning'), 'Incomplete installed dispatch')
    selected = selection.copy()
    for key, entries in dispatch['plan']['additions'].items():
        prior = selected.get(key, {})
        require(prior.keys().isdisjoint(entries), 'Repeated installed dispatch entry')
        selected[key] = {**prior, **entries}
    return selected


def origins(plan, words, diagnostic):
    row, kind, host, uid, cp, opcode = words
    label = f'boom_batch_call_{host}_{cp}_186'
    positions = CAP.PROFILE.instructions(plan)
    require((kind, opcode) == (3, 186) and plan['host']['class_id'] == host and plan['constant'] == cp
            and plan['binding_label'] == diagnostic['canonical_symbol'] == label
            and diagnostic['row'] == row and diagnostic['DWORDs'] == words
            and any(r['method'] == uid for r in positions), 'Factory stop is outside the original instructions')
    return positions


def direct(plan):
    """Require a statically known entry and every conversion used by the generated SAM."""
    kind = plan['implementation']['reference_kind']
    return not plan['captures'] and (kind == 6 or CAP.boolean_function(plan) or (
        kind == 8 and plan['rule'] == CAP.CTOR.F.PRIVATE_RULE and CAP.reference_constructor(plan)))


def source(files, selected, words, diagnostic):
    try:
        plan = CAP.site(files, files.classes[words[2]], words[4])
        positions = origins(plan, words, diagnostic)
        callers = CAP.PROFILE.selected_callers(files, plan, selected)
        target = CAP._target(files, plan, selected)
    except ValueError as error:
        if type(error).__name__ != 'Deferred':
            raise
        return dict(deferred=str(error))
    if not direct(plan) or 'dispatch' in target:
        return dict(deferred='requires_additional_factory_bindings')
    original = target['owner'] if 'boxing' in plan else target
    require(CAP.domain(plan) and [c['source_instruction'] for c in callers] == positions
            and original['original_member'] == plan['implementation_member'], 'Incomplete selected factory callers')
    return dict(plan=plan, callers=callers, target=target)


def trace(folder, build, demand, directories, group, ml):
    """Replay the sparse trace already extended by the last installed factory group."""
    ctx = I.X.Context(demand)
    previous = read(ctx.stack['previous'])['projection']
    data = W.trace_source(ctx.active, ctx.factory, ctx.previous['objects'], ctx.new, previous).encode('ascii')
    installed = ctx.factory['frames']['unit']
    obj = installed['object']
    assembly = dict(digest=dict(size=len(data), sha256=sha256(data).hexdigest()))
    require(ctx.assembler == ml and directories['frames']['trace'] == obj and build['objects'].count(obj) == 1
            and assembly['digest']['sha256'] == installed['projected_sha256'] == ctx.stack['trace_sha256'],
            'Detached ordinary trace provider')
    records = group['records']
    delta = D.FRAMES.append_frames(dict(role=D.R.TRACE, assembly=assembly, object=obj), records, original=data)
    require(delta.pop('original_assembly') == assembly and delta['exact_complete_source_inverse']
            and delta['detail']['appended_rows'] == [m for r in records for m in r['methods']],
            'Different generated trace entries')
    unit = I.C.streamed(D.Z, folder, ml, D.R.TRACE, delta.pop('text').encode('ascii'), obj,
                        reserve_bytes=P.RESERVE)
    if 'deferred' in unit:
        return unit
    I.verify_pair(unit, ml)
    return dict(previous_trace=assembly, delta=delta, unit=unit, symbols=D.trace_symbols(unit, records))


def implementation(record, proof, member):
    """Check the actual generated SAM against its original source handle and any wrapper call."""
    plan = record['contract']
    if not direct(plan):
        return False
    sam = record['methods'][-1]
    if plan['implementation']['reference_kind'] == 6:
        return proof['invocation_opcode'] == 184 and proof['actual_SAM_Code_sha256'] == sam['code_sha256']
    program = proof['actual_program']
    calls = proof['original_calls']
    if 'boxing' in plan:
        conversion = plan['boxing']['member']
        return (proof['verified'] and proof['rule'] == plan['rule'] and member == plan['implementation_member']
                and proof['generated_Class'] == record['class_file']
                and proof['actual_SAM_Code_SHA256'] == sam['code_sha256']
                and proof['checked_original_receiver'] and proof['owner_initialization_at_SAM']
                and not proof['full_width_long'] and [op['opcode'] for op in program] == [25, 192, 182, 184, 176]
                and calls == [dict(PC=op['PC'], opcode=op['opcode'], original_member=m,
                                   label=f"boom_m{m['method']}") for op, m in zip(program[2:4], (member, conversion))])
    if 'constructor_unbox' in plan:
        if len(calls) != 2 or [op['opcode'] for op in program] != [187, 89, 25, 192, 182, 183, 176]:
            return False
        unbox, call = calls
        if unbox != dict(PC=program[4]['PC'], opcode=182, original_member=plan['constructor_unbox']['member'],
                         normal_Java_envelope=True, argument=1, unboxing=True, primitive_widening=False):
            return False
    elif len(calls) == 1 and len(program) >= 4:
        call, = calls
    else:
        return False
    return (proof['verified'] and proof['rule'] == plan['rule'] and member == plan['implementation_member']
            and proof['generated_Class'] == record['class_file'] and proof['actual_SAM_Code_SHA256'] == sam['code_sha256']
            and proof['constructor_REF8_preserved'] and proof['owner_initialization_at_SAM']
            and proof['allocation_precedes_parameter_casts'] and proof['allocated_object_return_preserved']
            and not proof['virtual_override_selection_required']
            and [op['opcode'] for op in (program[0], program[1], program[-2], program[-1])] == [187, 89, 183, 176]
            and program[-2]['PC'] == call['PC'] and call['opcode'] == 183 and call['original_member'] == member
            and call['normal_Java_envelope'] and call['constructor_RAX_discarded']
            and program[-2]['stack_after'] == program[-1]['stack_before'] == 1 and program[-1]['stack_after'] == 0)


def confirm(group, expected, *, nested=()):
    label = expected['plan']['binding_label']
    labels = [r['contract']['binding_label'] for r in group['records']]
    proofs = group['renderer']['backend_proofs']
    require(label not in nested and set(labels) == {label, *nested}
            and len(labels) == len(nested) + 1 == len(proofs)
            and [c['binding'] for c in group['selected_callers']] == labels
            and [t['binding'] for t in group['targets']] == labels,
            'Different generated factory bindings')
    index = labels.index(label)
    record, caller = group['records'][index], group['selected_callers'][index]
    binding, proof = group['targets'][index], proofs[index]
    constructor, target = binding['original_targets']
    plan = expected['plan']
    member = (target['owner'] if 'boxing' in plan else target)['original_member']
    require(record['contract'] == expected['plan'] and caller['binding'] == label == binding['binding']
            and caller['instructions'] == expected['callers'] and constructor['original_member'] == record['object_constructor']
            and target == expected['target'] and ('boxing' not in plan or proof['binding'] == target)
            and proof['target_original_normal_entry'] == f"boom_m{member['method']}"
            and len(record['methods']) == 3 and group['guards']['sites'] == 3 * len(labels)
            and implementation(record, proof, member),
            'Different generated factory or implementation')
    return label


def paired_constructor(files, plan, words, selected, owner, text, excluded):
    """Prefetch only a matching Boolean constructor whose complete provider set is installed."""
    _, _, cid, uid, _, _ = words
    cls = files.classes[cid]
    raw = files.raw(cls)
    code = raw.code(raw.methods[cls['method_ids'].index(uid)])
    pairs = {}
    for op in B.REPLAY.RAW.stream(code['bytes']):
        if op['opcode'] != 186:
            continue
        cp = B.REPLAY.constant_index(op)
        symbol = f'boom_batch_call_{cid}_{cp}_186'
        if symbol in excluded or symbol in pairs or f'PUBLIC {symbol}\n' not in text:
            continue
        indy = raw.symbol(cp)['InvokeDynamic']
        if (indy['bootstrap']['owner'] != 'java/lang/invoke/LambdaMetafactory'
                or indy['bootstrap']['name'] != 'metafactory' or len(indy['arguments']) != 3
                or indy['descriptor'] != CAP.GETTER.I.FACTORY):
            continue
        handle = F.LAMBDA.STATIC.C.handle(raw, indy['arguments'][1])
        if (handle['reference_kind'], handle['owner'], handle['descriptor']) != (
                8, plan['implementation']['owner'], '(Z)V'):
            continue
        try:
            candidate = CAP.site(files, cls, cp)
        except ValueError as error:
            if type(error).__name__ != 'Deferred':
                raise
            continue
        if not CAP.conversion_pair(plan, candidate):
            continue
        methods = [candidate['implementation_member'], candidate['constructor_unbox']['member']]
        required = {f"boom_m{m['method']}{suffix}" for m in methods for suffix in ('', '_body')}
        if required <= selected['selected_function_sha256'].keys():
            pairs[symbol] = candidate
    if len(pairs) != 1:
        return {}
    symbol, candidate = next(iter(pairs.items()))
    callers = {row['method'] for row in CAP.PROFILE.instructions(candidate)}
    diagnostic = F.LAMBDA._diagnostics(text, owner, {symbol: [cid, uid, candidate['constant']]},
                                       origins={symbol: callers})[symbol]
    bound = source(files, selected, diagnostic['DWORDs'], diagnostic)
    if 'deferred' in bound:
        return {}
    require(bound['plan'] == candidate, 'Changed complementary constructor source')
    return {symbol: dict(source=bound, diagnostic=diagnostic)}


def following_factories(files, plan, words, selected, owner, text, excluded):
    """Prefetch verified complementary conversions or later independent static factories."""
    if 'boxing' in plan and CAP.boolean_function(plan):
        return paired_constructor(files, plan, words, selected, owner, text, excluded)
    _, _, cid, uid, _, _ = words
    positions = CAP.PROFILE.instructions(plan)
    if len(positions) != 1 or positions[0]['method'] != uid:
        return {}
    cls = files.classes[cid]
    raw = files.raw(cls)
    code = raw.code(raw.methods[cls['method_ids'].index(uid)])
    pending = {}
    for op in B.REPLAY.RAW.stream(code['bytes']):
        if op['opcode'] != 186 or op['pc'] <= positions[0]['pc']:
            continue
        cp = B.REPLAY.constant_index(op)
        symbol = f'boom_batch_call_{cid}_{cp}_186'
        if symbol in excluded or symbol in pending:
            continue
        indy = raw.symbol(cp)['InvokeDynamic']
        if (indy['bootstrap'].get('owner') != 'java/lang/invoke/LambdaMetafactory'
                or indy['bootstrap'].get('name') != 'metafactory' or len(indy['arguments']) != 3
                or not indy['descriptor'].startswith('()')
                or F.LAMBDA.STATIC.C.handle(raw, indy['arguments'][1])['reference_kind'] != 6
                or f'PUBLIC {symbol}\n' not in text):
            continue
        try:
            candidate = CAP.site(files, cls, cp)
        except ValueError as error:
            if type(error).__name__ != 'Deferred':
                raise
            continue
        calls = CAP.PROFILE.instructions(candidate)
        if (candidate['captures'] or candidate['implementation']['reference_kind'] != 6
                or len(calls) != 1 or (calls[0]['method'], calls[0]['pc']) != (uid, op['pc'])
                or not CAP.domain(candidate)):
            continue
        target = candidate['implementation_member']['method']
        if {f'boom_m{target}', f'boom_m{target}_body'} <= selected['selected_function_sha256'].keys():
            pending[symbol] = candidate
        if len(pending) == P.FACTORY_LOOKAHEAD:
            break
    if not pending:
        return {}
    # Read the physical diagnostic bank just once for the entire candidate set.
    labels = {name: [cid, uid, candidate['constant']] for name, candidate in pending.items()}
    diagnostics = F.LAMBDA._diagnostics(text, owner, labels)
    sites = {}
    for symbol, candidate in pending.items():
        diagnostic = diagnostics[symbol]
        bound = source(files, selected, diagnostic['DWORDs'], diagnostic)
        if 'deferred' in bound:
            continue
        require(bound['plan'] == candidate and bound['plan']['binding_label'] == symbol,
                'Different later factory implementation')
        sites[symbol] = dict(source=bound, diagnostic=diagnostic)
    return sites


def emit_group(folder, files, context, selected, ml, observed, words, owner, text, *,
               installed, extra=(), nested=()):
    """Bind later sites only to already installed bodies. Only the first row was observed."""
    plan = observed['plan']
    label = plan['binding_label']
    later = following_factories(files, plan, words, installed, owner, text, {label, *nested})
    expected = {label: observed, **{name: item['source'] for name, item in later.items()}}
    coordinates = [(words[2], words[4]), *extra]
    coordinates.extend((words[2], item['source']['plan']['constant']) for item in later.values())
    group = D.emit(folder, files, context, selected, coordinates, ml)
    labels = {*nested, *expected}
    for name, target in expected.items():
        require(confirm(group, target, nested=labels - {name}) == name, 'Different factory implementation')
    ahead = {name: dict(after=label, words=item['diagnostic']['DWORDs']) for name, item in later.items()}
    if ahead:
        P.factory_diagnostics(dict(group=group, observed_factories={label: words}, prefetched_factories=ahead))
    return group, ahead


def factory_retirement(text, diagnostic, group, ahead, labels):
    """Replace only validated sites from the same physical diagnostic bank."""
    anchor = diagnostic['canonical_symbol']
    rows = P.factory_diagnostics(dict(group=group, observed_factories={anchor: diagnostic['DWORDs']},
                                      prefetched_factories=ahead))
    require(labels == sorted(rows), 'Mismatched installed factory replacements')
    data, changes = P.retirement(P.ORDINARY, text, labels, {}, {}, factories=rows)
    original, = [r for r in changes['retired'] if r['symbol'] == anchor]
    require(original['old_Source'] == diagnostic['canonical_stop'] and original['row'] == diagnostic['row'],
            'Changed observed factory source')
    return data, changes


def project(folder, build, banks, text, diagnostic, group, frames, ml, ahead):
    """Install all verified factory symbols together or keep the entire bank intact."""
    additions = [dict(u, guards=group['guards']) if u['role'] == 'factories' else u for u in group['units']]
    for unit in additions:
        I.verify_pair(unit, ml)
    symbols = frames['symbols']
    units = [*additions, symbols]
    wanted = {n for u in units for k in ('imports', 'exports') for n in u[k]}
    known, stops = B.active_providers(build, banks, wanted)
    closure = F.dependencies([], units, known, stops)
    labels = closure['retire']
    if not closure['all_imports_resolved']:
        return dict(deferred='unresolved_factory_imports', closure=closure)
    previous = diagnostic['actual_owner']['object']
    data, changes = factory_retirement(text, diagnostic, group, ahead, labels)
    bank = I.C.streamed(D.Z, folder, ml, P.ORDINARY, data, previous, reserve_bytes=P.RESERVE, retire=labels)
    if 'deferred' in bank:
        return bank
    I.verify_pair(bank, ml)
    require(bank['removed_exports'] == labels and not any(bank[k] for k in (
            'add_exports', 'add_imports', 'removed_imports')), 'Unexpected factory bank symbols')
    bank = dict(bank, changes=changes)
    trace_unit = dict(frames['unit'], replaced_object=frames['unit']['previous'], symbol_delta=symbols)
    changed = P.INC.symbol_units(bank, trace_unit, set(labels), additions)
    required = dict.fromkeys(symbols['exports'], trace_unit['object'])
    for unit in additions:
        require(required.keys().isdisjoint(unit['exports']), 'Repeated factory symbol')
        required.update(dict.fromkeys(unit['exports'], unit['object']))
    guards, result, owners = P.verify_changes(build, changed, required, labels, group['guards']['sites'])
    return dict(closure=closure, retirement=bank, symbol_owners=owners, coff=result,
                guards=write(folder / 'guards.json', guards))


def prepare(folder, receipt, build, case, previous, proposal, directories, owners, words, text):
    observation = read(receipt)
    audit = read(build['ordinary_audit'])
    require(observation['verified'] and observation['natural_termination'] and observation['process_exit'] == 86
            and observation['main_source_row'] == observation['first_diagnostic_row'] == words[0]
            and read(observation['actual_build']) == build and build['verified'] and build['linked']
            and build['development_only'] and not build['actual_graph_installed'] and not build['full_game_ready']
            and build['translation'] == previous['translation'] and audit['verified']
            and audit['guards'] == build['guard_plan'] == directories['guards']
            and audit['ordinary_directories'] == case['ordinary_directories']
            and audit['parent'] == build['previous_build'] and not any(audit[k] for k in B.FLAGS),
            'Different installed ordinary image')
    label = f'boom_batch_call_{words[2]}_{words[4]}_186'
    owner = owners[P.ORDINARY]
    diagnostic = F.LAMBDA._diagnostics(text, owner, {label: words[2:5]})[label]
    require(diagnostic['DWORDs'] == words, 'Wrong surviving invokedynamic row')
    ml = proposal['assembler']
    needed = P.RESERVE + (8 << 20)
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed)
    inventory_ref = read(build['translation'])['inventory']
    inventory = read(inventory_ref)
    files = F.Sources(inventory)
    try:
        context = D.A.context(previous, inventory, files, ml)
        selection, _, _ = O.originals(files, inventory, previous, case, proposal, context[2])
        selected = selected_calls(selection, read(proposal['dispatch']))
        with files.archive_scope():
            expected = source(files, selected, words, diagnostic)
            if 'deferred' in expected:
                return expected
            folder.mkdir()
            group, ahead = emit_group(folder, files, context, selected, ml, expected, words,
                                      owner, text, installed=selected)
    finally:
        files.close()
    demand = read(read(I.C.method_origin(previous)['demand_audit'])['feedback'])
    frames = trace(folder, build, demand, directories, group, ml)
    if 'deferred' in frames:
        return frames
    banks = {u['object']['path']: k for k, u in owners.items()}
    projected = project(folder, build, banks, text, diagnostic, group, frames, ml, ahead)
    if 'deferred' in projected:
        return projected
    return write(folder / 'verification.json', dict(verified=True, observation=receipt, assembler=ml,
                 previous_feedback=audit['feedback'], previous_guards=build['guard_plan'], previous_image=build['EXE'],
                 inventory=inventory_ref, diagnostic=diagnostic, group=group, frames=frames,
                 **(dict(prefetched_factories=ahead) if ahead else {}),
                 failure_roots_registered=False, runtime_metadata_installed=False, **projected, **B.FLAGS))
