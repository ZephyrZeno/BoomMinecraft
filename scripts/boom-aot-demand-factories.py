"""Project original LambdaMetafactory callers onto paired x64 factories and trace rows.

The reserved identities are local to this proposal. No dispatch receiver, type,
failure root or method directory is published by this step.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import shutil
import zipfile


spec = spec_from_file_location('factory_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
A = B._load('boom-aot-demand-adapters')
F, R = A.F, A.R
CAP = R.CAP
Z = B._load('boom-aot-metadata')
FRAMES = B._load('normal-lambda-runtime-append-source')
read, checked, require = B.read, B.checked, B.require


def candidates(previous, sources, methods, units, states, initializer, plan):
    """Use exact procedure hashes from the paired sources, without altering the installed selection."""
    result = A.include_callers(previous, methods, units, sources.classes)
    functions = result['selected_function_sha256'].copy()
    for unit in ([*units, initializer] if initializer is not None else units):
        data = checked(unit['assembly']).read_bytes().replace(b'\r\n', b'\n')
        spans = B.SPANS.procedure_spans(data)
        require(unit['complete_COFF_equal'] and spans.keys() == set(unit['exports'])
                and spans.keys().isdisjoint(functions), 'Inconsistent candidate method ownership')
        functions.update({name: sha256(data[a:b]).hexdigest() for name, (a, b) in spans.items()})
    result.update(selected_classes=result['selected_classes'] + states, selected_function_sha256=functions)
    for key, entries in plan['additions'].items():
        old = result.get(key, {})
        require(old.keys().isdisjoint(entries), 'Repeated selected adapter')
        result[key] = {**old, **entries}
    return result


def original_calls(label, site, plan):
    declared = sorted((item['method'], item['pc']) for item in CAP.PROFILE.instructions(plan))
    actual = sorted((item['caller'], item['PC']) for item in site['positions'])
    require(plan['binding_label'] == label == f"boom_batch_call_{site['class_id']}_{site['constant']}_186"
            and plan['host']['class_id'] == site['class_id'] and plan['constant'] == site['constant']
            and plan['implementation'] == site['implementation']
            and plan['implementation_member']['method'] == site['target']
            and actual and len(actual) == len(set(actual)) and set(actual) <= set(declared),
            'Different original Lambda implementation or call positions')


def classify(sources, selection, pending, sites):
    coordinates, deferred = [], {}
    for label in sorted(pending):
        site = sites[label]
        abstract = (site.get('deferred') == 'no-original-code' and 'target' in site
                    and site.get('implementation', {}).get('reference_kind') == 9
                    and CAP.BOUND_INT.candidate(sources.raw(sources.classes[site['class_id']]).symbol(
                        site['constant'])['InvokeDynamic'], site['implementation']))
        if (site.get('deferred') and not abstract) or 'target' not in site or site.get('string_concat'):
            deferred[label] = site.get('deferred', 'not_a_lambda_target')
            continue
        host = sources.classes[site['class_id']]
        try:
            plan = CAP.site(sources, host, site['constant'])
            if abstract and not CAP.BOUND_INT.domain(plan):
                deferred[label] = site['deferred']
                continue
            original_calls(label, site, plan)
            CAP.PROFILE.selected_callers(sources, plan, selection)
            CAP._target(sources, plan, selection)
        except ValueError as error:
            # The source profiles are independently loaded modules with distinct Deferred classes.
            if type(error).__name__ != 'Deferred' and not (abstract and type(error).__name__ == 'MissingDispatch'):
                raise
            deferred[label] = str(error)
            continue
        require(CAP.domain(plan), 'Unrecognized factory profile')
        coordinates.append((site['class_id'], site['constant']))
    return coordinates, deferred


def exports(records):
    names = set()
    for record in records:
        cid, methods = record['type_id'], record['methods']
        symbols = [record['contract']['binding_label'], f'boom_t{cid}', f'boom_class{cid}', f'boom_layout{cid}']
        require([m['name'] for m in methods] == ['<init>', '$capture', record['contract']['sam_name']]
                and all(m['class_id'] == cid for m in methods), 'Incomplete Lambda method set')
        for method in methods:
            symbols.extend([f"boom_m{method['id']}", f"boom_m{method['id']}_body"])
        for field in record['layout']['fields']:
            symbols.extend([f"boom_batch_field_record{field['id']}", f"boom_field_map{field['id']}"])
        require(names.isdisjoint(symbols) and len(symbols) == len(set(symbols)), 'Duplicate Lambda definition')
        names.update(symbols)
    return names


def mirrors_for(sources, coordinates):
    hosts = {cid for cid, _ in coordinates}
    index = sources.summary['class_literals']['index']
    mirrors = {}
    with zipfile.ZipFile(checked(index)) as archive:
        for line in archive.open('types.jsonl'):
            row = json.loads(line)
            if row['type_id'] in hosts:
                require(row['type_id'] not in mirrors, 'Ambiguous factory host')
                mirrors[row['type_id']] = row
    return mirrors


def project_classes(output, sources, context, selection, coordinates):
    namespace, prefix = context[3:]
    mirrors = mirrors_for(sources, coordinates)
    result = CAP.propose(sources, namespace, selection, coordinates, mirrors,
                         lambda cid, plan: output / f'lambda-{cid}.class', prefix=prefix)
    records = result['records']
    blobs = result.pop('class_bytes')
    require(len(blobs) == len(records) == len(coordinates) and not result['namespace_mutated']
            and not result['actual_graph_admitted'], 'Incomplete factory projection')
    for row in records:
        cid = row['type_id']
        require(R.save_bytes(output / f'lambda-{cid}.class', blobs[cid]) == row['class_file'],
                'Different generated Lambda bytes')
    return result


def emit(output, sources, context, selection, coordinates, ml):
    result = project_classes(output, sources, context, selection, coordinates)
    return assemble(output, sources, context, selection, ml, result['records'], result['proposed_capacities'],
                    result['selected_callers'], result['original_targets'])


def assemble(output, sources, context, selection, ml, records, capacities, callers, targets):
    namespace, prefix = context[3:]
    index = sources.summary['class_literals']['index']
    bank = f"boom_aot_failure_roots_{namespace['type_capacity']}"
    rendered = CAP.render(records, sources, bank, selection, set(selection['selected_function_sha256']),
                          prefix=prefix, prior=namespace)
    require(rendered['all_backend_procedures_unchanged'] and rendered['new_persistent_root_spans'] == 1
            and rendered['new_persistent_root_cells'] == len(records) == len(rendered['backend_proofs']),
            'Missing generated failure root or SAM')
    code = rendered.pop('code')
    roots = rendered.pop('failure_storage')
    protected, guards = F.STACK.project(code.encode('ascii'), 3 * len(records))
    text = protected.decode('ascii')
    imports = re.findall(r'^EXTERN (boom_\w+):', text, re.M)
    root_names = [bank, *(f"boom_lambda_failure_root{r['type_id']}" for r in records)]
    units = [F.pair_adapter(output, 'factories', text, exports(records), imports, ml),
             F.pair_adapter(output, 'failure-roots', roots, root_names, [], ml)]
    checked(index)
    return dict(records=records, capacities=capacities, selected_callers=callers, targets=targets,
                mirror_index=index, guards=guards, renderer=rendered, units=units)


def storage_symbols(states):
    cells = {f"boom_class{s['class_id']}" for s in states}
    cells.update(f"boom_s{s['class_id']}_{field['index']}" for s in states for field in s['fields'])
    return cells


def nested_calls(dispatch, evidence, *, with_storage=False):
    """Account for each factory import separately from any requested original class cells."""
    closure = dispatch['closure']
    calls = dispatch['deferred_calls']
    labels = {row['label'] for row in calls}
    absent = closure['absent_imports']
    cells = storage_symbols(evidence['required_class_states']) if with_storage else set()
    if (not labels or len(labels) != len(calls) or dispatch.get('receiver_pruning')
            or dispatch['status'] not in ('dispatch_paired', 'no_dispatch')
            or (not with_storage and (evidence['required_class_states'] or evidence['required_initializers']))
            or closure['diagnostic_imports'] or closure['all_imports_resolved']
            or len(set(absent)) != len(absent) or set(absent) - cells != labels
            or not labels <= evidence['dynamic']['sites'].keys()):
        return set()
    for call in calls:
        site = evidence['dynamic']['sites'][call['label']]
        positions = [(p['caller'], p['PC']) for p in site['positions']]
        if (call['identity']['opcode'] != 186 or site.get('string_concat') or 'target' not in site
                or not positions or sorted(positions) != sorted((p['caller'], p['PC']) for p in call['positions'])
                or sorted({uid for uid, _ in positions}) != call['callers']):
            return set()
    return labels


def project_nested(folder, sources, context, methods, units, dispatch_ref):
    """Allocate the new classes after the installed namespace, without linking a partial group."""
    dispatch = read(dispatch_ref)
    evidence = read(dispatch['implicit'])
    labels = nested_calls(dispatch, evidence)
    if not labels:
        return None
    selection = candidates(context[2], sources, methods, units, [], None, dispatch.get('plan', {'additions': {}}))
    with sources.archive_scope():
        sites = evidence['dynamic']['sites']
        coordinates, deferred = classify(sources, selection, labels, sites)
        if deferred:
            return None
        folder.mkdir()
        result = project_classes(folder, sources, context, selection, coordinates)
    group = dict(records=result['records'], capacities=result['proposed_capacities'],
                 mirror_index=sources.summary['class_literals']['index'])
    return B.write(folder / 'classes.json', dict(dispatch=dispatch_ref, group=group, **B.FLAGS))


def regroup(output, sources, context, selection, coordinates, ml, replay):
    """Append observed bindings in installed ID order, even when host CP order differs."""
    groups = replay['groups']
    records = [record for group in groups for record in group['records']]
    labels = [r['contract']['binding_label'] for r in records]
    diagnostics = replay['observed'].keys() | replay.get('prefetched', {}).keys()
    occupied = [(r['contract']['host']['class_id'], r['contract']['constant']) for r in records
                if r['contract']['binding_label'] not in diagnostics]
    require(len(labels) == len(set(labels)) and sorted(coordinates) == sorted(occupied)
            and diagnostics <= set(labels)
            and all(g['mirror_index'] == sources.summary['class_literals']['index'] for g in groups),
            'Different retained factory bindings')
    namespace, prefix = context[3:]
    requests = [(r['contract']['host']['class_id'], r['contract']['constant']) for r in records]
    proof = CAP.PROFILE.preflight(sources, namespace, selection, requests, mirrors_for(sources, requests), prefix=prefix)
    plans = {p['binding_label']: p for p in proof['contracts']}
    callers = {c['binding']: c for c in proof['selected_callers']}
    targets = {t['binding']: t for t in proof['original_targets']}
    require([plans[k] for k in labels] == [r['contract'] for r in records], 'Changed retained factory contract')
    for record in records:
        checked(record['class_file'])
    ordered = [dict(targets[k], type_id=r['type_id']) for k, r in zip(labels, records, strict=True)]
    return assemble(output, sources, context, selection, ml, records, groups[-1]['capacities'],
                    [callers[k] for k in labels], ordered)


def trace_symbols(unit, records):
    methods = [m for r in records for m in r['methods']]
    labels = {f"boom_trace_method{m['id']}" for m in methods}
    receivers = {f"boom_t{r['type_id']}" for r in records}
    require(unit['complete_COFF_equal'] and sorted(labels) == unit['add_exports']
            and sorted(receivers) == unit['add_imports'] and not unit['removed_imports']
            and len(methods) == len(labels) == 3 * len(receivers) == 3 * len(records),
            'Changed trace imports or missing Lambda trace rows')
    return dict(exports=sorted(labels), imports=sorted(receivers), complete_COFF_equal=True)


def trace(output, build, context, records, ml, reserve):
    audit = read(build['callback_audit'])
    metadata = read(audit['metadata'])
    registration = read(metadata['source'])
    factory = read(registration['factory'])
    source, = [u for u in registration['units'] if u['role'] == R.TRACE]
    previous = metadata['trace']
    require(audit['verified'] and metadata['verified'] and registration['verified'] and factory['verified']
            and registration['namespace'] == context[0] == audit['namespace']
            and registration['selection'] == context[1] and registration['assembler'] == ml
            and build['objects'].count(previous) == 1 and previous == factory['trace']['object']
            and factory['trace']['complete_COFF_equal']
            and source['projected_digest']['sha256'] == factory['trace']['projected_sha256'],
            'Different installed trace owner')
    checked(previous)
    # Rebuild the checked source in memory. Only the streamed COFF needs disk space.
    ref = dict(digest=source['projected_digest'])
    delta = FRAMES.append_frames(dict(role=R.TRACE, assembly=ref, object=previous), records,
                                 original=Z.materialize(source))
    require(delta.pop('original_assembly') == ref and delta['exact_complete_source_inverse']
            and delta['detail']['appended_rows'] == [m for r in records for m in r['methods']],
            'Unverified Lambda trace source')
    cache = B._load('boom-aot-demand-cache')
    unit = cache.streamed(Z, output, ml, R.TRACE, delta.pop('text').encode('ascii'), previous, reserve_bytes=reserve)
    if 'deferred' in unit:
        return unit
    return dict(source=metadata['source'], delta=delta, unit=unit, symbols=trace_symbols(unit, records))


def prepare(output, build, banks, sources, context, methods, units, dispatch_ref, initializers, ml, lookup=None,
            *, replay=None):
    dispatch = read(dispatch_ref)
    init = read(initializers)
    storage = read(init['storage'])
    evidence = read(dispatch['implicit'])
    pending = {row['label'] for row in dispatch['deferred_calls']}
    sites = evidence['dynamic']['sites']
    require(init['verified'] and storage['verified'] and storage['dispatch'] == dispatch_ref
            and dispatch['namespace'] == context[0] and dispatch['selection'] == context[1]
            and dispatch['status'] == 'dispatch_paired' and not init['pending_initializers']
            and not any(row[k] for row in (init, storage, dispatch) for k in B.FLAGS)
            and pending and pending <= sites.keys() and pending <= set(init['closure']['absent_imports']),
            'Different factory inputs')
    observed = replay['observed'] if replay else {}
    ahead = replay.get('prefetched', {}) if replay else {}
    diagnostics = observed.keys() | ahead.keys()
    require(observed.keys().isdisjoint(ahead) and pending.isdisjoint(diagnostics)
            and set(init['closure']['retire']).isdisjoint(diagnostics),
            'Overlapping observed factories')
    reserve = 2 << 30
    # Cache hits need no scratch trace file. Check its full size in streamed() only on a miss.
    required = reserve + (4 << 20) + (len(pending) + len(diagnostics)) * (128 << 10)
    if shutil.disk_usage(output.parent).free < required:
        return dict(deferred='disk_space', required_bytes=required, **B.FLAGS)
    selection = candidates(context[2], sources, methods, units, evidence['required_class_states'],
                           init['unit'], dispatch['plan'])
    with sources.archive_scope():
        coordinates, deferred = classify(sources, selection, pending, sites)
        if not coordinates:
            return dict(deferred='no_eligible_factories', pending=deferred, **B.FLAGS)
        output.mkdir()
        group = (regroup(output, sources, context, selection, coordinates, ml, replay) if replay else
                 emit(output, sources, context, selection, coordinates, ml))
    accepted = {r['contract']['binding_label'] for r in group['records']}
    require(accepted == (pending - deferred.keys()) | diagnostics, 'Different Lambda coverage')
    frames = trace(output, build, context, group['records'], ml, reserve)
    if 'deferred' in frames:
        return frames
    retained = replay.get('record_adapters', []) if replay else []
    records, adapters = B._load('boom-aot-demand-link').record_bindings(dict(record_adapters=retained))
    additions = [*dispatch['units'], init['unit'], *adapters, *group['units'], frames['symbols']]
    provided = set(storage['unit']['add_exports'])
    wanted = {name for u in units + additions for k in ('exports', 'imports') for name in u[k]} | provided
    known, stops = lookup(wanted) if lookup else B.active_providers(build, banks, wanted)
    require(provided.isdisjoint(known | stops) and storage['unit']['complete_COFF_equal']
            and build['objects'].count(storage['unit']['previous']) == 1, 'Conflicting storage projection')
    for u in [storage['unit'], *units, *additions[:-1]]:
        checked(u['object'])
    closure = F.dependencies(units, additions, known | provided, stops)
    require(closure['retire'] == sorted(init['closure']['retire'] + list(diagnostics) + list(records))
            and set(closure['absent_imports']) & pending == deferred.keys(), 'Unexpected Lambda ownership')
    return B.write(output / 'verification.json', dict(verified=True, initializers=initializers, dispatch=dispatch_ref,
                   accepted=sorted(accepted), deferred_calls=deferred, group=group, frames=frames, closure=closure,
                   failure_roots_registered=False, runtime_metadata_installed=False,
                   **(dict(record_adapters=retained) if retained else {}),
                   **(dict(prefetched_factories=ahead) if ahead else {}),
                   **(dict(observed_factories=observed) if observed else {}), **B.FLAGS))
