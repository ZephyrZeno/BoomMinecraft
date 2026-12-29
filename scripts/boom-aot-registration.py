"""Project a verified BoomAOT callback onto the retained runtime and GC directories."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path, PureWindowsPath
import re
import tempfile


spec = spec_from_file_location('registration_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
Q = B._load('boom-aot-feedback')
INC = B._load('boom-aot-increment')
CAP = B._load('original-captured-factories')
ROOTS = B._load('normal-lambda-root-registration')
LINK = B._load('original-callback-linked')
LIB = B._load('original-static-lambda-consumers')
TABLE = B._load('class-archive-family-source')
MEMBERS = B._load('member-assembly-inputs')
DELTA = B._load('runtime-assembly-delta')
INHERITED = B._load('normal-lambda-inherited-dispatch-source')
RECEIVERS = B._load('original-callback-receivers')
MHRM = 'mhn-method-pool-and-original-services'
ENTRY = 'hidden-definition-entry'
DISPATCH = 'selected-dispatch'
TRACE = 'contiguous-frames'
read, checked, artifact, write, require = B.read, B.checked, B.artifact, B.write, B.require


def save_bytes(path, data):
    with path.open('xb') as stream:
        stream.write(data)
    return artifact(path)


def localize(value, old=None):
    """Resolve pinned paths after a project move without changing any identity."""
    if isinstance(value, list):
        for item in value:
            localize(item, old)
    elif isinstance(value, dict):
        if 'path' in value and 'digest' in value and isinstance(value['path'], str):
            src = value['path']
            if old and src.startswith(old + '\\'):
                path = PureWindowsPath(src)
                require(path.is_absolute() and '..' not in path.parts, 'Non-canonical project record')
                value['path'] = str(B.PAIR.ROOT.parent) + src[len(old):]
            elif not old and '\\.boom\\' in src:
                path = PureWindowsPath(src)
                require(path.is_absolute() and '..' not in path.parts and path.parts.count('.boom') == 1,
                        'Non-canonical cache record')
                value['path'] = str(B.PAIR.ROOT.joinpath(*path.parts[path.parts.index('.boom') + 1:]))
        for item in value.values():
            localize(item, old)
    return value


def original_domain(sources, ns, inventory):
    ref = ns['base_prefix']
    prefix = read(ref)
    localize(prefix, CAP.M.STATIC.B._project_root(prefix['base']['batch']))
    for key in ('batch', 'plan'):
        prefix['base'][key] = str(B.PROVIDER.cache_path(prefix['base'][key], B.PAIR.ROOT))
    CAP.M.STATIC.B.checked_prefix(ref, prefix)
    sources.base = prefix['base']
    localize(sources.summary)
    require(checked(prefix['base']['batch_summary']) == checked(inventory['batch']),
            'Unrelated original batch')
    return prefix


def reserve(folder, build, actual, old, factory, sources, prefix, scope):
    return reserve_records(folder, build, actual, old, factory, sources, prefix, scope,
                           factory['namespace'], [factory['record']])


def reserve_records(folder, build, actual, old, factory, sources, prefix, scope, previous, records):
    _, bank = factory['units']
    first = old['type_capacity']
    require(records and [r['type_id'] for r in records] == list(range(first, first + len(records))),
            'Noncontiguous callback identities')
    parent = dict(verified=True, linked=build['linked'], inputs_before_after_equal=build['inputs_before_after_equal'],
                  root_spans=scope['total_spans'], actual_build=actual['actual_build'], actual_PE=actual['actual_PE'],
                  candidate_proof=actual['actual_PE'], full_game_ready=False)
    inputs = []
    for record in records:
        name = 'record.json' if len(records) == 1 else f"record-{record['type_id']}.json"
        inputs.append(dict(record_ref=write(folder / name, record), record=record,
                           class_bytes=checked(record['class_file']).read_bytes()))
    span = dict(factory['renderer']['failure_root_span'], assembly=bank['assembly'])
    namespace = CAP.namespace(write(folder / 'parent.json', parent), parent, previous, old, old['base_prefix'],
                              prefix, inputs, dict(mode='contiguous', spans=[span]), sources=sources)
    require(namespace['new_normal_additions'] == records and namespace['old_type_capacity'] == records[0]['type_id']
            and namespace['planned_root_spans'] == scope['total_spans'] + 1,
            'Unexpected callback or root allocation')
    return namespace


def context(observation, proposal, factory):
    actual = read(observation)
    build = read(actual['actual_build'])
    pe = read(actual['actual_PE'])
    prior = read(build['parent'])
    earlier = read(build['parent_PE'])
    runtime = read(build['runtime_adaptation'])
    inventory = read(read(build['translation'])['inventory'])
    old = read(factory['namespace'])
    require(proposal['verified'] and proposal['parent'] == actual['actual_build'] == pe['actual_build']
            and proposal['coff']['verified'] and not proposal['runtime_metadata_installed']
            and not any(proposal[k] or factory[k] for k in B.FLAGS)
            and actual['verified'] and build['verified'] and build['linked'] and build['development_only']
            and build['inputs_before_after_equal'] and build['EXE'] == pe['EXE']
            and pe['verified'] and pe['complete_named_relocation_closure']
            and factory['verified'] and factory['namespace'] == prior['namespace']
            and earlier['verified'] and earlier['actual_build'] == build['parent'] == inventory['image']
            and earlier['EXE'] == prior['EXE'] and earlier['complete_named_relocation_closure']
            and earlier['root_scope']['total_spans'] == prior['root_span_count'] == old['planned_root_spans'],
            'Unrelated runtime metadata generation')
    installed = {obj['path']: obj for obj in build['objects']}
    owners = {u['role']: u for u in prior['changed_units'] if installed.get(u['object']['path']) == u['object']}
    require(all(owners[k]['complete_COFF_equal'] for k in (ENTRY, MHRM, DISPATCH, TRACE))
            and factory['trace']['replaced_object'] == owners[TRACE]['object'], 'Unverified metadata owners')
    prepared = read(owners[MHRM]['proof'])
    require(prepared['verified'] and prepared['namespace'] == prior['namespace']
            and owners[DISPATCH]['proof'] == owners[MHRM]['proof'], 'Different member and dispatch epochs')
    return build, actual, runtime, inventory, old, earlier['root_scope'], owners, prepared


def register_roots(folder, entry, namespace, factory, scope, ml):
    code, bank = factory['units']
    for unit in (code, bank):
        INC.check_pair(unit, ml)
    require(entry['role'] == ENTRY and entry['projected_sha256'] == entry['assembly']['digest']['sha256']
            and entry['complete_COFF_equal'] and bank['role'] == 'failure-roots'
            and code['role'] in ('factory', 'factories')
            and (code['role'] == 'factories' or len(namespace['new_normal_additions']) == 1),
            'Unexpected root registration inputs')
    plan, proofs, inverse = ROOTS.project(entry, namespace, code, dict(bank, canonical_assembly=bank['assembly']), scope)
    text, detail = plan.pop('text'), plan['detail']
    span, = namespace['new_failure_root_spans']
    require(detail['total_spans'] == namespace['planned_root_spans'] == scope['total_spans'] + 1
            and detail['selected_cells'] == scope['selected_cells'] + span['count']
            and proofs[0]['qualified_cell_aliases'] == proofs[1]['qualified_cell_aliases'],
            'Unexpected physical failure bank')
    names, refs = B.COFF.link_symbols(checked(entry['object']))
    require(span['symbol'] not in refs, 'Failure root already registered')
    unit = Q.pair_adapter(folder, ENTRY, text, names, refs | {span['symbol']}, ml)
    unit.update(previous=entry['object'], original_assembly=entry['assembly'])
    return dict(verified=True, unit=unit, plan=plan, physical=proofs, inverse=inverse, **B.FLAGS)


def member_source(member_pairs, namespace, owner):
    pairs = read(member_pairs)
    source = read(pairs['source'])
    require(pairs['verified'] and pairs['namespace'] == namespace and source['verified']
            and owner['object'] in [u['object'] for u in pairs['units'] if u['role'] == MHRM]
            and owner['streamed_pair']['normalized_sha256'] == B.PAIR._normalized(checked(owner['object'])),
            'Missing original member assembly')
    data = checked(source['pre_member_MHRM_base']).read_bytes()
    for ref in [*source['pre_member_MHRM_recipes'], source['components']]:
        recipe = read(ref)['components']['MHRM']
        data = MEMBERS.materialize('MHRM', data, recipe)
    require(sha256(data).hexdigest() == recipe['assembly_sha256'] == owner['projected_sha256'],
            'Member assembly recipe no longer identifies the physical owner')
    return data


def host_row(row):
    lines = row.splitlines()
    require(len(lines) == 4 and lines[1] == lines[3] == ' QWORD 0'
            and all(re.fullmatch(r' DWORD [0-9]+(,[0-9]+)*', lines[i]) for i in (0, 2)),
            'Expected an original 64-byte member row')
    first, second = [[int(n) for n in lines[i][7:].split(',')] for i in (0, 2)]
    require(len(first) == 8 and len(second) == 4 and second[1] == 1
            and all(v < (1 << 32) for v in first + second), 'Wrong original host or member layout')
    return dict(DWORDs=first + second, complete_64_byte_source=row, pointer_QWORDs=[0, 0])


def declarations(folder, actual, sources, record, namespace, owner, data):
    contract = record['contract']
    require(LIB._static(contract) and contract['interface']['name'] == 'java/util/function/Consumer'
            and not contract['captures'], 'Expected an observed static reference consumer')
    loader = contract['host']['origin']['loader']
    host = contract['host']['class_id']
    require(sources.classes[host]['origin'] == contract['host']['origin'], 'Different host Class')
    wanted = {host, contract['implementation_member']['class_id'], *record['type']['ancestors']}
    types, arrays = {}, {}
    descriptors = contract['sam_arguments'] + contract['implementation_arguments'] + contract['instantiated_arguments']
    for desc in sorted(set(descriptors + ['Ljava/lang/Object;'])):
        require(Q.SOURCE.reference(desc), 'Expected reference type')
        typ = sources.ty(loader, desc)
        types[desc] = typ['id']
        if desc.startswith('['):
            arrays[typ['id']] = typ
        else:
            wanted.add(typ['id'])
    text = data.decode('ascii')
    host_data = host_row(TABLE.table_rows(text, 'mhmm_classes LABEL BYTE', 4, {host})[host])
    ranges = TABLE.table_rows(text, 'mhmm_class_method_ranges LABEL DWORD', 1, wanted)
    originals = []
    for cid in sorted(wanted):
        cls = sources.classes[cid]
        blob = sources.files.read(cls)
        raw = sources.raw(cls)
        first, count = map(int, ranges[cid].strip().removeprefix('DWORD ').split(','))
        require(count == len(raw.methods) and cls['method_ids'] == list(range(first, first + count))
                and cls['origin']['sha256'] == sha256(blob).hexdigest(), 'Different original method range')
        originals.append(dict(type_id=cid, name=raw.name, class_file=save_bytes(folder / f'original-{cid}.class', blob),
                              origin=cls['origin'], current_method_UID_range=[first, count]))
    facts = dict(LINK.sam_declarations(sources, contract), type_ids=types, original_host_ClassRows64=host_data,
                 current_MHRM_object=owner['object'], current_MHRM_source_SHA256=owner['projected_sha256'])
    proof = dict(verified=True, namespace=namespace, actual_parent=actual['actual_build'],
                 per_record={str(record['type_id']): facts}, original_classes=originals,
                 original_array_types=list(arrays.values()), original_host_ClassRows64={str(host): host_data},
                 original_runtime_type_index=sources.summary['runtime_metadata']['index'])
    raw = Q.SOURCE.I.Source(checked(record['class_file']).read_bytes())
    constants = {raw.class_name(i) for i, item in enumerate(raw.cp) if item and item[0] == 7}
    bindings = {record['contract']['generated_name']: record['type_id']}
    for name in sorted(constants - bindings.keys()):
        other = sources.ty(loader, name) if name.startswith('[') else sources.lookup(loader, name)
        require(other['name'] == name, 'Different declared class')
        bindings[name] = other['id']
    require(LIB.check_bindings(record, bindings, proof) == bindings, 'Different generated Class constants')
    return proof, bindings


def restore_runtime(folder, prepared, namespace, owners, member_data):
    machine = read(prepared['runtime_pairs'])
    meta = read(machine['source'])
    require(machine['verified'] and meta['verified'] and machine['namespace'] == meta['namespace'] == namespace,
            'Different retained runtime namespace')
    physical = {unit['role']: unit for unit in machine['units']}
    trace = read(machine['trace'])
    trace_unit, = trace['units']
    require(trace['verified'] and trace['namespace'] == namespace and trace_unit['role'] == TRACE
            and trace_unit['projected_sha256'] == physical[TRACE]['projected_sha256'],
            'Different physical trace assembly')
    physical[TRACE] = trace_unit
    inputs = {}
    for row in meta['units']:
        role = row['role']
        current = owners[role]
        require(current['object'] == physical[role]['object'] and current['complete_COFF_equal']
                and current['projected_sha256'] == row['projected_digest']['sha256'] and role not in inputs,
                'Wrong physical runtime component ' + role)
        checked(current['object'])
        data = checked(row['original_assembly']).read_bytes().decode('utf8')
        recipe = read(row['delta'])
        previous = DELTA.apply(role, data, recipe)
        require(DELTA.apply(role, previous, recipe, reverse=True) == data, 'Wrong retained Source inverse')
        saved = save_bytes(folder / (role + '.asm'), previous.encode('utf8'))
        require(saved['digest'] == row['projected_digest'], 'Wrong component projection')
        inputs[role] = dict(current, assembly=saved)
    require(set(inputs) == physical.keys() and set(inputs) == set(CAP.M.STATIC.B.ROLES),
            'Runtime roles do not cover the current profile')
    inputs[MHRM] = dict(owners[MHRM], assembly=save_bytes(folder / 'members.asm', member_data))
    return inputs, meta


def project_runtime(sources, prefix, old, new, units, normal, selection, factory):
    resolver = INHERITED.Resolution(normal, sources.summary['runtime_metadata']['index'], selection)
    checks = []

    def rows(edit, records, declarations, tables, original):
        require(original == normal and not checks, 'Ambiguous dispatch projection')
        needed = RECEIVERS.required_tables(records, selection, resolver)
        relevant = {t['id']: t for t in tables if t['id'] in needed}
        require(relevant.keys() == needed.keys() and all(
            relevant[tid] == selection['selected_dispatch_tables'][str(tid)] for tid in relevant),
                'Different original dispatch selection')
        for uid, decl in declarations.items():
            method = resolver.methods.get(uid)
            require(method and all(method[k] == decl[k] for k in ('UID', 'holder', 'name', 'descriptor', 'access')),
                    'Member range or declaration mismatch')
        groups, review = RECEIVERS.project(sources, records, selection, {DISPATCH: edit}, resolver,
                                           read_class=sources.files.read)
        checks.append(review)
        return groups[DISPATCH]

    blobs = [checked(record['class_file']).read_bytes() for record in new['new_normal_additions']]
    with sources.archive_scope():
        plans, model = CAP.project_units(sources.summary, prefix, old, new, blobs, units, normal,
                                         sources=sources, raw_reader=Q.SOURCE.I, dispatch_rows=rows)
    require(len(checks) == 1 and {p['role'] for p in plans} == set(units) - {MHRM}
            and len(plans) == len(units) - 1, 'Incomplete runtime or receiver plan')
    trace, = [p for p in plans if p['role'] == TRACE]
    require(sha256(trace['text'].encode('utf8')).hexdigest() == factory['trace']['projected_sha256'],
            'Callback trace projection differs from the paired input')
    return plans, model, checks[0], resolver.cases


def method_bodies(sources, work, factory):
    """Return only original entry/body pairs bound to the checked Class and assembly inputs."""
    methods = {m['UID']: m for m in work['replay']['original_methods']}
    units = {u['UID']: u for u in work['paired']['units']}
    require(work['replay']['verified'] and work['paired']['complete_COFF_equal']
            and len(methods) == len(units) == len(factory['guarded_methods'])
            and len(methods) == len(work['replay']['original_methods']) == len(work['paired']['units'])
            and units.keys() == methods.keys() == {u['UID'] for u in factory['guarded_methods']},
            'Different original callback methods')
    procs = {}
    for u in factory['guarded_methods']:
        uid = u['UID']
        method, raw = methods[uid], units[uid]
        data = checked(raw['assembly']).read_bytes().replace(b'\r\n', b'\n')
        require(raw['object'] == u['raw'] and sha256(data).hexdigest() == method['assembly_SHA256']
                and method['Class_SHA256'] == sources.classes[method['Class']]['origin']['sha256'],
                'Unpaired original method')
        spans = B.SPANS.procedure_spans(data)
        require(spans.keys() == {f'boom_m{uid}', f'boom_m{uid}_body'}, 'Wrong procedure ownership')
        procs.update({name: data[a:b].decode('ascii') for name, (a, b) in spans.items()})
    return methods, procs


def selected_methods(runtime, sources, work, dispatch, factory):
    """Bind new Java entries, dispatch code and receiver tables without modifying the parent selection."""
    profile = B._load('boom-aot-runtime')
    adapters = B._load('original-call-adapter-selection')
    previous = Q.PATCH.restore(read(runtime['selection']), read=read)
    methods, procs = method_bodies(sources, work, factory)
    retired = set(dispatch['closure']['retire'])
    _, selection = profile.selection_patch(runtime, methods, procs, retired, sources.classes, previous=previous)
    calls = dispatch['sites']
    adapter = adapters.select(sources, selection, list(methods.values()), calls['exports'])
    changes = adapter['additions']
    require(dispatch['verified'] and not dispatch['receiver_pruning']
            and changes['selected_dispatch_sites'] == calls['sites']
            and changes.get('selected_dispatch_tables', {}) == {k: t for k, t in calls['tables'].items()
                                                                if t['id'] not in calls['retained_tables']}
            and set(adapter['procedures']) == set(calls['exports'])
            and all(calls['assembly'].count(text) == 1 for text in adapter['procedures'].values()),
            'Inconsistent callback dispatch additions')
    for key, entries in changes.items():
        require(selection[key].keys().isdisjoint(entries), 'Callback selection collision')
        selection[key] = {**selection[key], **entries}
    current = Q.PATCH.create(runtime['selection'], selection, read=lambda _: previous)
    require(Q.PATCH.restore(current, read=lambda _: previous) == selection and not current['pending']
            and set(current['retired']) == retired, 'Unverified callback selection change')
    return current, selection


def verify_unchanged_procedures(before, after):
    """Callback metadata may add rows but must not edit any existing procedure."""
    old = B.SPANS.procedure_spans(before)
    current = B.SPANS.procedure_spans(after)
    require(old.keys() == current.keys() and all(
        before[start:end] == after[current[name][0]:current[name][1]] for name, (start, end) in old.items()),
        'Metadata edit changed a procedure')


def retain_delta(folder, role, anchor, prior, before, after):
    base = checked(anchor).read_bytes().decode('utf8')
    step, delta = DELTA.advance(role, base, read(prior), before, after)
    require(delta and DELTA.apply(role, after, step, reverse=True) == before
            and DELTA.apply(role, base, delta) == after, 'Unverified runtime change')
    return dict(original_assembly=anchor, delta=write(folder / (role + '.json'), delta),
                projected_digest=delta['result'], transition=write(folder / (role + '-step.json'), step))


def record_runtime(folder, plans, meta, units, factory):
    old = {row['role']: row for row in meta['units']}
    output, same, guards = [], [], {}
    for row in plans:
        role, text = row['role'], row.pop('text')
        unit, prior = units[role], old[role]
        require(row['exact_complete_source_inverse'] and row['original_assembly'] == unit['assembly']
                and row['replaced_object'] == unit['object'], 'Wrong metadata owner')
        before = checked(unit['assembly']).read_bytes().decode('utf8')
        if before == text:
            same.append(role)
            output.append(prior)
            if role in meta['guard_inputs']:
                guards[role] = meta['guard_inputs'][role]
            continue
        verify_unchanged_procedures(before, text)
        row.update(retain_delta(folder, role, prior['original_assembly'], prior['delta'], before, text))
        if role == TRACE:
            require(row['projected_digest']['sha256'] == factory['trace']['projected_sha256'],
                    'Different callback frame directory')
        if role in meta['guard_inputs']:
            original = meta['guard_inputs'][role]
            base = checked(original['raw_base']).read_bytes().decode('utf8')
            previous = DELTA.apply(role + '-raw', base, read(original['raw_delta']))
            raw, policy = MEMBERS.before_guards(previous.encode('utf8'), before.encode('utf8'),
                                                 text.encode('utf8'), original['policy'])
            change = retain_delta(folder, role + '-raw', original['raw_base'], original['raw_delta'],
                                  previous, raw.decode('utf8'))
            guards[role] = dict(raw_base=original['raw_base'], raw_delta=change['delta'],
                                transition=change['transition'], policy=policy)
        output.append(row)
    require(guards.keys() == meta['guard_inputs'].keys() and not set(same) & {DISPATCH, TRACE, 'runtime-rows'},
            'Missing callback runtime binding')
    return dict(verified=True, units=output, unchanged_roles=same, guard_inputs=guards,
                all_previous_procedures_exact=True, **B.FLAGS)


def prepare(output, observation, increment, factory_ref, methods, dispatch_ref):
    """Materialize the new namespace, root entry and exact deltas against the active assembly image."""
    factory, proposal = read(factory_ref), read(increment)
    work, dispatch = read(methods), read(dispatch_ref)
    build, actual, runtime, inventory, old, scope, owners, prepared = context(observation, proposal, factory)
    ml = runtime['assembler']
    require(ml == work['inputs'][1] and proposal['verified'] and factory['closure']['all_imports_resolved']
            and proposal['symbol_owners'][factory['record']['contract']['binding_label']] == factory['units'][0]['object']
            and all(proposal['symbol_owners'][n] == unit['object']
                    for unit in factory['guarded_methods'] + dispatch['units'] for n in unit['exports']),
            'Different physical callback candidate')
    output.mkdir()
    sources = Q.Sources(inventory)
    try:
        prefix = original_domain(sources, old, inventory)
        new = reserve(output, build, actual, old, factory, sources, prefix, scope)
        namespace = write(output / 'namespace.json', new)
        roots = register_roots(output, owners[ENTRY], new, factory, scope, ml)
        root_ref = write(output / 'roots.json', roots)
        print('new callback namespace', new['type_capacity'], new['method_capacity'],
              'root spans', new['planned_root_spans'], flush=True)
        data = member_source(prepared['member_pairs'], factory['namespace'], owners[MHRM])
        normal, bindings = declarations(output, actual, sources, factory['record'], namespace, owners[MHRM], data)
        change, selection = selected_methods(runtime, sources, work, dispatch, factory)
        with tempfile.TemporaryDirectory(dir=output, prefix='inputs-') as scratch:
            units, meta = restore_runtime(Path(scratch), prepared, factory['namespace'], owners, data)
            plans, model, review, cases = project_runtime(sources, prefix, old, new, units, normal, selection, factory)
            print('metadata', len(plans), 'receiver tables', len(review['tables']), 'inherited', len(cases), flush=True)
            changes = record_runtime(output, plans, meta, units, factory)
        print('verified runtime deltas', len(changes['units']), 'unchanged', changes['unchanged_roles'], flush=True)
        return write(output / 'verification.json', dict(changes, namespace=namespace,
                     previous_namespace=factory['namespace'], parent=actual['actual_build'], observation=observation,
                     increment=increment, factory=factory_ref, methods=methods, dispatch=dispatch_ref,
                     normal_proof=write(output / 'normal.json', normal), bindings=bindings, roots=root_ref,
                     selection=write(output / 'selection.json', change), model=write(output / 'model.json', model),
                     dispatch_review=write(output / 'receivers.json', review), inherited=cases,
                     previous_pairs=prepared['runtime_pairs'], previous_members=prepared['member_pairs'],
                     assembler=ml, runtime_metadata_installed=False))
    finally:
        sources.close()
