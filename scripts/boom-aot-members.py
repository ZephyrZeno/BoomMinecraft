"""Prepare original and generated frame, reflection and method-handle tables for a BoomAOT callback."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile


spec = spec_from_file_location('member_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
P = B._load('boom-aot-runtime')
R = B._load('boom-aot-registration')
G = B._load('normal-lambda-mixed-stack-trace-source')
PROFILE = R.CAP.PROFILE
BATCH = B._load('normal-lambda-batch-members-source')
TARGETS = B._load('normal-lambda-method-tables')
VIRTUAL = B._load('method-handle-virtual-source')
T = B._load('boom-aot-tables')
STACK_COFF = B._load('stack-trace-coff')
TARGET_COFF = B._load('method-handle-call-target-coff')
VIRTUAL_COFF = B._load('normal-lambda-coupled-coff')
VIRTUAL_ROLE, REFLECTION = 'mhn-source-bound-virtual-identity-directory', 'normal-Methods-capacity'
ROLES = {'NMTH': REFLECTION, 'MHRM': R.MHRM, 'MHCT': P.DIRECTORY}
SYMBOLS = {P.ROM: [STACK_COFF.POOL], P.DIRECTORY: [TARGET_COFF.POOL, TARGET_COFF.ROWS],
           REFLECTION: ['boom_normal_method_pool'], R.MHRM: ['boom_mhn_method_pool'],
           VIRTUAL_ROLE: ['boom_mhn_virtual_pool', 'boom_mhn_virtual_rows', 'boom_mhn_virtual_selectors']}
read, write, checked, require = B.read, B.write, B.checked, B.require


def reflection_history(data, components):
    """Check every byte edit and output digest without expanding historical 200 MiB files into strings."""
    digest = sha256(data).hexdigest()
    code = data[data.index(b'\n.code\n') + 1:]
    for ref in components:
        recipe = read(ref)['components']['NMTH']
        patch = recipe['patch']
        require(recipe['kind'] == 'NMTH' and recipe['format'] is None and patch['edits'] and patch['base'] == digest,
                'Wrong predecessor in reflection history')
        boundary = len(data) - len(code)
        source = memoryview(data)
        chunks = []
        cursor = 0
        for edit in patch['edits']:
            at = edit['offset']
            old, new = edit['before'].encode('ascii'), edit['after'].encode('ascii')
            require(type(at) is int and cursor <= at <= boundary - len(old) and source[at:at + len(old)] == old,
                    'Overlapping or unmatched reflection edit')
            chunks.extend((source[cursor:at], new))
            cursor = at + len(old)
        data = b''.join([*chunks, source[cursor:]])
        digest = sha256(data).hexdigest()
        require(digest == recipe['assembly_sha256'] == patch['output'] and data.endswith(b'\n' + code),
                'Stale reflection directory')
    return data


def virtual_history(state):
    seen, tails = set(), []
    while True:
        ref = state['MHVR_delta']
        require(ref['path'] not in seen, 'Cyclic virtual method history')
        seen.add(ref['path'])
        part = read(ref)
        tails.append(part)
        if 'MHVR_before' in state:
            rows = read(state['MHVR_before'])['rows']
            break
        state = read(state['previous_MHVR'])
    for part in reversed(tails):
        rows.extend(part['rows'])
        require(len(rows) == part['original_method_capacity'], 'Missing virtual method identities')
    return dict(tails[0], rows=rows)


def reflection_source(state, owner):
    recipe = read(owner['assembly_recipe'])
    raw, guarded = [read(recipe['pairs'][k]) for k in ('raw', 'guarded')]
    policy = owner['policy']
    require(recipe['verified'] and raw['verified'] and guarded['verified'] and recipe['role'] == REFLECTION
            and recipe['namespace'] == state['namespace'] and guarded['object'] == owner['object']
            and raw['policy'] == recipe['policy'] == guarded['policy'] == policy
            and raw['components'] == guarded['components'] == recipe['components']
            and recipe['components'][-1] == state['components'] and guarded['source'] == state['pre_member_NMTH_base'],
            'Different reflection component history')
    before = checked(raw['source']).read_bytes()
    base = checked(guarded['source']).read_bytes()
    marker = b'\n.code\n'
    boundary = base.index(marker)
    require(before.index(marker) == boundary and before[:boundary] == base[:boundary]
            and P.GUARDS.STACK.project(before, policy['sites'])[0] == base, 'Reflection guard base differs')
    installed = reflection_history(base, recipe['components'])
    original = installed[:installed.index(marker)] + before[boundary:]
    require(P.GUARDS.STACK.project(original, policy['sites']) == (installed, policy)
            and owner['projected_sha256'] == policy['projected_sha256']
            and len(installed) == state['assembly_bytes']['NMTH'], 'Unmatched installed reflection source')
    return installed, original


def frame_source(folder, prior, namespace, sources, prefix, methods, trace, rom, count):
    """Project visible and hidden frames in order against the same physical owner."""
    with tempfile.TemporaryDirectory(dir=folder, prefix='frames-') as path:
        trace_unit = dict(role=R.TRACE, assembly=R.save_bytes(Path(path) / 'trace.asm', trace))
        rows = P.TRACE.original_trace_rows(trace.decode('ascii'), list(methods))
        contracts = P.frame_contracts(rows, methods, sources.classes, sources.files.read)
        plan, originals = P.STE.project(rom, contracts)
        require(plan['exact_complete_source_inverse'] and plan['replaced_object'] == rom['object']
                and plan['detail']['old_rows'] == count and plan['detail']['added_UIDs'] == sorted(methods),
                'Unexpected original frame cohort')
        for record in namespace['new_normal_additions']:
            require(PROFILE.verify_contract(sources, record['contract']), 'Unverified generated frame contract')
        api = PROFILE.private_module(G, M=PROFILE)
        generated, proof = api.qualify_records(namespace, trace_unit, sources.summary['class_literals']['index'],
                                               sources=sources, prefix=prefix, prior=prior)
        stage = R.save_bytes(Path(path) / 'stage.asm', plan['text'].encode('ascii'))
        appended, queue = G.append(dict(rom, assembly=stage), generated)
        require(proof['actual_generated_Class_Trace_and_frames_qualified'] and proof['generated_origins_preserved']
                and appended['exact_complete_source_inverse'] and appended['replaced_object'] == rom['object']
                and queue == generated, 'Unverified generated frames')
    records = originals + generated
    text = appended.pop('text')
    transition = G.retain(P.original_text(rom), text, [r['uid'] for r in records])
    require(transition['old_rows'] == count and transition['new_rows'] == count + len(records),
            'Missing or unexpected stack trace entries')
    return text, dict(records=records, transition=transition, trace_sha256=sha256(trace).hexdigest(),
                      original_count=len(originals), generated_count=len(generated))


def promote(runtime, record, target, methods, procs):
    patch = read(record['selection'])
    require(patch['previous_source'] == runtime['selection'], 'Wrong selected method baseline')
    selection = P.PATCH.restore(patch, read=lambda ref: P.PATCH.restore(read(ref), read=read))
    state = runtime['directory']
    before = P.original_text(target)
    model = read(state['model'])
    require(target['projected_sha256'] == state['candidate_sha256'] and state['counts'] == model['row_counts'],
            'Unverified call target baseline')
    candidate, promoted, proof = P.READY.project(before, model, selection, list(methods.values()), procs)
    require([row['UID'] for row in proof['promoted']] == sorted(methods)
            and promoted['row_counts']['ready'] == model['row_counts']['ready'] + len(methods),
            'Unmatched original method promotions')
    return candidate, promoted, {k: proof[k] for k in ('promoted', 'previous_SHA256', 'candidate_SHA256',
                                                       'added_imports', 'old_row_counts', 'row_counts')}


def member_bindings(files, records, void):
    """Resolve each descriptor under the declaring host's loader before sharing a type ID."""
    require(records, 'Empty generated member cohort')
    bindings = {}
    for record in records:
        plan = record['contract']
        host, interface = plan['host'], plan['interface']
        loader = host['origin']['loader']
        methods = record['methods']
        require(files.classes[host['class_id']]['origin'] == host['origin']
                and [m['name'] for m in methods] == ['<init>', '$capture', plan['sam_name']]
                and methods[1]['descriptor'] == plan['factory_descriptor']
                and methods[2]['descriptor'] == plan['sam_descriptor'], 'Different callback host or member order')
        needed = {'Ljava/lang/Object;', 'V'}
        for method in methods:
            args, result = BATCH.R.descriptor_types(method['descriptor'])
            needed.update([*args, result])
        for name in sorted(needed):
            if len(name) == 1:
                row = files.type_names.get(('bootstrap', name))
                require(row and row['kind'] == 0 and row['name'] == name and row['defining_loader'] == 'bootstrap',
                        'Unresolved primitive descriptor')
            else:
                row = files.ty(loader, name)
                expected = name[1:-1] if name.startswith('L') else name
                require(row['name'] == expected and row['kind'] in (1, 2, 3), 'Mismatched reference descriptor')
            ident = row['id']
            require(type(ident) is int and ident >= 0 and files.types[ident] == row
                    and bindings.setdefault(name, ident) == ident, 'Descriptor resolves to conflicting types')
        expected = 'L' + interface['name'] + ';'
        require(bindings['V'] == void and bindings['Ljava/lang/Object;'] == record['object_constructor']['class_id']
                and expected in needed and bindings[expected] == interface['class_id']
                and BATCH.R.descriptor_types(plan['factory_descriptor'])[1] == expected,
                'Wrong Object, void or functional interface binding')
    return bindings


def member_model(state, files, prefix, prior, namespace, assemblies):
    nest = read(state['nestmate_proof'])
    cls = files.lookup('bootstrap', 'java/lang/invoke/InnerClassLambdaMetafactory')
    require(cls['origin'] == nest['original_factory_Class']
            and sha256(files.files.read(cls)).hexdigest() == nest['original_factory_Class_SHA256'],
            'Unrelated lambda class factory proof')
    void = read(state['original_descriptor_types'])['bindings']['V']
    records = namespace['new_normal_additions']
    descriptors = member_bindings(files, records, void)
    model = PROFILE.members(files, records, namespace, assemblies, descriptors, nest, prefix=prefix, prior=prior)
    require(model['constructors_excluded_from_NMTH_and_MHCT'] and len(model['members']) == 3 * len(records)
            and len(model['MHCT_rows']) == len(model['NMTH_rows']) == 2 * len(records)
            and [row['UID'] for row in model['MHCT_rows']] == [m['id'] for r in records for m in r['methods'][1:]],
            'Unexpected callback declaration shape')
    return model, descriptors


def physical_owners(build, runtime, state):
    plan = read(runtime['guard_plan'])
    parent = read(build['parent'])
    owners = {unit['role']: unit for unit in parent['changed_units'] if unit['role'] in (VIRTUAL_ROLE, R.MHRM, REFLECTION)}
    owners.update({unit['role']: unit for unit in plan['protected_units'] if unit['role'] in (P.DIRECTORY, P.ROM)})
    require(owners.keys() == SYMBOLS.keys() and plan['verified'] and state['roles'] == ROLES
            and runtime['parent'] == build['parent'] and state['namespace'] == parent['namespace'],
            'Inconsistent physical method owner generations')
    for role, owner in owners.items():
        require(build['objects'].count(owner['object']) == 1 and owner['complete_COFF_equal'],
                'Missing or repeated physical owner for ' + role)
        if role in (P.DIRECTORY, P.ROM):
            R.INC.check_pair(owner, runtime['assembler'])
        else:
            require(B.PAIR._normalized(checked(owner['object'])) == owner['streamed_pair']['normalized_sha256'],
                    'Wrong physical method-table object')
    return owners


def project(folder, record, namespace, factory, files, prefix, prior, owners, state, runtime, trace):
    methods, procs = R.method_bodies(files, read(record['methods']), factory)
    frames, frame_proof = frame_source(folder, prior, namespace, files, prefix, methods, trace,
                                       owners[P.ROM], runtime['frames']['detail']['new_rows'])
    require(frame_proof['trace_sha256'] == factory['trace']['projected_sha256'], 'Different callback trace rows')
    calls, targets, promoted = promote(runtime, record, owners[P.DIRECTORY], methods, procs)
    print('prepared frames', len(frame_proof['records']), 'promoted', len(methods), flush=True)
    reflection, raw = reflection_source(state, owners[REFLECTION])
    members = R.member_source(record['previous_members'], record['previous_namespace'], owners[R.MHRM])
    sources = dict(NMTH=reflection.decode('ascii'), MHRM=members.decode('ascii'), MHCT=calls)
    model, bindings = member_model(state, files, prefix, prior, namespace, sources)
    patch = R.MEMBERS.MEMBERS.project(model, sources)
    texts = {}
    for kind, source in sources.items():
        text = R.MEMBERS.MEMBERS.materialize(kind, source, patch['components'][kind])
        require(R.MEMBERS.MEMBERS.restore(kind, text, patch['components'][kind]) == source,
                'Changed member directory prefix')
        R.verify_unchanged_procedures(source, text)
        texts[ROLES[kind]] = text
    _, policy = R.MEMBERS.before_guards(raw, reflection, texts[REFLECTION].encode('ascii'), owners[REFLECTION]['policy'])
    virtual = virtual_history(state)
    require(sha256(VIRTUAL.render(virtual)[0].encode('ascii')).hexdigest() == owners[VIRTUAL_ROLE]['projected_sha256'],
            'Wrong predecessor method identities')
    identities, calls = TARGETS.project(namespace, model, virtual, targets, sources['NMTH'], texts[REFLECTION],
                                        factory['units'][0]['exports'])
    P.READY.validated_prefix(texts[P.DIRECTORY], calls)
    texts[VIRTUAL_ROLE] = VIRTUAL.render(identities)[0]
    texts[P.ROM] = frames
    proof = dict(components=write(folder / 'components.json', patch), projection=write(folder / 'model.json', model),
                 previous_members=record['previous_members'], bindings=bindings, frames=frame_proof,
                 promoted=promoted, new_virtual_rows=identities['rows'][len(virtual['rows']):],
                 new_target_rows=calls['rows'][len(targets['rows']):], counts=calls['row_counts'],
                 normal_methods=identities['normal_method_rows'], reflection_policy=policy)
    print('prepared method directories', len(identities['rows']), len(calls['rows']), proof['normal_methods'], flush=True)
    return texts, proof, virtual, identities, calls


def verify_objects(units, proof, virtual, identities, calls):
    def obj(role, key='object'):
        return T.Object(checked(units[role][key]).read_bytes())

    frames = STACK_COFF.verify(obj(P.ROM, 'previous'), obj(P.ROM), proof['frames']['records'])
    targets = TARGET_COFF.verify(obj(P.DIRECTORY), calls)
    count = VIRTUAL_COFF.virtual(obj(VIRTUAL_ROLE), identities, virtual)
    require(frames['verified'] and frames['total'] == proof['frames']['transition']['new_rows']
            and targets['ready'] == proof['counts']['ready'] and count == identities['original_method_capacity'],
            'Incomplete directory coverage')
    return dict(frames=frames, targets=targets, virtual_rows=count)


def assemble(folder, machine_ref, *, materialize, streamed, reserve_bytes):
    """Resolve the bulk-translated ROM and call targets together with the inherited reflection owners."""
    machine = read(machine_ref)
    record = read(machine['source'])
    build = read(record['parent'])
    runtime = read(build['runtime_adaptation'])
    inventory = read(read(build['translation'])['inventory'])
    namespace = read(record['namespace'])
    factory = read(record['factory'])
    pairs = read(record['previous_members'])
    state = read(pairs['source'])
    require(machine['verified'] and record['verified'] and state['verified'] and pairs['verified']
            and not any(machine[k] or record[k] for k in B.FLAGS)
            and machine['namespace'] == record['namespace'] and machine['assembler'] == runtime['assembler']
            and state['namespace'] == pairs['namespace'] == factory['namespace'] == record['previous_namespace']
            and namespace['new_normal_additions'] == [factory['record']] and machine['trace'] == factory['trace']['object'],
            'Wrong physical runtime for method directories')
    owners = physical_owners(build, runtime, state)
    trace, = [row for row in record['units'] if row['role'] == R.TRACE]
    folder.mkdir()
    files = R.Q.Sources(inventory)
    try:
        prior = read(record['previous_namespace'])
        prefix = R.original_domain(files, prior, inventory)
        with files.archive_scope():
            texts, proof, virtual, identities, calls = project(folder, record, namespace, factory, files, prefix,
                                                               prior, owners, state, runtime, materialize(trace))
    finally:
        files.close()
    units = {}
    for role in SYMBOLS:
        policy = proof['reflection_policy'] if role == REFLECTION else None
        unit = streamed(folder, machine['assembler'], role, texts.pop(role).encode('ascii'), owners[role]['object'],
                        reserve_bytes=reserve_bytes, policy=policy)
        require(not unit['add_exports'] and not unit['removed_imports'], 'Unrelated change to method owners')
        units[role] = unit
        print('paired member', role, unit['object']['digest']['size'], flush=True)
    evidence = verify_objects(units, proof, virtual, identities, calls)
    previous = read(machine['guards'])
    plan = P.GUARDS.compose(previous, list(units.values()), required_roles=set(SYMBOLS), additions=[])
    plan.pop('selection')
    require(plan['sites'] == previous['sites'] and len(plan['objects']) == len(previous['objects']),
            'Method directory guard coverage changed')
    return write(folder / 'verification.json', dict(verified=True, source=machine_ref, units=list(units.values()),
                 guards=write(folder / 'guards.json', dict(plan, verified=True)), proof=proof, coff=evidence,
                 symbols=SYMBOLS, runtime_metadata_installed=False, **B.FLAGS))


def member_requirements(record, factory, namespace, members):
    """Derive the only new imports that can follow from this exact method cohort."""
    original = sorted(u['UID'] for u in factory['guarded_methods'])
    callback = factory['record']
    generated = [m['id'] for m in callback['methods']]
    proof = members['proof']
    frames = proof['frames']
    promoted = proof['promoted']['promoted']
    targets, imports = set(), set()
    require(members['verified'] and not any(members[k] for k in B.FLAGS) and not members['runtime_metadata_installed']
            and namespace['new_normal_additions'] == [callback] and members['symbols'] == SYMBOLS
            and proof['previous_members'] == record['previous_members']
            and frames['trace_sha256'] == factory['trace']['projected_sha256']
            and [row['uid'] for row in frames['records']] == original + generated
            and [row['UID'] for row in promoted] == original
            and len(set(original + generated)) == len(original) + len(generated),
            'Unrelated or incomplete method directories')
    for row in promoted:
        uid = row['UID']
        before, after = row['old_row'], row['new_row']
        name = f'boom_m{uid}'
        require(before[0] == uid and before[3] in (0, 2) and before[4:] == [None, name if before[3] else None]
                and after == before[:3] + [1, name, None], 'Unrelated pending or ready target')
        if before[3] == 0:
            imports.add(name)
        targets.add(name)
    methods = callback['methods']
    require([m['name'] for m in methods] == ['<init>', '$capture', 'accept']
            and proof['new_target_rows'] == [[m['id'], callback['type_id'], m['access'] & 0x1dff,
                                             1, f"boom_m{m['id']}", None] for m in methods[1:]]
            and proof['new_virtual_rows'] == [[uid, callback['type_id'], i, 0, 0, 0]
                                              for i, uid in enumerate(generated)], 'Wrong generated method rows')
    imports.update(r[4] for r in proof['new_target_rows'])
    targets.update(imports)
    expected = {role: set() for role in SYMBOLS}
    expected[P.ROM] = {f'boom_trace_method{uid}' for uid in original + generated}
    expected[P.DIRECTORY] = imports
    require(targets <= {s for u in [*factory['guarded_methods'], *factory['units']] for s in u['exports']},
            'No paired entry for a method handle target')
    return expected


def audit(member_ref, machine_ref, machine, record, build, factory, namespace):
    members = read(member_ref)
    units = {u['role']: u for u in members['units']}
    expected = member_requirements(record, factory, namespace, members)
    require(members['source'] == machine_ref and units.keys() == SYMBOLS.keys() and len(units) == len(members['units']),
            'Wrong physical method components')
    previous = read(machine['guards'])
    plan = P.GUARDS.compose(previous, members['units'], required_roles=set(SYMBOLS), additions=[])
    plan.pop('selection')
    require(dict(plan, verified=True) == read(members['guards']) and plan['sites'] == previous['sites'],
            'Unexpected method guard composition')
    proof, evidence = members['proof'], members['coff']
    pairs = read(record['previous_members'])
    state = read(pairs['source'])
    runtime = read(build['runtime_adaptation'])
    owners = physical_owners(build, runtime, state)
    edits = read(proof['components'])['components']
    model = read(proof['projection'])
    require(evidence['frames']['verified'] and evidence['frames']['total'] == proof['frames']['transition']['new_rows']
            and evidence['frames']['retained'] == runtime['frames']['detail']['new_rows']
            and evidence['frames']['added'] == len(proof['frames']['records'])
            and evidence['virtual_rows'] == model['new_method_capacity'] == namespace['method_capacity']
            and evidence['targets']['rows'] == model['baseline']['MHCT_rows'] + len(proof['new_target_rows'])
            and evidence['targets']['ready'] == proof['counts']['ready']
            and proof['normal_methods'] == model['baseline']['normal_method_rows'] + len(model['NMTH_rows'])
            and all(units[role]['projected_sha256'] == edits[k]['assembly_sha256'] for k, role in ROLES.items())
            and units[P.ROM]['projected_sha256'] == proof['frames']['transition']['after_SHA256'],
            'Different member source and machine evidence')
    changes, required = [], dict.fromkeys(expected[P.ROM], machine['trace'])
    for role, unit in units.items():
        require(owners[role]['object'] == unit['previous'] and not unit['add_exports'] and not unit['removed_imports']
                and unit['add_imports'] == sorted(expected[role]), 'Unexpected binding change for ' + role)
        pair = unit['streamed_pair']
        policy = proof['reflection_policy'] if role == REFLECTION else None
        require(unit['complete_COFF_equal'] and pair['assembler_sha256'] == machine['assembler']['digest']['sha256']
                and unit['projected_sha256'] == pair['projected_sha256']
                and unit['object']['digest']['sha256'] == pair['object_sha256'][0]
                and B.PAIR._normalized(checked(unit['object'])) == pair['normalized_sha256'] == pair['paired_sha256']
                and policy == unit.get('policy'), 'Different member object')
        names, refs = B.COFF.link_symbols(checked(unit['previous']))
        require(set(SYMBOLS[role]) <= names and expected[role].isdisjoint(refs)
                and (not policy or (policy['projected_sha256'] == unit['projected_sha256']
                                     and P.GUARDS.STACK.HELPER.decode('ascii') in refs)),
                'Unexpected member predecessor')
        required.update(dict.fromkeys(SYMBOLS[role], unit['object']))
        changes.append(dict(role=role, object=unit['object'], complete_COFF_equal=True, exports=names,
                            imports=refs | expected[role]))
    return members, changes, required
