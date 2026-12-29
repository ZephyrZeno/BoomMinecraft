"""Assemble and verify the proposed callback metadata using the pinned ML64 toolchain."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('metadata_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
R = B._load('boom-aot-registration')
STREAM = B._load('stream-assembly-pair')
INC = R.INC
TABLES = B._load('boom-aot-tables')
GLOBALS, ROWS, CLASSES = 'runtime-globals', 'runtime-rows', 'Class-identities-and-names'
GUARDS = INC.GUARDS
LINK = INC.LINK
read, write, checked, artifact, require = B.read, B.write, B.checked, B.artifact, B.require


def materialize(unit):
    role = unit['role']
    base = checked(unit['original_assembly']).read_bytes().decode('utf8')
    patch = read(unit['delta'])
    text = R.DELTA.apply(role, base, patch)
    require(patch['result'] == unit['projected_digest'] and R.DELTA.apply(role, text, patch, reverse=True) == base,
            'Different proposed metadata source')
    return text.encode('utf8')


def streamed(folder, ml, role, source, previous, *, reserve_bytes, policy=None, retire=()):
    if retire:
        require(role in (B.BANKS.CTOR_BANK, B.BANKS.ORDINARY_BANK) and not policy
                and sorted(set(retire)) == list(retire), 'Only explicit diagnostic entries can be retired')
    path = folder / role
    digest = sha256(source).hexdigest()
    outputs, pair = STREAM.build(checked(ml), path, source, expected_sha256=digest,
                                 object_budget=previous['digest']['size'] + (4 << 20),
                                 reserve_bytes=reserve_bytes, timeout=480, replay=True)
    obj = R.save_bytes(path / 'actual.obj', outputs[0])
    require(pair['assembler_sha256'] == ml['digest']['sha256'] and pair['projected_sha256'] == digest
            and pair['normalized_sha256'] == pair['paired_sha256'] == B.PAIR._normalized(checked(obj))
            and obj['digest']['sha256'] == pair['object_sha256'][0]
            and sha256(outputs[1]).hexdigest() == pair['object_sha256'][1],
            'Incomplete independent assembly of ' + role)
    del outputs
    old_names, old_refs = B.COFF.link_symbols(checked(previous))
    names, refs = B.COFF.link_symbols(checked(obj))
    require(old_names - names == set(retire) and (not retire or names < old_names and refs == old_refs),
            'Unexpected runtime symbol changes in ' + role)
    result = dict(role=role, object=obj, previous=previous, streamed_pair=pair, projected_sha256=digest,
                  complete_COFF_equal=True, add_exports=sorted(names - old_names), add_imports=sorted(refs - old_refs),
                  removed_imports=sorted(old_refs - refs), logs=[artifact(path / (name + '.log'))
                                                                for name in ('actual', 'canonical')])
    if retire:
        result['removed_exports'] = list(retire)
    if policy is not None:
        require(policy['projected_sha256'] == digest and GUARDS.STACK.HELPER.decode('ascii') in refs,
                'Lost existing stack protection')
        result['policy'] = policy
    return result


def assemble(folder, registration, *, reserve_bytes=2 << 30):
    record = read(registration)
    require(record['verified'] and not record['runtime_metadata_installed'] and not any(record[k] for k in B.FLAGS),
            'Expected an uninstalled registration proposal')
    build = read(record['parent'])
    parent = read(build['parent'])
    ml = record['assembler']
    require(ml == read(build['runtime_adaptation'])['assembler'] and build['linked']
            and parent['namespace'] == record['previous_namespace'], 'Wrong physical program or assembler')
    prior = {u['role']: u for u in parent['changed_units']}
    factory = read(record['factory'])
    physical = read(record['increment'])
    plan = read(physical['guards'])
    require(physical['verified'] and physical['coff']['verified'] and not physical['runtime_metadata_installed']
            and physical['coff']['objects'] == len(plan['objects']) and physical['parent'] == record['parent']
            and plan['objects'].count(factory['trace']['object']) == 1,
            'Missing proposed guarded callback input')
    folder.mkdir()
    roots = read(record['roots'])
    entry = roots['unit']
    INC.check_pair(entry, ml)
    require(entry['previous'] == prior[R.ENTRY]['object'], 'Wrong root entry predecessor')
    pairs = [entry]
    retained = []
    for row in record['units']:
        role = row['role']
        previous = prior[role]['object']
        if role == R.TRACE:
            require(factory['trace']['replaced_object'] == previous
                    and factory['trace']['projected_sha256'] == row['projected_digest']['sha256'],
                    'Unrelated paired trace directory')
            INC.check_pair(factory['trace'], ml)
            continue
        require(plan['objects'].count(previous) == 1, 'Missing retained component ' + role)
        if role in record['unchanged_roles']:
            require(row['projected_digest']['sha256'] == prior[role]['projected_sha256'], 'Different retained input')
            retained.append(role)
            continue
        source = materialize(row)
        step = read(row['transition'])
        require(row['replaced_object'] == previous and step['base']['sha256'] == prior[role]['projected_sha256']
                and step['result'] == row['projected_digest'], 'Wrong proposed object successor')
        policy = None
        if role in record['guard_inputs']:
            guard = record['guard_inputs'][role]
            policy = guard['policy']
            original = checked(guard['raw_base']).read_bytes().decode('utf8')
            raw = R.DELTA.apply(role + '-raw', original, read(guard['raw_delta'])).encode('utf8')
            require(GUARDS.STACK.project(raw, policy['sites']) == (source, policy), 'Different stack-protected unit')
        pair = streamed(folder, ml, role, source, previous, reserve_bytes=reserve_bytes, policy=policy)
        pairs.append(pair)
        write(folder / role / 'verification.json', pair)
        print('paired metadata', role, pair['object']['digest']['size'], flush=True)
    require({u['role'] for u in pairs} | set(retained) | {R.TRACE}
            == set(R.CAP.M.STATIC.B.ROLES) | {R.ENTRY}, 'Incomplete physical metadata selection')
    prior_plan = dict(plan, verified=True)
    prepared = GUARDS.compose(prior_plan, pairs, required_roles={u['role'] for u in pairs}, additions=[])
    require(prepared['sites'] == plan['sites'] and len(prepared['objects']) == len(plan['objects']),
            'Lost existing stack checks or objects')
    prepared.pop('selection')
    return write(folder / 'verification.json', dict(verified=True, source=registration, assembler=ml,
                 namespace=record['namespace'], units=pairs, retained=retained, trace=factory['trace']['object'],
                 guards=write(folder / 'guards.json', dict(prepared, verified=True)),
                 runtime_metadata_installed=False, **B.FLAGS))


def directories(record, units, build, parent, roots, namespace, factory):
    """Read physical type, dispatch and GC directories from the candidate objects."""
    def obj(role, key='object'):
        return TABLES.Object(checked(units[role][key]).read_bytes())

    model = read(record['model'])
    review = read(record['dispatch_review'])
    callback = factory['record']
    old = read(build['parent_PE'])['root_scope']
    source = {row['role']: row for row in record['units']}
    require(namespace['new_normal_additions'] == [callback] and roots['unit'] == units[R.ENTRY]
            and namespace['parent_root_spans'] == parent['root_span_count'] == old['total_spans']
            and old['ordinary_static_cells'] == parent['ordinary_static_roots'], 'Wrong root or type predecessor')
    types = TABLES.verify_types(obj(GLOBALS), obj(ROWS), namespace, callback)
    dispatch = obj(R.DISPATCH)
    tables = TABLES.verify_dispatch(dispatch, review, callback, obj(R.DISPATCH, 'previous'))
    detail = roots['plan']['detail']
    spans = [tuple(row) for row in detail['selected_spans']]
    span, = namespace['new_failure_root_spans']
    modules = model['current_Module_capacity_retained']
    loaders = old['Class_module_loader_cells'] - namespace['old_type_capacity'] - modules
    counters = TABLES.ROOTS.verify(obj(R.ENTRY), dispatch, obj(CLASSES), spans,
                                   static_cells=parent['ordinary_static_roots'], type_capacity=namespace['type_capacity'],
                                   loader_cells=loaders, module_cells=modules)
    entry = checked(units[R.ENTRY]['assembly']).read_text('ascii')
    scope = R.ROOTS.SCOPE.read_scope(entry, materialize(source[R.DISPATCH]).decode('utf8'),
                                     materialize(source[CLASSES]).decode('utf8'), counters)
    require(spans[-1] == (span['symbol'], span['count']) and R.ROOTS.SCOPE.selected_spans(entry) == spans
            and scope['total_spans'] == detail['total_spans'] == namespace['planned_root_spans'] == old['total_spans'] + 1
            and scope['selected_cells'] == old['selected_cells'] + span['count']
            and scope['selected_spans'] == old['selected_spans'] + 1, 'Inconsistent root snapshot')
    return dict(types=types, tables=tables, old_receivers=sum(t['previous_rows'] for t in tables.values()),
                root_scope=scope, root_counters=counters)


def changed_inputs(record, machine, factory, namespace, increment, units):
    """Require the old exports and only imports owned by this exact callback."""
    ml = machine['assembler']
    dispatch = read(record['dispatch'])
    additions = factory['guarded_methods'] + dispatch['units'] + factory['units']
    for unit in [increment['retirement'], factory['trace'], *additions]:
        INC.check_pair(unit, ml)
    changed = INC.symbol_units(increment['retirement'], factory['trace'], set(factory['closure']['retire']), additions)
    projected = {row['role']: row for row in record['units']}
    span, = namespace['new_failure_root_spans']
    for role, unit in units.items():
        names, refs = B.COFF.link_symbols(checked(unit['previous']))
        if role == R.ENTRY:
            INC.check_pair(unit, ml)
            require(set(unit['exports']) == names and span['symbol'] not in refs
                    and set(unit['imports']) == refs | {span['symbol']}, 'Wrong physical root references')
            changed.append(unit)
            continue
        pair = unit['streamed_pair']
        source = projected[role]
        require(unit['complete_COFF_equal'] and pair['assembler_sha256'] == ml['digest']['sha256']
                and pair['projected_sha256'] == unit['projected_sha256'] == source['projected_digest']['sha256']
                and unit['previous'] == source['replaced_object']
                and unit['object']['digest']['sha256'] == pair['object_sha256'][0]
                and B.PAIR._normalized(checked(unit['object'])) == pair['normalized_sha256'] == pair['paired_sha256'],
                'Stale physical metadata pair')
        added = set(unit['add_imports'])
        require(not unit['add_exports'] and not unit['removed_imports'] and added.isdisjoint(refs)
                and added <= increment['symbol_owners'].keys(), 'Unexpected callback symbol changes')
        policy = record['guard_inputs'].get(role, {}).get('policy')
        require(unit.get('policy') == policy and (not policy or (policy['projected_sha256'] == unit['projected_sha256']
                and GUARDS.STACK.HELPER.decode('ascii') in refs)), 'Missing retained stack guards')
        # These components preserve all old procedures including previously installed guards.
        changed.append(dict(role=role, object=unit['object'], complete_COFF_equal=True, exports=names, imports=refs | added))
    return changed


def owners(previous, tables, units):
    expected = dict(previous)
    symbols = {
        GLOBALS: ['boom_batch_type_descriptors', 'boom_runtime_type_map'],
        ROWS: ['boom_batch_runtime_rows'],
        CLASSES: ['boom_java_class_root_count', 'boom_java_class_roots'],
        R.ENTRY: ['boom_selected_provider_root_spans', 'boom_selected_provider_root_span_count',
                  'boom_selected_provider_root_cell_count'],
        R.DISPATCH: ['boom_probe_static_root_count', 'boom_probe_static_roots', *tables,
                     *(label.replace('_vtable', '_vrows') for label in tables)],
    }
    for role, names in symbols.items():
        require(expected.keys().isdisjoint(names), 'Conflicting metadata owner')
        expected.update(dict.fromkeys(names, units[role]['object']))
    return expected


def bind_members(folder, machine_ref, *, reserve_bytes=2 << 30):
    members = B._load('boom-aot-members')
    return members.assemble(folder, machine_ref, materialize=materialize, streamed=streamed,
                            reserve_bytes=reserve_bytes)


def bind_storage(folder, members, *, reserve_bytes=2 << 30):
    storage = B._load('boom-aot-storage')
    return storage.assemble(folder, members, materialize=materialize, streamed=streamed,
                            reserve_bytes=reserve_bytes)


def bind_extension(folder, storage, *, reserve_bytes=2 << 30, resume=None):
    extension = B._load('boom-aot-extension')
    return extension.assemble(folder, storage, materialize=materialize, streamed=streamed,
                              reserve_bytes=reserve_bytes, resume=resume)


def verify(machine_ref, *, members=None, storage=None, extension=None, for_link=False):
    """Verify all inputs together. This is still a proposal, never a linked program."""
    require(storage is None or members is not None, 'Storage requires a physical method directory')
    require(extension is None or storage is not None, 'Runtime extension requires verified storage')
    machine = read(machine_ref)
    record = read(machine['source'])
    build = read(record['parent'])
    parent = read(build['parent'])
    namespace = read(record['namespace'])
    factory = read(record['factory'])
    roots = read(record['roots'])
    increment = read(record['increment'])
    old = increment['coff']
    require(all(r['verified'] and not any(r[k] for k in B.FLAGS) for r in (machine, record, increment, factory, roots))
            and all(not r['runtime_metadata_installed'] for r in (machine, record, increment))
            and old['verified'] and not old['linked'] and not old['executed']
            and increment['parent'] == record['parent'] and machine['namespace'] == record['namespace']
            and record['previous_namespace'] == factory['namespace'] == parent['namespace']
            and record['all_previous_procedures_exact'] and machine['trace'] == factory['trace']['object']
            and machine['assembler'] == record['assembler'] == read(build['runtime_adaptation'])['assembler'],
            'Different candidate or runtime source')
    units = {u['role']: u for u in machine['units']}
    roles = set(R.CAP.M.STATIC.B.ROLES) - {R.TRACE} - set(record['unchanged_roles'])
    require(units.keys() == roles | {R.ENTRY} and len(units) == len(machine['units'])
            and machine['retained'] == record['unchanged_roles'], 'Unexpected metadata component set')
    plan = read(machine['guards'])
    previous = read(increment['guards'])
    rebuilt = GUARDS.compose(dict(previous, verified=True), machine['units'], required_roles=set(units), additions=[])
    rebuilt.pop('selection')
    require(dict(rebuilt, verified=True) == plan and plan['sites'] == previous['sites']
            and len(plan['objects']) == old['objects'], 'Unexpected metadata slots or guards')
    evidence = directories(record, units, build, parent, roots, namespace, factory)
    required = owners(increment['symbol_owners'], evidence['tables'], units)
    changed = changed_inputs(record, machine, factory, namespace, increment, units)
    guards = machine['guards']
    if members is not None:
        service = B._load('boom-aot-members')
        receipt, additions, providers = service.audit(members, machine_ref, machine, record, build, factory, namespace)
        require(all(required.get(name, ref) == ref for name, ref in providers.items())
                and units.keys().isdisjoint(service.SYMBOLS), 'Conflicting method directory providers')
        units.update({u['role']: u for u in receipt['units']})
        changed.extend(additions)
        required.update(providers)
        guards = receipt['guards']
        plan = read(guards)
        evidence.update(members=members, method_directories=receipt['coff'])
    if storage is not None:
        service = B._load('boom-aot-storage')
        receipt, additions, providers = service.audit(storage, members, machine, record, build, namespace)
        require(required.keys().isdisjoint(providers) and units.keys().isdisjoint(service.SYMBOLS),
                'Conflicting storage owners')
        units.update({u['role']: u for u in receipt['units']})
        changed.extend(additions)
        required.update(providers)
        guards = receipt['guards']
        plan = read(guards)
        evidence.update(storage=storage, storage_directories=receipt['counts'])
    if extension is not None:
        service = B._load('boom-aot-extension')
        receipt, additions, providers, checks = service.audit(extension, storage, machine_ref)
        require(required.keys().isdisjoint(providers) and units.keys().isdisjoint(u['role'] for u in additions),
                'Conflicting runtime table owners')
        units.update({u['role']: u for u in receipt['units']})
        changed.extend(additions)
        required.update(providers)
        guards = receipt['guards']
        plan = read(guards)
        evidence.update(extension=extension, runtime_tables=checks)
    lines = checked(build['link_response']).read_text('utf8').splitlines()
    exports = [line[8:] for line in lines if line.startswith('/EXPORT:')]
    result = LINK.verify(plan['objects'], build['libraries'], changed, exports, checked=checked, required_owners=required)
    added = sum(len(u.get('add_imports', [])) for u in units.values()) + 1
    definitions = sum(len(row['exports']) for group in evidence.get('runtime_tables', {}).values()
                      for row in group.get('added_symbols', {}).values())
    require(result['verified'] and result['changed_units'] == old['changed_units'] + len(units)
            and result['references'] == old['references'] + added
            and result['definitions'] == old['definitions'] + definitions
            and all(result[k] == old[k] for k in ('imports', 'libraries', 'objects', 'entry_object',
                                                 'export_count', 'executed', 'linked'))
            and all(result['required_owners'][k] == i for k, i in old['required_owners'].items()),
            'Unexpected whole-program metadata changes')
    print('verified callback metadata', result['objects'], 'objects', result['changed_units'], 'changed',
          evidence['old_receivers'], 'old receivers', plan['sites'], 'guards', flush=True)
    receipt = dict(verified=True, metadata=machine_ref, parent=record['parent'], guards=guards,
                   namespace=record['namespace'], symbol_owners=required, coff=result, guard_sites=plan['sites'],
                   runtime_metadata_installed=False, **evidence, **B.FLAGS)
    if for_link:
        require(extension is not None, 'Incomplete runtime directories for callback link')
        return receipt, changed
    return receipt
