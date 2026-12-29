"""Update allocation indices, static bindings and lexical Class tables after receiver expansion."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('allocation_source', Path(__file__).with_name('boom-aot-demand-static.py'))
F = module_from_spec(spec)
spec.loader.exec_module(F)
B, S, C, Z = F.B, F.S, F.CACHE, F.Z
R, T = S.R, S.T
D = B._load('boom-aot-demand-roots')
read, write, checked, require = B.read, B.write, B.checked, B.require


def verify_source(unit, kind, model):
    data = S.C.render(kind, model).encode('ascii')
    require(unit['complete_COFF_equal'] and sha256(data).hexdigest() == unit['projected_sha256']
            and unit['streamed_pair']['normalized_sha256'] == B.PAIR._normalized(checked(unit['object'])),
            'Unverified previous ' + kind + ' object')


def static_source(prior, storage, proposal, receivers, ns, objects):
    """Only class and field capacity and the bound assembly digest change after appending receivers."""
    batch = proposal['static']
    fact = batch['fields']
    dispatch = storage['unit']
    owner, = [u for u in receivers['units'] if u['role'] == R.DISPATCH] or [dispatch]
    require(prior['root_cells'] == batch['roots_before'] and prior['field_capacity'] == ns['old_field_capacity']
            and prior['type_capacity'] == ns['old_type_capacity']
            and fact['root_cells'] == batch['roots_after'] == receivers['counters']['boom_probe_static_root_count']
            and batch['dispatch_sha256'] == dispatch['projected_sha256']
            and (owner == dispatch or owner['previous'] == dispatch['object'])
            and objects.count(owner['object']) == 1 and owner['complete_COFF_equal']
            and len(fact['records']) == len(fact['additions']),
            'Different class storage, receiver or static root generation')
    previous = F.ADMIT.STATIC.extend_bindings(prior, fact['additions'], root_cells=fact['root_cells'],
                                              source_sha256=batch['dispatch_sha256'])
    verify_source(batch['unit'], 'UFST', previous)
    obj = T.Object(checked(batch['unit']['object']).read_bytes())
    require(S.X.VIRTUAL_COFF.static(obj, previous) == batch['rows'], 'Unrelated static field table')
    return dict(previous, type_capacity=ns['type_capacity'], field_capacity=ns['field_capacity'],
                source_sha256=owner['projected_sha256'])


def allocation_source(prior, old_rows, types, ns):
    source, = [r for r in types['sources'] if r['role'] == Z.ROWS]
    unit, = [r for r in types['units'] if r['role'] == Z.ROWS]
    require(unit['complete_COFF_equal'] and unit['projected_sha256'] == source['projected_digest']['sha256'],
            'Different runtime row assembly')
    runtime, span = S.C.ALLOCATE.runtime_rows(Z.materialize(source).decode('ascii'), row_count=ns['runtime_rows'],
                                            type_capacity=ns['type_capacity'], rows_symbol=prior['rows_symbol'])
    require(runtime[:len(old_rows)] == old_rows and len(old_rows) == ns['old_runtime_rows']
            and [r['type_id'] for r in runtime[len(old_rows):]] == [g['type_id'] for g in ns['new_normal_additions']],
            'Allocation must preserve the runtime row prefix')
    model = S.allocation_model(prior, runtime, ns['type_capacity'])
    require(model['index'][ns['old_type_capacity']:] == [40 * i for i in range(len(old_rows), len(runtime))],
            'Wrong allocation row offsets')
    return model, runtime, span


def prepare(folder, member_ref):
    members = read(member_ref)
    receivers = read(members['receivers'])
    types = read(receivers['types'])
    roots = read(types['roots'])
    old = read(roots['previous_namespace'])
    ns = D.restore(old, read(roots['namespace_delta']))
    build = read(read(roots['observation'])['actual_build'])
    audit = read(build['callback_audit'])
    metadata = read(audit['metadata'])
    record = read(metadata['source'])
    previous = read(members['guards'])
    proposal = read(roots['proposal'])
    factory = read(proposal['factory'])
    storage = read(read(factory['initializers'])['storage'])
    current = read(audit['storage'])
    ml = proposal['assembler']
    require(all(v['verified'] for v in (members, receivers, types, roots, build, audit, metadata, record,
                                        previous, proposal, factory, storage, current))
            and not any(v[k] for v in (members, receivers, types, roots, proposal) for k in B.FLAGS)
            and current['source'] == members['previous_members'] == audit['members']
            and storage['metadata'] == audit['metadata'] and storage['dispatch'] == factory['dispatch']
            and record['assembler'] == ml and record['namespace'] == audit['namespace'] == roots['previous_namespace']
            and build['EXE'] == proposal['previous_image'] and not members['runtime_metadata_installed']
            and members['virtual_rows'] == ns['method_capacity'], 'Different member or storage proposal')
    D.exact_group(factory['group'], proposal, ns)
    records = ns['new_normal_additions']
    for g in records:
        raw = R.Q.SOURCE.I.Source(checked(g['class_file']).read_bytes())
        require(raw.name == g['contract']['generated_name'] and not raw.attrs
                and len(raw.fields) == len(g['layout']['fields']), 'Unsupported lexical attributes')
    reserve = 2 << 30
    if shutil.disk_usage(folder.parent).free < reserve + (64 << 20):
        return dict(deferred='disk_space', required_bytes=reserve + (64 << 20), **B.FLAGS)
    active = {u['role']: u for u in current['units']}
    owners = S.current_owners(record, read(record['parent']))
    require(len(active) == len(current['units']) and active.keys() == S.SYMBOLS.keys() and all(
            u['previous'] == owners[k]['object'] and u['complete_COFF_equal']
            and build['objects'].count(u['object']) == 1 for k, u in active.items()), 'Storage owner mismatch')
    allocation, static, rows, _ = S.storage_models(record, read(audit['members']), old, owners, Z.materialize)
    verify_source(active[S.ALLOCATE], 'UAIP', allocation)
    verify_source(active[S.STATIC], 'UFST', static)
    require(all(previous['objects'].count(u['object']) == 1 for u in types['units']), 'Missing type directory')
    allocation, rows, span = allocation_source(allocation, rows, types, ns)
    static = static_source(static, storage, proposal, receivers, ns, previous['objects'])
    inputs = {S.STATIC: S.C.render('UFST', static).encode('ascii'),
              S.ALLOCATE: S.C.render('UAIP', allocation).encode('ascii')}
    pairs = read(record['previous_members'])
    state = read(pairs['source'])
    view, last = read(state['previous_member_patches']), read(pairs['lexical'])
    prior = read(record['previous_namespace'])
    lexical, counts, units = {}, {}, []
    for role in S.LEXICAL:
        anchor = S.lexical_predecessor(role, owners[role], view, prior, last[role])
        before = R.MEMBERS.lexical(role, anchor, old, current['lexical'][role])
        require(sha256(before).hexdigest() == active[role]['projected_sha256'], 'Different installed lexical table')
        inputs[role], lexical[role] = S.append_lexical(role, active[role], before, ns)
    folder.mkdir()
    for role, data in inputs.items():
        old_obj = (proposal['static']['unit'] if role == S.STATIC else active[role])['object']
        require(previous['objects'].count(old_obj) == 1, 'Missing projected storage owner')
        unit = C.streamed(Z, folder, ml, role, data, old_obj, reserve_bytes=reserve)
        if 'deferred' in unit:
            return unit
        require(not unit['add_imports'] and not unit['add_exports'] and not unit['removed_imports'],
                'Unrelated storage symbol change')
        obj = T.Object(checked(unit['object']).read_bytes())
        if role == S.STATIC:
            counts[role] = S.X.VIRTUAL_COFF.static(obj, static)
        elif role == S.ALLOCATE:
            counts[role] = S.X.VIRTUAL_COFF.allocation(obj, allocation, rows)
        else:
            counts[role] = S.check_lexical(role, T.Object(checked(old_obj).read_bytes()), obj,
                                          ns['type_capacity'], added=len(records))
        units.append(unit)
        print('verified allocation directory', role, counts[role], flush=True)
    guards = S.P.GUARDS.compose(previous, units, required_roles=set(S.SYMBOLS), additions=[])
    guards.pop('selection')
    require(guards['sites'] == previous['sites'] and len(guards['objects']) == len(previous['objects']),
            'Changed guard coverage during allocation')
    return write(folder / 'verification.json', dict(verified=True, members=member_ref, previous_storage=audit['storage'],
                 units=units, counts=counts, lexical=lexical, runtime_span=span, dispatch_sha256=static['source_sha256'],
                 static_root_cells=static['root_cells'], offsets=allocation['index'][ns['old_type_capacity']:],
                 guards=write(folder / 'guards.json', dict(guards, verified=True)), runtime_metadata_installed=False,
                 **B.FLAGS))
