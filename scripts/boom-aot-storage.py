"""Synchronize a callback's Unsafe allocation, static field and lexical Class directories."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack


spec = spec_from_file_location('storage_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
X = B._load('boom-aot-members')
C = B._load('normal-lambda-coupled-tables')
R, P, T = X.R, X.P, X.T
EDIT = B._load('normal-lambda-runtime-append-source')
STATIC = 'source-bound-static-Unsafe-directory'
ALLOCATE = 'unsafe-allocate-instance-readonly-pool-index'
LEXICAL = R.MEMBERS.LEXICAL
SYMBOLS = {STATIC: ['boom_unsafe_static_pool', 'boom_unsafe_static_rows'],
           ALLOCATE: ['boom_unsafe_allocate_instance_pool', 'boom_unsafe_allocate_instance_index'],
           **{role: [layout[0]] for role, layout in LEXICAL.items()}}
read, write, checked, require = B.read, B.write, B.checked, B.require


def allocation_model(base, rows, capacity):
    """Derive every physical slot from the actual RuntimeRow40, preserving holes."""
    result = C.ALLOCATE.project(rows, type_capacity=capacity, source_epoch=base['source_epoch'],
                                namespace_token=base['namespace_token'], type_IDs=base['type_IDs'],
                                pointers={int(k): v for k, v in base['pointer_fields'].items()},
                                ABI=dict(pool_symbol=base['pool_symbol'], pool_magic=0x50494155,
                                         pool_abi=1, pool_bytes=192))
    result['pointer_fields'] = {str(k): v for k, v in result['pointer_fields'].items()}
    require(0 < base['type_capacity'] <= capacity and len(base['index']) == base['type_capacity']
            and result['index'][:base['type_capacity']] == base['index']
            and result['normal_runtime_rows'] - base['normal_runtime_rows'] == capacity - base['type_capacity'],
            'Unexpected retained allocation slots or missing layouts')
    return result


def storage_models(record, members, namespace, owners, materialize):
    coupled = read(owners[STATIC]['proof'])
    base_ref, = [ref for ref in coupled['inputs'] if Path(ref['path']).parts[-2:] == ('base-tables', 'verification.json')]
    base = read(base_ref)
    require(coupled['verified'] and base['verified'] and base['source'] == coupled['previous']
            and owners[STATIC]['proof'] == owners[ALLOCATE]['proof']
            and coupled['namespace'] == record['previous_namespace'] == namespace['old_namespace']
            and coupled['member_pairs'] == record['previous_members']
            and all(owners[unit['role']]['object'] == unit['object'] for unit in coupled['units']),
            'Unrelated storage and allocation owners')
    rows, = [unit for unit in record['units'] if unit['role'] == 'runtime-rows']
    dispatch, = [unit for unit in record['units'] if unit['role'] == R.DISPATCH]
    old_count = namespace['old_runtime_rows']
    prior = read(record['previous_namespace'])
    base_model = read(base['models']['UAIP'])
    runtime, span = C.ALLOCATE.runtime_rows(materialize(rows).decode('ascii'), row_count=namespace['runtime_rows'],
                                             type_capacity=namespace['type_capacity'], rows_symbol=base_model['rows_symbol'])
    require(len(runtime) == namespace['runtime_rows'] and old_count == coupled['runtime_rows'] == prior['runtime_rows']
            and base_model['type_capacity'] == prior['old_type_capacity']
            and base_model['original_runtime_row_count'] == prior['old_runtime_rows'], 'Different RuntimeRow40 generation')
    previous = dict(UAIP=allocation_model(base_model, runtime[:old_count], namespace['old_type_capacity']),
                    UFST=read(coupled['static_model']), MHVR=X.virtual_history(read(coupled['source'])))
    for kind, role in (('UAIP', ALLOCATE), ('UFST', STATIC), ('MHVR', X.VIRTUAL_ROLE)):
        require(sha256(C.render(kind, previous[kind]).encode('ascii')).hexdigest() == owners[role]['projected_sha256'],
                'Different retained table ' + kind)
    require(previous['UFST']['source_sha256'] == owners[R.DISPATCH]['projected_sha256']
            and previous['UFST']['root_cells'] == coupled['static_cells'], 'Stale storage bindings')
    proof = members['proof']
    tail = dict(previous['MHVR'], original_Class_count=namespace['type_capacity'],
                original_method_capacity=namespace['method_capacity'], normal_method_rows=proof['normal_methods'],
                rows=proof['new_virtual_rows'])
    models = C.project_callbacks(previous, namespace, old_count, tail, read(record['selection']),
                                 dispatch['projected_digest']['sha256'])
    virtual, = [u for u in members['units'] if u['role'] == X.VIRTUAL_ROLE]
    require(sha256(C.render('MHVR', models['MHVR']).encode('ascii')).hexdigest() == virtual['projected_sha256']
            and models['UAIP'] == allocation_model(previous['UAIP'], runtime, namespace['type_capacity'])
            and models['UFST']['rows'] == previous['UFST']['rows']
            and models['UFST']['root_cells'] == previous['UFST']['root_cells'], 'Different allocation or storage projection')
    return models['UAIP'], models['UFST'], runtime, span


def lexical_predecessor(role, owner, view, prior, last):
    anchor = view['lexical_units'][role]
    prior_step = read(view['lexical'])[role]
    require(view['verified'] and anchor['assembly']['digest']['sha256'] == anchor['projected_sha256']
            and prior_step['plan']['replaced_object'] == anchor['object']
            and last['plan']['replaced_object'] == owner['previous']
            and view['namespace'] == prior['old_namespace'], 'Different lexical directory history')
    source = R.MEMBERS.lexical(role, checked(anchor['assembly']).read_bytes(), read(view['namespace']), prior_step)
    before = R.MEMBERS.lexical(role, source, prior, last)
    require(sha256(before).hexdigest() == owner['projected_sha256'],
            'Mismatched lexical table predecessor')
    return before


def append_lexical(role, owner, before, namespace):
    """Append one absent lexical relation for each consecutive generated class."""
    pool, magic, label, empty = LEXICAL[role]
    start, end = namespace['old_type_capacity'], namespace['type_capacity']
    count = end - start
    require(0 < start < end <= 0x100000 and count == len(namespace['new_normal_additions']),
            'Invalid lexical class range')
    ref = dict(digest=dict(size=len(before), sha256=sha256(before).hexdigest()))
    edit = EDIT.Edit(dict(owner, assembly=ref), original=before)
    edit.replace(f'{pool} DWORD {magic},1,{start},32', f'{pool} DWORD {magic},1,{end},32', 'New Class capacity')
    index = edit.text.index(label + ' LABEL BYTE\n') + len(label + ' LABEL BYTE\n')
    for _ in range(start * empty.count(b'\n')):
        index = edit.text.index('\n', index) + 1
    after = edit.text[index:index + 80]
    edit.replace(after, empty.decode('ascii') * count + after, 'No lexical Class attributes')
    plan = edit.plan()
    text = plan.pop('text')
    require(plan.pop('original_assembly') == ref and plan['replaced_object'] == owner['object']
            and plan['exact_complete_source_inverse'], 'Unverified lexical table change')
    R.verify_unchanged_procedures(before.decode('ascii'), text)
    data = text.encode('ascii')
    receipt = dict(plan=plan, sha256=sha256(data).hexdigest(), length=len(data), append_offset=index, rows=count)
    require(R.MEMBERS.lexical(role, before, namespace, receipt) == data, 'Wrong lexical directory insertion')
    return data, receipt


def check_lexical(role, old, current, capacity, *, added=1):
    """Read the directory bytes and compare every existing row and its relocation."""
    pool, magic, label, _ = LEXICAL[role]

    def directory(obj, size):
        part, pos = obj.location(pool, 16)
        row, = [r for r in obj.symbols.values() if r[0] == label]
        require(obj.data(pool, 0, 16) == pack('<4I', int(magic[:-1], 16), 1, size, 32)
                and row[2:] == (part['id'], 0, 3) and row[1] >= pos + 16, 'Wrong lexical header or rows')
        start = row[1]
        end = start + size * 32
        refs, pointers = [], []
        for at, kind, width, target in obj.relocations(part):
            if target == row:
                pointers.append((at, kind, width))
            if start <= at < end:
                require((kind, width) == (1, 8) and at + 8 <= end, 'Invalid lexical row pointer')
                refs.append((at - start, target[0]))
        require(len(pointers) == 1 and pointers[0][1:] == (1, 8) and pos < pointers[0][0] < start
                and not any(obj.bytes(part, pointers[0][0], 8)), 'Detached lexical rows')
        return obj.bytes(part, start, size * 32), refs

    require(type(added) is int and 0 < added < capacity, 'Invalid lexical row count')
    old_rows, old_refs = directory(old, capacity - added)
    rows, refs = directory(current, capacity)
    require(rows == old_rows + pack('<II3Q', 0, 0xffffffff, 0, 0, 0) * added and refs == old_refs,
            'Changed lexical relationships or unexpected new owner')
    return dict(rows=capacity, retained_relocations=len(refs))


def current_owners(record, build):
    parent = read(build['parent'])
    keys = SYMBOLS.keys() | {R.DISPATCH, X.VIRTUAL_ROLE}
    owners = {u['role']: u for u in parent['changed_units'] if u['role'] in keys}
    require(owners.keys() == keys and record['previous_namespace'] == parent['namespace']
            and all(u['complete_COFF_equal'] and build['objects'].count(u['object']) == 1 for u in owners.values()),
            'Unverified or replaced storage component')
    return owners


def assemble(folder, member_ref, *, materialize, streamed, reserve_bytes):
    members = read(member_ref)
    machine = read(members['source'])
    record = read(machine['source'])
    build = read(record['parent'])
    namespace, prior = read(record['namespace']), read(record['previous_namespace'])
    require(all(row['verified'] and not row['runtime_metadata_installed'] and not any(row[k] for k in B.FLAGS)
                for row in (members, machine, record))
            and record['namespace'] == machine['namespace'] and machine['assembler'] == record['assembler']
            and members['proof']['previous_members'] == record['previous_members'], 'Different method or storage inputs')
    callback, = namespace['new_normal_additions']
    raw = R.Q.SOURCE.I.Source(checked(callback['class_file']).read_bytes())
    require(raw.name == callback['contract']['generated_name'] and not raw.attrs and not raw.fields
            and not namespace['new_reference_fields'] and not namespace['new_scalar_fields'],
            'Expected a callback without lexical attributes or fields')
    owners = current_owners(record, build)
    allocation, static, rows, span = storage_models(record, members, namespace, owners, materialize)
    pairs = read(record['previous_members'])
    state = read(pairs['source'])
    view = read(state['previous_member_patches'])
    last = read(pairs['lexical'])
    folder.mkdir()
    inputs = {STATIC: C.render('UFST', static).encode('ascii'), ALLOCATE: C.render('UAIP', allocation).encode('ascii')}
    lexical, results, units = {}, {}, []
    require(namespace['old_type_capacity'] == prior['type_capacity'], 'Different lexical predecessor')
    for role in LEXICAL:
        before = lexical_predecessor(role, owners[role], view, prior, last[role])
        inputs[role], lexical[role] = append_lexical(role, owners[role], before, namespace)
    for role, data in inputs.items():
        previous = owners[role]['object']
        unit = streamed(folder, machine['assembler'], role, data, previous, reserve_bytes=reserve_bytes)
        require(not unit['add_imports'] and not unit['add_exports'] and not unit['removed_imports'],
                'Changed storage dependencies')
        obj = T.Object(checked(unit['object']).read_bytes())
        if role == STATIC:
            results[role] = X.VIRTUAL_COFF.static(obj, static)
        elif role == ALLOCATE:
            results[role] = X.VIRTUAL_COFF.allocation(obj, allocation, rows)
        else:
            results[role] = check_lexical(role, T.Object(checked(previous).read_bytes()), obj, namespace['type_capacity'])
        units.append(unit)
        print('paired storage', role, results[role], flush=True)
    previous = read(members['guards'])
    plan = P.GUARDS.compose(previous, units, required_roles=set(SYMBOLS), additions=[])
    plan.pop('selection')
    require(plan['sites'] == previous['sites'] and len(plan['objects']) == len(previous['objects']),
            'Storage guard coverage changed')
    return write(folder / 'verification.json', dict(verified=True, source=member_ref, units=units, counts=results,
                 guards=write(folder / 'guards.json', dict(plan, verified=True)), lexical=lexical, runtime_span=span,
                 static_root_cells=static['root_cells'], dispatch_sha256=static['source_sha256'],
                 offset=allocation['index'][-1], runtime_metadata_installed=False, **B.FLAGS))


def audit(storage_ref, member_ref, machine, record, build, namespace):
    storage = read(storage_ref)
    members = read(member_ref)
    owners = current_owners(record, build)
    previous = read(members['guards'])
    units = {u['role']: u for u in storage['units']}
    counts = storage['counts']
    dispatch, = [u for u in machine['units'] if u['role'] == R.DISPATCH]
    parent = read(build['parent'])
    require(storage['source'] == member_ref and storage['verified'] and not storage['runtime_metadata_installed']
            and not any(storage[k] for k in B.FLAGS) and units.keys() == counts.keys() == SYMBOLS.keys()
            and len(units) == len(storage['units']) and counts[ALLOCATE] == namespace['type_capacity']
            and storage['offset'] == 40 * namespace['old_runtime_rows']
            and storage['dispatch_sha256'] == dispatch['projected_sha256']
            and storage['static_root_cells'] == parent['ordinary_static_roots']
            and counts[STATIC] == read(owners[STATIC]['proof'])['counts']['UFST']
            and all(counts[k]['rows'] == namespace['type_capacity']
                    and storage['lexical'][k]['sha256'] == units[k]['projected_sha256'] for k in LEXICAL),
            'Different allocation, static or lexical projection')
    plan = P.GUARDS.compose(previous, storage['units'], required_roles=set(SYMBOLS), additions=[])
    plan.pop('selection')
    require(dict(plan, verified=True) == read(storage['guards']) and plan['sites'] == previous['sites'],
            'Wrong storage guard composition')
    changed, required = [], {}
    for role, unit in units.items():
        pair = unit['streamed_pair']
        require(unit['previous'] == owners[role]['object'] and unit['complete_COFF_equal']
                and unit['projected_sha256'] == pair['projected_sha256'] and not unit.get('policy')
                and pair['assembler_sha256'] == machine['assembler']['digest']['sha256']
                and pair['object_sha256'][0] == unit['object']['digest']['sha256']
                and pair['paired_sha256'] == pair['normalized_sha256'] == B.PAIR._normalized(checked(unit['object']))
                and not unit['add_imports'] and not unit['add_exports'] and not unit['removed_imports'],
                'Unexpected storage symbol change')
        names, refs = B.COFF.link_symbols(checked(unit['previous']))
        require(set(SYMBOLS[role]) <= names, 'Missing storage symbols')
        required.update(dict.fromkeys(SYMBOLS[role], unit['object']))
        changed.append(dict(role=role, object=unit['object'], complete_COFF_equal=True, exports=names, imports=refs))
    return storage, changed, required
