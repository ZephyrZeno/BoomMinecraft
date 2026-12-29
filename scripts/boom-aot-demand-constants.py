"""Project constant pools for mixed generated classes and defer the large ROM file to link time."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('demand_pool', Path(__file__).with_name('boom-aot-constant-pool.py'))
K = module_from_spec(spec)
spec.loader.exec_module(K)
B, R, CP = K.B, K.R, K.CP
D, C = B._load('boom-aot-demand-roots'), B._load('boom-aot-demand-cache')
E, Z = B._load('boom-aot-extension'), B._load('boom-aot-metadata')
read, write, checked, require = B.read, B.write, B.checked, B.require


def descriptors(plan, names):
    needed = {'Ljava/lang/Object;', 'L' + plan['host']['name'] + ';', *plan['captures']}
    for key in ('sam', 'instantiated', 'implementation'):
        needed.update(plan[key + '_arguments'])
        needed.add(plan[key + '_result'])
    for name in names - {plan['generated_name']}:
        needed.add(name if name.startswith('[') else 'L' + name + ';')
    return sorted(needed)


def authority(files, records):
    """Resolve descriptors separately for each lookup loader, including those absent from the pool."""
    classes, arrays, proofs, symbols = {}, {}, {}, {}
    for g in records:
        p, key = g['contract'], str(g['type_id'])
        host = files.classes[p['host']['class_id']]
        loader = p['host']['origin']['loader']
        require(key not in proofs and loader == g['origin']['loader'] and p['host']['origin'] == host['origin']
                and R.CAP.site(files, host, p['constant']) == p, 'Different constant pool lookup host')
        raw = R.Q.SOURCE.I.Source(checked(g['class_file']).read_bytes())
        require(raw.name == p['generated_name'], 'Different Class owner')
        names = {raw.class_name(i) for i, item in enumerate(raw.cp) if item and item[0] == 7}
        symbols[key] = {name: CP.BIND.resolve(files, g, name)[0] for name in sorted(names)}
        types = {}
        for desc in descriptors(p, names):
            if len(desc) == 1:
                row = files.type_names.get(('bootstrap', desc))
                require(row and row['kind'] == 0 and row['name'] == desc and row['defining_loader'] == 'bootstrap',
                        'Unresolved primitive constant pool descriptor')
                types[desc] = row['id']
                continue
            require(R.Q.SOURCE.reference(desc), 'Invalid class descriptor')
            row = files.ty(loader, desc)
            i = types[desc] = row['id']
            if desc.startswith('['):
                require(row['kind'] == 3 and row['name'] == desc and arrays.setdefault(i, row) == row,
                        'Inconsistent array class')
                continue
            cls = files.classes[i]
            require(row['name'] == cls['name'] == desc[1:-1], 'Different declaring loader type')
            if i not in classes:
                require(sha256(files.files.read(cls)).hexdigest() == cls['origin']['sha256'],
                        'Different original class bytes')
                classes[i] = dict(type_id=i, name=cls['name'], origin=cls['origin'])
        proofs[key] = dict(R.LINK.sam_declarations(files, p), type_ids=types)
    normal = dict(original_array_types=list(arrays.values()), original_classes=list(classes.values()),
                  per_record=proofs)
    for g in records:
        expected = symbols[str(g['type_id'])]
        require(CP.META.check_bindings(g, expected, normal) == expected, 'Mismatched Class constants')
    return dict(normal, verified=True), symbols


def project(build, prior, ns, before):
    inventory = read(read(build['translation'])['inventory'])
    files = R.Q.Sources(inventory)
    try:
        prefix = R.original_domain(files, prior, inventory)
        with files.archive_scope():
            normal, symbols = authority(files, ns['new_normal_additions'])
            tail, recipe = CP.project(files, prefix, prior, ns, normal, before, checked=checked)
    finally:
        files.close()
    require(recipe['Class_bindings'] == symbols, 'Constant pool and class file resolution disagree')
    return tail, recipe


def restore(proof, parent):
    """Replay and check the compact tail before allocating the linker's complete file."""
    parts, meta = K.rom_parts(checked(parent).read_bytes(), proof['source_ROM'],
                              checked(proof['tail']).read_bytes(), read(proof['recipe']))
    require(proof['parent_object'] == parent and meta == proof['derived_ROM']
            and K.parts_digest(parts) == proof['rom_digest'], 'Different constant pool object on replay')
    return parts


def check_service(unit, assembler, before, after):
    E.physical_symbols(unit, assembler, K.SYMBOLS[K.SERVICE])
    require(unit['role'] == K.SERVICE and unit['assembly']['digest']['sha256'] == unit['projected_sha256']
            and R.INC.GUARDS.STACK.project(checked(unit['raw_assembly']).read_bytes(), unit['policy']['sites'])
            == (checked(unit['assembly']).read_bytes(), unit['policy']), 'Different guarded constant pool source')
    K.service_bytes(E.T.Object(checked(unit['previous']).read_bytes()),
                    E.T.Object(checked(unit['object']).read_bytes()), before, after)


def predecessor(stack_ref, stack, runtime_ref):
    previous = read(stack['guards'])
    if runtime_ref is None:
        return previous
    runtime = read(runtime_ref)
    units = runtime['units']
    require(runtime['verified'] and runtime['stackwalk'] == stack_ref and units
            and not runtime['runtime_metadata_installed'] and not any(runtime[k] for k in B.FLAGS),
            'Different runtime batch before constant pools')
    plan = E.guard_plan(previous, units, [unit['role'] for unit in units])
    require(plan == read(runtime['guards']), 'Reordered or changed runtime batch')
    return plan


def materialize(folder, constants_ref, *, reserve_bytes=1 << 30):
    """Create the combined object and guard plan together in the link workspace."""
    proof = read(constants_ref)
    stack = read(proof['stackwalk'])
    previous = predecessor(proof['stackwalk'], stack, proof.get('runtime'))
    service, parent = proof['service'], proof['parent_object']
    require(proof['verified'] and stack['verified'] and previous['verified']
            and not proof['runtime_metadata_installed'] and not any(proof[k] for k in B.FLAGS)
            and stack['types'] == proof['derived_ROM']['type_capacity']
            and service['role'] == K.SERVICE and previous['objects'].count(parent) == 1
            and previous['objects'].count(service['previous']) == 1, 'Detached ROM or service')
    require(read(proof['previous'])['derived_ROM'] == proof['source_ROM'], 'Different installed ROM dimensions')
    check_service(service, proof['assembler'], proof['source_ROM'], proof['derived_ROM'])
    parts = restore(proof, parent)
    needed = reserve_bytes + proof['rom_digest']['size']
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    folder.mkdir()
    target = folder / 'constants.obj'
    with target.open('xb') as out:
        for block in parts:
            require(out.write(block) == len(block), 'Incomplete constant pool write')
    obj = B.artifact(target)
    require(obj['digest'] == proof['rom_digest'] and B.COFF.link_symbols(checked(obj)) == (set(K.SYMBOLS[K.ROM]), set()),
            'Unexpected readonly pool bytes or symbols')
    rom = dict(role=K.ROM, previous=parent, object=obj, object_digest=proof['rom_digest'],
               complete_COFF_equal=True, complete_byte_stream_digest_equal=True, tail=proof['tail'], recipe=proof['recipe'])
    units = [rom, service]
    guards = E.GUARDS.compose(previous, units, required_roles=set(K.SYMBOLS), additions=[])
    guards.pop('selection')
    require(guards['sites'] == previous['sites'] and len(guards['objects']) == len(previous['objects']),
            'Changed constant pool guard coverage')
    return write(folder / 'verification.json', dict(verified=True, source=constants_ref, units=units,
                 guards=write(folder / 'guards.json', dict(guards, verified=True)), runtime_metadata_installed=False,
                 **B.FLAGS))


def prepare(folder, stack_ref, *, runtime_ref=None):
    stack = read(stack_ref)
    allocation = read(stack['allocation'])
    members = read(allocation['members'])
    receivers = read(members['receivers'])
    roots = read(read(receivers['types'])['roots'])
    build = read(read(roots['observation'])['actual_build'])
    audit = read(build['callback_audit'])
    extension = read(audit['extension'])
    latest = read(extension['details']['constant-pool'])
    proposal = read(roots['proposal'])
    factory = read(proposal['factory'])
    previous = predecessor(stack_ref, stack, runtime_ref)
    require(all(item['verified'] for item in (stack, allocation, members, receivers, roots, build, audit, extension,
                                              latest, proposal, factory, previous))
            and not any(item[k] for item in (stack, allocation, members, roots, proposal) for k in B.FLAGS)
            and allocation['previous_storage'] == extension['source'] == audit['storage']
            and stack['previous'] == extension['details']['stackwalk']
            and members['previous_members'] == audit['members']
            and audit['namespace'] == extension['namespace'] == roots['previous_namespace']
            and build['EXE'] == proposal['previous_image'] and not stack['runtime_metadata_installed']
            and build['development_only'], 'Different constant pool generation')
    ctx = E.Context(audit['storage'])
    require(ctx.machine_ref == audit['metadata'] and ctx.assembler == proposal['assembler']
            and ctx.record['namespace'] == audit['namespace'], 'Unrelated pool owner')
    for unit in extension['units']:
        if unit['role'] in K.SYMBOLS:
            E.physical_symbols(unit, ctx.assembler, K.SYMBOLS[unit['role']])
            require(previous['objects'].count(unit['object']) == build['objects'].count(unit['object']) == 1,
                    'Different current pool object')
            ctx.capture(unit)
    require(ctx.units.keys() == K.SYMBOLS.keys(), 'Incomplete installed pool')
    reserve = 2 << 30
    needed = reserve + (16 << 20)
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    K.verify(ctx, latest)
    before = latest['derived_ROM']
    ns = D.restore(ctx.new, read(roots['namespace_delta']))
    D.exact_group(factory['group'], proposal, ns)
    require(ns['type_capacity'] == stack['types'] and ns['method_capacity'] == stack['rows'],
            'Class or method capacity differs from StackWalker')
    tail, recipe = project(build, ctx.new, ns, before)
    parent = ctx.units[K.ROM]['object']
    parts, meta = K.rom_parts(checked(parent).read_bytes(), before, tail, recipe)
    require(meta['type_capacity'] == ns['type_capacity'], 'Wrong constant pool extent')
    owner = ctx.units[K.SERVICE]
    raw, data, policy, change = K.service_source(owner, before, meta)
    folder.mkdir()
    service = C.streamed(Z, folder, ctx.assembler, K.SERVICE, data, owner['object'], reserve_bytes=reserve)
    if 'deferred' in service:
        return service
    service = dict(service, policy=policy, raw_assembly=R.save_bytes(folder / 'pool.asm', raw),
                   assembly=R.save_bytes(folder / 'guarded.asm', data))
    check_service(service, ctx.assembler, before, meta)
    proof = dict(verified=True, stackwalk=stack_ref, runtime=runtime_ref, previous=extension['details']['constant-pool'],
                 source_ROM=before, derived_ROM=meta, assembler=ctx.assembler, service=service, change=change,
                 recipe=write(folder / 'append.json', recipe), tail=R.save_bytes(folder / 'constants.bin', tail),
                 parent_object=parent, rom_digest=K.parts_digest(parts), runtime_metadata_installed=False, **B.FLAGS)
    replay = restore(proof, parent)
    require(all(a == b for a, b in zip(parts, replay, strict=True)), 'Different constant pool prefix or tail')
    print('verified constant pools', len(recipe['appended']), len(tail), proof['rom_digest']['size'], flush=True)
    return write(folder / 'verification.json', proof)
