"""Append the callback's actual class constant pool and update its guarded assembly service."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack


spec = spec_from_file_location('constant_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
R = B._load('boom-aot-registration')
CP = B._load('normal-lambda-constant-pool-tail')
EDIT = B._load('normal-lambda-runtime-append-source')
ROM, SERVICE = 'ConstantPool-ROM', 'normal-ConstantPool-capacity'
POOL = CP.CP.POOL
SYMBOLS = {ROM: sorted(CP.CP.ROM_EXPORTS), SERVICE: [POOL]}
read, checked, artifact, require = B.read, B.checked, B.artifact, B.require


def baseline(ctx):
    rom, service = ctx.owner(ROM), ctx.owner(SERVICE)
    parent = read(rom['proof'])
    require(rom['proof'] == service['proof'] and parent['verified']
            and parent['namespace'] == ctx.record['previous_namespace']
            and [u['object'] for u in parent['units']] == [service['object'], rom['object']]
            and parent['raw']['assembly'] == service['raw_assembly']
            and parent['raw']['object'] == service['raw_object']
            and parent['derived_ROM']['type_capacity'] == ctx.old['type_capacity'],
            'Constant pool and service owners disagree')
    R.INC.check_pair(service, ctx.assembler)
    return parent['derived_ROM']


def callback_tail(ctx, old):
    inventory = read(read(ctx.build['translation'])['inventory'])
    normal = read(ctx.record['normal_proof'])
    require(normal['namespace'] == ctx.record['namespace'] and normal['actual_parent'] == ctx.record['parent'],
            'Unrelated Class binding proof')
    sources = R.Q.Sources(inventory)
    try:
        prefix = R.original_domain(sources, ctx.old, inventory)
        with sources.archive_scope():
            tail, recipe = CP.project(sources, prefix, ctx.old, ctx.new, normal, old, checked=checked)
    finally:
        sources.close()
    callback, = ctx.new['new_normal_additions']
    require(recipe['Class_bindings'] == {str(callback['type_id']): ctx.record['bindings']},
            'Wrong Class constants for generated method owner')
    return tail, recipe


def parts_digest(parts):
    digest, size = sha256(), 0
    for block in parts:
        digest.update(block)
        size += len(block)
    return dict(sha256=digest.hexdigest(), size=size)


def rom_parts(previous, old, tail, recipe):
    """Keep all old directory rows, constant entries and raw payloads as immutable views."""
    parts, meta = CP.object_parts(previous, old, tail, recipe)
    retained = [len(p) for p in parts if isinstance(p, memoryview) and p.obj is previous]
    require(retained == [old['directory_bytes'], old['constant_pool_entries'] * 8, old['raw_CP_bytes']]
            and sum(len(p) for p in parts if isinstance(p, memoryview) and p.obj is tail) == len(tail),
            'Unexpected pool prefix replacement or discarded tail')
    return parts, meta


def service_source(owner, old, new):
    source = owner['raw_assembly']
    raw = checked(source).read_bytes()
    count = owner['policy']['sites']
    stack = R.INC.GUARDS.STACK
    require(stack.project(raw, count) == (checked(owner['assembly']).read_bytes(), owner['policy']),
            'Mismatched previous constant pool stack guards')
    edit = EDIT.Edit(dict(owner, assembly=source))

    def header(meta):
        return f"{POOL} DWORD 04E435050h,1,{meta['type_capacity']},{meta['constant_pool_entries']}"

    def extent(meta):
        return f" QWORD OFFSET boom_constant_pool_bytes,{meta['raw_CP_bytes']}"

    edit.replace(header(old), header(new), 'Class count and constant pool entry count')
    edit.replace(extent(old), extent(new), 'Raw constant pool size')
    delta = edit.plan()
    result = delta.pop('text').encode('ascii')
    R.verify_unchanged_procedures(raw, result)
    body, policy = stack.project(result, count)
    require(delta['exact_complete_source_inverse'] and delta['replaced_object'] == owner['object']
            and policy['registers'] == owner['policy']['registers'], 'Changed constant pool procedures')
    return result, body, policy, delta


def service_bytes(before, after, old, new):
    """Verify all loadable sections and allow only three nonrelocated size fields to change."""
    require(before.public == after.public and before.sections.keys() == after.sections.keys(),
            'Different constant pool exports or sections')
    part, base = before.location(POOL, 152)
    patches = [(base + 8, '<II', ('type_capacity', 'constant_pool_entries')), (base + 144, '<Q', ('raw_CP_bytes',))]
    require(before.data(POOL, 0, 8) == pack('<II', 0x4e435050, 1), 'Wrong constant pool ABI')
    for sid, section in before.sections.items():
        right = after.sections[sid]
        require(section['name'] == right['name'] and section['flags'] == right['flags'],
                'Constant pool section flags changed')
        if section['name'] == '.debug$S':
            require(not section['nrel'] and not right['nrel'] and section['flags'] & 0xa2000000 == 0x02000000,
                    'Invalid debug section')
            continue
        refs = list(before.relocations(section))
        require(refs == list(after.relocations(right)) and section['size'] == right['size']
                and bool(section['start']) == bool(right['start']), 'Changed constant pool addresses or unwind data')
        if not section['size'] or not section['start']:
            continue
        expected = bytearray(before.bytes(section, 0, section['size']))
        if sid == part['id']:
            for pos, fmt, keys in patches:
                value = pack(fmt, *(new[k] for k in keys))
                end = pos + len(value)
                require(expected[pos:end] == pack(fmt, *(old[k] for k in keys))
                        and all(at + width <= pos or at >= end for at, _, width, _ in refs),
                        'Stale or relocated constant pool dimensions')
                expected[pos:end] = value
        require(after.bytes(right, 0, right['size']) == expected, 'Unexpected constant pool service change')
    after.pointers([(POOL, 32, 'boom_constant_pool_directory'), (POOL, 40, 'boom_constant_pool_entries'),
                    (POOL, 136, 'boom_constant_pool_bytes')])


def assemble(ctx, folder):
    old = baseline(ctx)
    tail, recipe = callback_tail(ctx, old)
    tail_ref = R.save_bytes(folder / 'constants.bin', tail)
    recipe_ref = B.write(folder / 'append.json', recipe)
    parent = ctx.owner(ROM)['object']
    previous = checked(parent).read_bytes()
    parts, meta = rom_parts(previous, old, tail, recipe)
    replay, current = rom_parts(previous, old, checked(tail_ref).read_bytes(), read(recipe_ref))
    require(current == meta and all(a == b for a, b in zip(parts, replay, strict=True))
            and meta['type_capacity'] == ctx.new['type_capacity'], 'Different readonly pool replay')
    target = folder / 'constants.obj'
    with target.open('xb') as out:
        for block in parts:
            require(out.write(block) == len(block), 'Incomplete constant pool write')
    obj, digest = artifact(target), parts_digest(replay)
    require(obj['digest'] == digest and B.COFF.link_symbols(checked(obj)) == (set(SYMBOLS[ROM]), set()),
            'Wrong readonly object contents')
    ctx.capture(dict(role=ROM, object=obj, object_digest=digest, previous=parent, complete_COFF_equal=True,
                     complete_byte_stream_digest_equal=True, tail=tail_ref, recipe=recipe_ref))
    raw, data, policy, change = service_source(ctx.owner(SERVICE), old, meta)
    service = ctx.pair(SERVICE, data, policy=policy)
    service.update(raw_assembly=R.save_bytes(folder / 'pool.asm', raw),
                   assembly=R.save_bytes(folder / 'guarded.asm', data))
    return dict(verified=True, previous=ctx.owner(ROM)['proof'], source_ROM=old, derived_ROM=meta, change=change,
                recipe=recipe_ref, tail=tail_ref, **B.FLAGS)


def verify(ctx, proof):
    old = baseline(ctx)
    rom, service = ctx.units[ROM], ctx.units[SERVICE]
    require(proof['verified'] and proof['previous'] == ctx.owner(ROM)['proof'] and old == proof['source_ROM']
            and rom['recipe'] == proof['recipe'] and rom['tail'] == proof['tail'], 'Wrong pool proof')
    tail, recipe = callback_tail(ctx, old)
    require(tail == checked(rom['tail']).read_bytes() and recipe == read(rom['recipe']),
            'Class constants differ on independent replay')
    parts, meta = rom_parts(checked(rom['previous']).read_bytes(), old, tail, recipe)
    require(parts_digest(parts) == rom['object']['digest'] and meta == proof['derived_ROM']
            and meta['type_capacity'] == ctx.new['type_capacity'], 'Different installed constant pool bytes')
    raw, data, policy, change = service_source(ctx.owner(SERVICE), old, meta)
    require(policy == service['policy'] and change == proof['change'] and raw == checked(service['raw_assembly']).read_bytes()
            and data == checked(service['assembly']).read_bytes() and policy['projected_sha256'] == service['projected_sha256'],
            'Different constant pool assembly')
    service_bytes(ctx.object(SERVICE, previous=True), ctx.object(SERVICE), old, meta)
    return dict(entries=meta['constant_pool_entries'], added_entries=meta['constant_pool_entries'] - old['constant_pool_entries'],
                raw_bytes=meta['raw_CP_bytes'], added_bytes=meta['raw_CP_bytes'] - old['raw_CP_bytes'],
                classes=meta['type_capacity'], sites=policy['sites'])
