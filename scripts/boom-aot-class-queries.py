"""Append one hidden callback's original Class attributes to the installed physical query services."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack, unpack_from
import tempfile


spec = spec_from_file_location('query_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
read, checked, require = B.read, B.checked, B.require
STORAGE = B._load('boom-aot-storage')
R = STORAGE.R
PROFILE = R.CAP.PROFILE
QUERY = PROFILE.private_module(B._load('normal-lambda-mixed-class-queries-source'), M=PROFILE)
RAW, PERMITTED, INTERFACES = QUERY.ROLES[2:]
SIMPLE = 'class-simple-binary-name-native'
GENERIC = 'class-generic-signature-native'
NATIVES = {SIMPLE: B._load('class-simple-binary-name-source'), GENERIC: B._load('class-generic-signature-source')}
# magic, header bytes, offset of rows pointer, offset of arena pointer
LAYOUTS = {RAW: (0x4e4e4152, 64, 16, 40), PERMITTED: (0x43535043, 80, 16, 48),
           INTERFACES: (0x43464943, 80, 16, 48), SIMPLE: (0x4e424953, 96, 32, 40),
           GENERIC: (0x47495347, 96, 32, 40)}
SYMBOLS = {role: ['boom_' + role.rsplit('-', 1)[0].replace('-', '_') + suffix for suffix in ('_pool', '_service')]
           for role in LAYOUTS}


def baseline(ctx):
    ref = ctx.owner(INTERFACES)['proof']
    machine = read(ref)
    units = {unit['role']: unit for unit in machine['units']}
    require(machine['verified'] and machine['namespace'] == ctx.record['previous_namespace']
            and len(machine['units']) == len(units) and units.keys() == SYMBOLS.keys()
            and all(ctx.owner(role)['proof'] == ref and ctx.owner(role)['object'] == unit['object']
                    and bool(ctx.owner(role).get('policy')) == (role in NATIVES) for role, unit in units.items()),
            'Different physical Class query generation')
    return ref, machine, units


def guarded(ctx, role, raw, *, previous=False):
    owner = ctx.owner(role)
    policy = owner.get('policy')
    data = raw
    if policy:
        data, projected = R.INC.GUARDS.STACK.project(raw, policy['sites'])
        require(projected['registers'] == policy['registers'] and (not previous or projected == policy),
                'Different Class query stack guard')
        policy = projected
    if previous:
        require(sha256(data).hexdigest() == owner['projected_sha256'], 'Detached Class query assembly')
    return data, policy


def project(ctx, path, machine, originals):
    pairs = read(ctx.record['previous_members'])
    view = read(read(pairs['source'])['previous_member_patches'])
    last = read(pairs['lexical'])
    units = {}
    for role in STORAGE.LEXICAL:
        owner = ctx.owners[role]
        raw = STORAGE.lexical_predecessor(role, owner, view, ctx.old, last[role])
        units[role] = dict(owner, assembly=R.save_bytes(path / (role + '.asm'), raw))
    for role, original in originals.items():
        ref = original.get('raw_assembly', original['assembly'])
        guarded(ctx, role, checked(ref).read_bytes(), previous=True)
        units[role] = dict(ctx.owner(role), assembly=ref)

    inventory = read(read(ctx.build['translation'])['inventory'])
    files = R.Q.Sources(inventory)
    try:
        prefix = R.original_domain(files, ctx.old, inventory)
        with files.archive_scope():
            plans, model = QUERY.project_units(ctx.new, read(ctx.record['normal_proof']),
                                               files.summary['class_literals']['index'], units,
                                               sources=files, prefix=prefix, prior=ctx.old)
    finally:
        files.close()
    require(model['original_contracts_replayed'] and len(model['qualified_records']) == 1,
            'Expected a single verified callback query cohort')
    output = {}
    for plan in plans:
        role, text = plan['role'], plan['text']
        raw = checked(units[role]['assembly']).read_bytes()
        require(QUERY.restore(text, plan['Source_inverse']).encode() == raw, 'Changed old Class query source')
        R.verify_unchanged_procedures(raw.decode(), text)
        if role in STORAGE.LEXICAL:
            installed, = [u for u in ctx.storage['units'] if u['role'] == role]
            require(text.encode() == R.MEMBERS.lexical(role, raw, ctx.new, ctx.storage['lexical'][role])
                    and sha256(text.encode()).hexdigest() == installed['projected_sha256']
                    and installed['previous'] == units[role]['object'], 'Conflicting lexical Class projection')
        else:
            output[role] = text.encode()
    for role, api in NATIVES.items():
        prev = machine['facts'][role]
        definition, model = read(prev['definition']), read(prev['model'])
        before = api.assembly(definition, model)
        require(before.encode() == checked(units[role]['assembly']).read_bytes(), 'Detached native query model')
        extended = api.append_generated(model, ctx.old, ctx.new, ctx.new['new_normal_additions'],
                                        lambda item: checked(item['class_file']).read_bytes())
        text = api.assembly(definition, extended)
        R.verify_unchanged_procedures(before, text)
        output[role] = text.encode()
    return output


def directory(obj, role, capacity):
    magic, header, rows, arena = LAYOUTS[role]
    section, start = obj.location(SYMBOLS[role][0], header + capacity * 16)
    data = obj.bytes(section, start, section['size'] - start)
    require(start == 0 and data[:16] == pack('<4I', magic, 1, header, capacity), 'Wrong Class query header')
    pointers = {rows: header, arena: header + capacity * 16}
    refs = {}
    for at, kind, width, target in obj.relocations(section):
        name, pos, sid, typ, storage = target
        require(at not in refs and at + width <= header and (kind, width) == (1, 8) and not any(data[at:at+8]),
                'Overlapping Class query data')
        if at in pointers:
            require((pos, sid, typ, storage) == (pointers[at], section['id'], 0, 3), 'Misplaced query arena')
        else:
            require((pos, sid, typ, storage) == (0, 0, 0, 2), 'Unexpected local Class query pointer')
        refs[at] = name
    require(pointers.keys() <= refs.keys(), 'Missing Class query data')
    return data, refs


def append_batch(role, data, capacity, interfaces):
    _, header, _, _ = LAYOUTS[role]
    split = header + capacity * 16
    require(interfaces and len(data) >= split and all(type(i) is int and 0 < i < capacity for i in interfaces),
            'Invalid Class query batch')
    result = bytearray(data[:split])
    result[12:16] = pack('<I', capacity + len(interfaces))
    if role == INTERFACES:
        count, width = unpack_from('<II', data, 56)
        require(width == 16 and len(data) == split + 4 * count, 'Invalid previous direct interfaces')
        result[56:60] = pack('<I', count + len(interfaces))
        for index in range(len(interfaces)):
            result.extend(pack('<IIQ', 1, 1, count + index))
        result.extend(data[split:])
        for interface in interfaces:
            result.extend(pack('<I', interface))
    else:
        result.extend(pack('<IIQ', 1, 0, 0) * len(interfaces))
        result.extend(data[split:])
    return bytes(result)


def append(role, data, capacity, interface):
    return append_batch(role, data, capacity, [interface])


def code(obj):
    # The discardable CodeView record embeds the temporary assembler path.
    require(sum(part['name'] == '.rdata' for part in obj.sections.values()) == 1,
            'Ambiguous Class query data')
    return [(part['name'], part['flags'], obj.bytes(part, 0, part['size']), list(obj.relocations(part)))
            for part in obj.sections.values() if part['size'] and part['name'] != '.rdata'
            and not (part['name'] == '.debug$S' and part['flags'] == 0x42100040 and not part['nrel'])]


def check_batch(ctx):
    records = ctx.new['new_normal_additions']
    capacity, end = ctx.old['type_capacity'], ctx.new['type_capacity']
    require(records and end == capacity + len(records)
            and all(r['type_id'] == capacity + i for i, r in enumerate(records)), 'Wrong Class query extent')
    interfaces = [r['contract']['interface']['class_id'] for r in records]
    for role in SYMBOLS:
        previous, current = ctx.object(role, previous=True), ctx.object(role)
        before, refs = directory(previous, role, capacity)
        require(directory(current, role, end) == (append_batch(role, before, capacity, interfaces), refs)
                and code(previous) == code(current), 'Unexpected physical Class query changes in ' + role)
    return dict(type_capacity=end, direct_interfaces=interfaces, retained_rows=len(SYMBOLS) * capacity,
                absent_attributes=4 * len(records), lexical_replayed=len(STORAGE.LEXICAL), guarded_services=len(NATIVES))


def check(ctx):
    result = check_batch(ctx)
    interface, = result.pop('direct_interfaces')
    return dict(result, direct_interface=interface)


def assemble(ctx, folder):
    ref, machine, units = baseline(ctx)
    with tempfile.TemporaryDirectory(dir=folder) as scratch:
        outputs = project(ctx, Path(scratch), machine, units)
    for role, source in outputs.items():
        data, policy = guarded(ctx, role, source)
        ctx.pair(role, data, policy=policy)
    return dict(previous=ref, proof=ctx.record['normal_proof'], results=check(ctx))


def verify(ctx, receipt):
    ref, _, _ = baseline(ctx)
    results = check(ctx)
    require(receipt == dict(previous=ref, proof=ctx.record['normal_proof'], results=results),
            'Different Class query projection')
    return results
