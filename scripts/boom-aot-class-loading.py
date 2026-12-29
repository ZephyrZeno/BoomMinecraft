"""Synchronize the class loader's registry, archive and runtime image for an unnamed callback."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack, unpack_from
import mmap


spec = spec_from_file_location('loading_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
read, checked, require = B.read, B.checked, B.require
T = B._load('boom-aot-tables')
SOURCE = B._load('class-loading-batch-source')
COFF = B._load('class-loading-epoch-coff')
SYMBOLS = {role: [name for name, *_ in fields] for role, fields in COFF.HEADERS.items()}
REGISTRY = 'registry-data'
JCLS = 'Class-identities-and-names'
RECORDS = 'boom_java_class_records'
BOUNDARY = b'ALIGN 8\nPUBLIC boom_class_loading_name_rows\nboom_class_loading_name_rows LABEL BYTE\n'


def mirror(row):
    address, component, parent, loader, module, flags, access, major, reserved, tail = unpack_from('<Q8IQ', row)
    require(len(row) == 48 and not (address or reserved or tail), 'Invalid JCLS mirror')
    return dict(present=True, component=None if component == 0xffffffff else component,
                superclass=None if parent == 0xffffffff else parent, loader=loader, module=module,
                flags=flags, raw_access=access, major=major)


def mirrors(unit, old, new):
    """Read both real JCLS objects. An old descriptor cannot silently acquire a different loader."""
    def read_rows(ref, capacity):
        obj = T.Object(checked(ref).read_bytes())
        section, start = obj.location(RECORDS, 48 * capacity)
        _, base, sid, _, _ = obj.public['boom_java_class_pool']
        pool = obj.sections[sid]
        require(pool['name'] == '.data' and pool['flags'] & 0xe0000040 == 0xc0000040
                and obj.bytes(pool, base, 16) == pack('<4I', 0x4a434c53, 1, 0, capacity)
                and not any(obj.bytes(pool, base + 24, 8))
                and [(kind, width, sym) for at, kind, width, sym in obj.relocations(pool) if at == base + 24]
                == [(1, 8, obj.public[RECORDS])], 'Detached JCLS records')
        pointers = set()
        for pos, kind, width, sym in obj.relocations(section):
            delta = pos - start
            if -width < delta < capacity * 48:
                cid, off = divmod(delta, 48)
                require(cid not in pointers and (off, kind, width, sym) == (0, 1, 8, (f'boom_t{cid}', 0, 0, 0, 2)),
                        'Unexpected JCLS Class pointer')
                pointers.add(cid)
        return obj.bytes(section, start, 48 * capacity), pointers

    before, old_refs = read_rows(unit['previous'], old)
    data, refs = read_rows(unit['object'], new)
    require(data.startswith(before) and refs == old_refs.union(range(old, new)), 'Different JCLS prefix')
    return {cid: mirror(data[48 * cid:48 * (cid + 1)]) for cid in range(old, new)}


def baseline(ctx):
    ref = ctx.owner(REGISTRY)['proof']
    machine = read(ref)
    archive = read(machine['loading'])
    outputs = archive['outputs']
    prior = machine['new_epoch']
    units = {u['role']: u for u in machine['units']}
    require(machine['verified'] and archive['verified'] and archive['Source_only']
            and machine['namespace'] == archive['namespace'] == ctx.record['previous_namespace']
            and prior == archive['Source_epoch'] == ctx.parent['Source_epoch']
            and archive['type_capacity'] == ctx.old['type_capacity']
            and outputs['registry_tables']['type_rows'] == machine['type_rows']
            and units.keys() == SYMBOLS.keys() and len(machine['units']) == len(units)
            and all(ctx.owner(role)['proof'] == ref and ctx.owner(role)['object'] == u['object']
                    and ctx.owner(role)['projected_sha256'] == u['assembly']['digest']['sha256']
                    for role, u in units.items()), 'Wrong class-loading predecessor')
    jcls, = [unit for unit in ctx.machine['units'] if unit['role'] == JCLS]
    require(ctx.previous['objects'].count(jcls['object']) == 1 and ctx.build['objects'].count(jcls['previous']) == 1,
            'Detached Class mirror owner')
    actual = mirrors(jcls, ctx.old['type_capacity'], ctx.new['type_capacity'])
    old_types = checked(machine['type_rows']).read_bytes()
    types = SOURCE.registry_rows(ctx.old, ctx.new, actual, old_types)
    inputs = [ref, ctx.record['namespace'], ctx.record['normal_proof'], machine['loading'], machine['type_rows'],
              jcls['projected_sha256']]
    epoch, digest = SOURCE.generation(inputs, ctx.new['new_normal_additions'], prior)
    model = read(outputs['archive_model'])
    require(model['Source_epoch'] == prior, 'Wrong archive generation')
    kwargs = dict(old_epoch=prior, epoch=epoch, old_types=old_types, types=types, manifests=model['local_manifest_pools'])
    return units, kwargs, dict(previous=ref, generation=digest, previous_epoch=prior, epoch=epoch,
                               names=archive['name_capacity'], type_rows=len(types) // 16,
                               type_rows_sha256=sha256(types).hexdigest())


def replace_fields(source, label, fields):
    """Edit by header offset. An identical numeric literal in a payload is never a capacity."""
    start = label.encode('ascii') + b' DWORD '
    require(source.count(start) == 1, 'Expected one class-loading header ' + label)
    cursor = source.index(start) + len(label)
    offset = 0
    edits = []
    while offset <= max(fields):
        end = source.index(b'\n', cursor)
        line = source[cursor:end]
        require(line[:7] in (b' DWORD ', b' QWORD '), 'Unexpected header directive ' + label)
        width = 8 if line[:7] == b' QWORD ' else 4
        at = cursor + 7
        for token in line[7:].split(b','):
            if offset in fields:
                size, previous, current = fields[offset]
                hexa = token.endswith(b'h')
                require(width == size and int(token[:-1] if hexa else token, 16 if hexa else 10) == previous,
                        'Stale class-loading field in ' + label)
                value = f'0{current:016X}h' if hexa else str(current)
                edits.append((at, at + len(token), value.encode('ascii')))
            offset += width
            at += len(token) + 1
        cursor = end + 1
    require(len(edits) == len(fields), 'Missing class-loading field')
    for first, last, new in reversed(edits):
        source = source[:first] + new + source[last:]
    return source


def project(role, source, *, old_epoch, epoch, old_types, types, manifests):
    headers = list(COFF.HEADERS[role])
    if role == 'archive-data':
        headers.extend((name, 0x464d4143, 16, None) for name in manifests)
    for label, _, guard, capacity in headers:
        fields = {guard: (8, old_epoch, epoch)}
        if capacity is not None:
            fields[capacity] = (4, len(old_types) // 16, len(types) // 16)
        source = replace_fields(source, label, fields)
    if role == REGISTRY:
        require(source.count(BOUNDARY) == 1 and types.startswith(old_types)
                and len(types) > len(old_types) > 0 and len(types) % 16 == len(old_types) % 16 == 0,
                'Invalid hidden registry rows')
        rows = []
        for at in range(len(old_types), len(types), 16):
            values = unpack_from('<4I', types, at)
            rows.append((' DWORD ' + ','.join(map(str, values)) + '\n').encode('ascii'))
        source = source.replace(BOUNDARY, b''.join(rows) + BOUNDARY, 1)
    return source


def occurrences(ref, first, second):
    with checked(ref).open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        def count(value):
            total, start = 0, 0
            while (pos := blob.find(value, start)) >= 0:
                total += 1
                start = pos + 1
            return total
        return count(first), count(second)


def scope(ctx, args, results):
    """No other input may retain a stale generation or carry the proposed one."""
    old, new = pack('<Q', args['old_epoch']), pack('<Q', args['epoch'])
    counts = {ctx.units[role]['object']['path']: row['guards'] for role, row in results.items()}
    require(occurrences(ctx.build['EXE'], old, new) == (sum(counts.values()), 0),
            'Unaccounted class-loading generation in parent image')
    replacements = {unit['previous']['path']: unit['object'] for unit in ctx.units.values()}
    for ref in ctx.previous['objects']:
        current = replacements.get(ref['path'], ref)
        require(occurrences(current, old, new) == (0, counts.pop(current['path'], 0)),
                'Stale or duplicate class-loading generation')
    require(not counts, 'Missing class-loading generation')


def process(ctx, *, assemble):
    units, args, proof = baseline(ctx)
    results = {}
    for role in SYMBOLS:
        source = project(role, checked(units[role]['assembly']).read_bytes(), **args)
        if assemble:
            ctx.pair(role, source)
        require(sha256(source).hexdigest() == ctx.units[role]['projected_sha256'], 'Wrong Class data source')
        results[role] = COFF.verify(ctx.object(role, previous=True), ctx.object(role), role, **args)
    if not assemble:
        scope(ctx, args, results)
    return dict(proof, components=results, guards=sum(x['guards'] for x in results.values()))


def assemble(ctx, folder):
    return process(ctx, assemble=True)


def verify(ctx, receipt):
    require(process(ctx, assemble=False) == receipt, 'Different class-loading results')
    return {k: receipt[k] for k in ('epoch', 'names', 'type_rows', 'guards', 'components')}
