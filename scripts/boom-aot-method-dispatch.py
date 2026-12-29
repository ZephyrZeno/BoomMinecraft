"""Join a verified callback selection to the retained method-handle dispatch directories."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack
import json
import zipfile


spec = spec_from_file_location('dispatch_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
read, checked, require = B.read, B.checked, B.require
X = B._load('boom-aot-members')
A = B._load('method-handle-dispatch-expansion')
R = X.R
ROLES = {k: 'mhn-existing-' + k + '-dispatch-directory' for k in A.KINDS}
PREFIX = {k: 'boom_mhn_' + k + '_dispatch_' for k in A.KINDS}
SYMBOLS = {role: [PREFIX[k] + 'directory'] for k, role in ROLES.items()}
VTABLE = 'boom_batch_vtable'


def baseline(ctx):
    ref = ctx.owner(ROLES['virtual'])['proof']
    machine = read(ref)
    decl, links = read(machine['declarations']), read(machine['owners'])
    require(all(item['verified'] and item['namespace'] == ctx.record['previous_namespace']
                and item['selection'] == machine['selection'] for item in (machine, decl, links))
            and decl['selected_tables'] == len(links['symbols']) and len(machine['units']) == len(ROLES)
            and {u['role'] for u in machine['units']} == SYMBOLS.keys(), 'Wrong method dispatch predecessor')
    models = {}
    for kind, role in ROLES.items():
        owner = ctx.owner(role)
        unit, = [item for item in machine['units'] if item['role'] == role]
        model = read(machine['models'][kind])
        require(unit['object'] == owner['object'] and ref == owner['proof']
                and all(model[key] == ctx.old[key] for key in ('type_capacity', 'method_capacity'))
                and sha256(A.assembly(kind, model).encode('ascii')).hexdigest() == owner['projected_sha256'],
                'Wrong retained method dispatch model')
        models[kind] = model
    return ref, models, links, decl


def qualify(index, tables):
    seen = set()
    with zipfile.ZipFile(checked(index)) as archive:
        name, = [n for n in archive.namelist() if n.endswith('tables.jsonl')]
        with archive.open(name) as stream:
            for data in stream:
                row = json.loads(data)
                key = str(row['id'])
                if key in tables:
                    require(key not in seen and row == tables[key], 'Different original dispatch table')
                    seen.add(key)
    require(tables.keys() == seen, 'Unknown method dispatch table')


def declarations(source, tables):
    wanted = {t['resolved_method'] for t in tables.values()}
    classes, methods = {}, {}
    paths = {k: B.local(source['source_' + k], B.PAIR.ROOT) for k in ('classes', 'methods')}
    with checked(paths['classes']).open('rb') as stream:
        for cls in map(json.loads, stream):
            if not wanted.isdisjoint(cls['method_ids']):
                classes[str(cls['id'])] = {k: cls[k] for k in ('id', 'name', 'origin', 'access', 'method_ids')}
    with checked(paths['methods']).open('rb') as stream:
        for uid, data in enumerate(stream):
            if uid not in wanted:
                continue
            m = json.loads(data)
            cls = classes[str(m['class_id'])]
            require(m['id'] == uid and uid in cls['method_ids'] and cls['origin']['sha256'] == m['class_sha256'],
                    'Detached method declaration')
            methods[str(uid)] = {k: m[k] for k in ('id', 'access', 'class_id', 'symbol', 'class_sha256', 'code_bytes')}
    require(set(map(int, methods)) == wanted, 'Incomplete method declarations')
    return dict(classes=classes, methods=methods)


def extend_virtual(virtual, members, namespace):
    proof = members['proof']
    virtual = dict(virtual, rows=virtual['rows'] + proof['new_virtual_rows'],
                   original_Class_count=namespace['type_capacity'], original_method_capacity=namespace['method_capacity'],
                   normal_method_rows=proof['normal_methods'])
    unit, = [u for u in members['units'] if u['role'] == X.VIRTUAL_ROLE]
    require(sha256(X.VIRTUAL.render(virtual)[0].encode('ascii')).hexdigest() == unit['projected_sha256'],
            'Wrong callback method directory')
    return virtual


def history(ctx, prior, links, decl):
    patch = read(ctx.record['selection'])
    require(patch['previous_source'] == read(ctx.build['runtime_adaptation'])['selection'],
            'Wrong original selection')
    selection = R.Q.PATCH.restore(patch, read=lambda ref: R.Q.PATCH.restore(read(ref), read=read))
    tables = selection['selected_dispatch_tables']
    additions = patch['additions'].get('selected_dispatch_tables', {})
    owners = read(ctx.record['increment'])['symbol_owners']
    known = set(links['symbols'])
    require(known.isdisjoint(additions) and known.union(additions) == tables.keys()
            and {VTABLE + k for k in additions} == {name for name in owners if name.startswith(VTABLE)},
            'Unqualified dispatch additions')
    inventory = read(read(ctx.build['translation'])['inventory'])
    index = B.local(read(inventory['batch'])['dispatch']['index'], B.PAIR.ROOT)
    qualify(index, tables)
    source = read(ctx.old['base_prefix'])['base']
    original = declarations(source, tables)
    retained = read(decl['declarations'])
    require(all(all(original[key].get(k) == v for k, v in rows.items()) for key, rows in retained.items()),
            'Different original dispatch declarations')
    state = read(read(ctx.record['previous_members'])['source'])
    virtual = extend_virtual(X.virtual_history(state), ctx.members, ctx.new)
    models, added = A.project(selection, original, virtual, ctx.new, prior, table_ids=known.union(additions),
                              class_symbols=links['classes'].keys())
    require(all(str(row['table_id']) in additions for rows in added.values() for row in rows),
            'Method dispatch entry without a new table')
    return models, added, selection, virtual, original


def project(ctx, prior, links, decl):
    models, added, *_ = history(ctx, prior, links, decl)
    return models, added


def symbols(kind, model):
    exports = {PREFIX[kind] + 'directory'}
    imports = {'boom_batch_virtual_invoke', 'boom_mhn_method_pool', 'boom_mhn_virtual_pool'}
    for row in model['rows']:
        exports.add(PREFIX[kind] + str(row['method_uid']))
        imports.add('boom_t' + str(row['holder']))
        imports.add(VTABLE + str(row['table_id']))
    return exports, imports


def delta(kind, prior, model):
    before, refs = symbols(kind, prior)
    after, current = symbols(kind, model)
    require(before <= after and refs <= current, 'Retired method dispatch symbol')
    return dict(exports=sorted(after - before), imports=sorted(current - refs))


def physical(obj, kind, model):
    """Check every UID, entry, holder constraint and tail jump in the assembled pair."""
    rows = model['rows']
    count = len(rows)
    name = PREFIX[kind] + 'directory'
    data, start = obj.location(name, 64 + count * 32)
    text, = [p for p in obj.sections.values() if p['name'] == '.text$mn']
    sid, code = data['id'], text['id']
    magic, index, prefix = ((0x4456484d, 'midv_directory_rows', 'midv') if kind == 'virtual'
                            else (0x4449484d, 'midi_rows', 'midi'))
    header = pack('<4I24xQQII', magic, 1, 64, count, model['source_epoch'], model['namespace_token'],
                  model['type_capacity'], model['method_capacity'])
    require(start == 0 and data['size'] == 64 + 32 * count and obj.data(name, 0, 64) == header
            and text['size'] == count * 19 and text['flags'] & 0xe0000020 == 0x60000020,
            'Wrong physical dispatch directory header')
    read_only = {16: ('boom_mhn_method_pool', 0, 0, 0, 2), 24: ('boom_mhn_virtual_pool', 0, 0, 0, 2),
                 32: (index, 64, sid, 0, 3)}
    calls = {}
    stub = bytes.fromhex('4c8d05 00000000 4c8d0d 00000000 e9 00000000')
    for pos, row in enumerate(rows):
        uid, off = row['method_uid'], 64 + pos * 16
        slot = 64 + count * 16 + pos * 16
        entry, pc = PREFIX[kind] + str(uid), pos * 19
        require(obj.bytes(data, off, 16) == pack('<I12x', uid) and not any(obj.bytes(data, slot, 16))
                and obj.public[entry] == (entry, pc, code, 32, 2) and obj.bytes(text, pc, 19) == stub,
                'Different dispatch entry, holder or instructions')
        read_only[off + 8] = obj.public[entry]
        read_only[slot] = read_only[slot + 8] = ('boom_t' + str(row['holder']), 0, 0, 0, 2)
        calls[pc + 3] = (VTABLE + str(row['table_id']), 0, 0, 0, 2)
        calls[pc + 10] = (prefix + '_constraints_' + str(uid), slot, sid, 0, 3)
        calls[pc + 15] = ('boom_batch_virtual_invoke', 0, 0, 0, 2)
    for section, expected, typ, size in ((data, read_only, 1, 8), (text, calls, 4, 4)):
        for at, reloc, width, symbol in obj.relocations(section):
            require((reloc, width, symbol) == (typ, size, expected.pop(at, None)), 'Wrong dispatch relocation')
        require(not expected, 'Missing dispatch relocation')


def process(ctx, *, assemble):
    ref, prior, links, decl = baseline(ctx)
    models, added = project(ctx, prior, links, decl)
    changes, counts = {}, {}
    for kind, role in ROLES.items():
        model = models[kind]
        text = A.assembly(kind, model).encode('ascii')
        changes[role] = delta(kind, prior[kind], model)
        if assemble:
            ctx.pair(role, text, **changes[role])
        require(sha256(text).hexdigest() == ctx.units[role]['projected_sha256']
                and B.COFF.link_symbols(checked(ctx.owner(role)['object'])) == symbols(kind, prior[kind])
                and B.COFF.link_symbols(checked(ctx.units[role]['object'])) == symbols(kind, model),
                'Unexpected method dispatch imports or exports')
        physical(ctx.object(role), kind, model)
        counts[kind] = dict(rows=len(model['rows']), added=[r['method_uid'] for r in added[kind]])
    return dict(previous=ref, selection=ctx.record['selection'], results=dict(added_symbols=changes, **counts))


def assemble(ctx, folder):
    return process(ctx, assemble=True)


def verify(ctx, receipt):
    require(receipt == process(ctx, assemble=False), 'Different method dispatch projection')
    return receipt['results']
