"""Bind generated Class initialization and reflection constructor sites to their actual typed targets."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack, unpack_from


spec = spec_from_file_location('class_tables', Path(__file__).with_name('boom-aot-demand-directories.py'))
C = module_from_spec(spec)
spec.loader.exec_module(C)
B, R, ASM = C.B, C.R, C.ASM
CP = B._load('boom-aot-demand-constants')
S = B._load('normal-lambda-static-cohort-runtime-source')
read, checked, require = B.read, B.checked, B.require
CTORS = 'normal-Constructors-capacity'
INVOKE = 'normal-ConstructorInvoke-capacity'
POOL = 'boom_provider_constructor_pool'
CALL = 'boom_provider_constructor_invoke_pool'
MAP = 'boom_java_class_initialization_map'
SITES = 'boom_provider_constructor_selected_sites'
SYMBOLS = {CTORS: [POOL], INVOKE: [CALL]}


def arguments(record, facts):
    ctor = record['methods'][0]
    fields = record['fields']
    captures = record['contract']['captures']
    require(ctor['name'] == '<init>' and ctor['access'] == 0x1002
            and ctor['descriptor'] == '(' + ''.join(captures) + ')V'
            and [f['descriptor'] for f in fields] == captures, 'Wrong synthetic constructor parameters')
    args = []
    for f in fields:
        desc = f['descriptor']
        shape = S.U.field_shape(desc)
        require(all(f[k] == shape[k] for k in ('reference', 'storage_bytes')), 'Wrong constructor capture shape')
        kind = 8 if f['reference'] else 'ZBCSIJFD'.index(desc)
        args.append([kind, facts['type_ids'][desc]])
    return args


def records_of(namespace):
    items = namespace['new_normal_additions']
    return S.B.metadata_records(items, [checked(g['class_file']).read_bytes() for g in items])


def bindings(files, metadata, old, ns, proposal, factory):
    owner, = [u for u in metadata['units'] if u['role'] == CTORS]
    obj = C.T.T.Object(checked(owner['object']).read_bytes())
    magic, version, count, rows = unpack_from('<4I', obj.data(POOL, 0, 16))
    require(owner['complete_COFF_equal'] and (magic, version, count) == (0x4e435452, 1, old['type_capacity']),
            'Wrong installed constructor directory')
    normal, _ = CP.authority(files, ns['new_normal_additions'])
    records = records_of(ns)
    sites = []
    provider = factory['group']['units'][0]['object']
    for i, g in enumerate(records):
        cid, uid = g['type_id'], g['methods'][0]['id']
        args = arguments(g, normal['per_record'][str(cid)])
        require(cid == count + i and all(proposal['symbol_owners'][name] == provider for name in (
            f'boom_class{cid}', f'boom_layout{cid}', f'boom_m{uid}')), 'Missing physical constructor owner')
        sites.append(dict(row=rows + i, type_id=cid, uid=uid, args=args))
    return dict(previous=owner['object'], start=rows, sites=sites)


def parameters(records, binding):
    facts = {}
    for record, site in zip(records, binding['sites'], strict=True):
        desc = record['contract']['captures']
        ids = {d: value for d, (_, value) in zip(desc, site['args'], strict=True)}
        fact = dict(type_ids=ids)
        require(site['type_id'] == record['type_id'] and site['uid'] == record['methods'][0]['id']
                and site['row'] == binding['start'] + len(facts)
                and site['args'] == arguments(record, fact), 'Different constructor type records')
        facts[str(record['type_id'])] = fact
    return dict(per_record=facts)


def append_sites(text, namespace, binding, imports):
    records = records_of(namespace)
    proof = parameters(records, binding)
    raw = text.encode('ascii')
    ref = dict(digest=dict(size=len(raw), sha256=ASM.sha(text)))
    edit = ASM.Edit(dict(role=R.DISPATCH, object=None, assembly=ref), original=raw)
    start = MAP + ' LABEL QWORD\n'
    before = C.D.region(text, start, '\n.const')
    require(before.count(' QWORD ') == namespace['old_type_capacity'], 'Unexpected Class initialization extent')
    tail = ''.join(f" QWORD OFFSET boom_class{r['type_id']},0\n" for r in records)
    edit.replace(start + before + '\n.const', start + before.rstrip('\n') + '\n' + tail + '\n\n.const',
                 'Append generated Class initialization entries')
    S.append_constructor_sites(edit, records, binding['start'], None, proof)
    plan = edit.plan()
    needed = set()
    for row in binding['sites']:
        cid = row['type_id']
        needed.update((f'boom_class{cid}', f'boom_layout{cid}', 'boom_m' + str(row['uid'])))
        needed.update(f'boom_t{value}' for kind, value in row['args'] if kind == 8)
    added = sorted(needed - imports)
    require({line.split()[1].split(':')[0] for line in plan['added_externs']} == set(added),
            'Wrong constructor imports')
    R.verify_unchanged_procedures(raw, edit.text.encode('ascii'))
    return edit.text, added


def internal(obj, section, names):
    entries = {}
    for sym in obj.symbols.values():
        name, _, sid, kind, scope = sym
        if name in names:
            require(name not in entries and (sid, kind, scope) == (section['id'], 0, 3),
                    'Wrong private constructor label')
            entries[name] = sym
    require(entries.keys() == names, 'Missing private constructor label')
    return entries


def pointers(obj, part, expected):
    pending = expected.copy()
    for pos, kind, width, sym in obj.relocations(part):
        if pos in expected:
            require((kind, width, sym) == (1, 8, pending.pop(pos, None)), 'Wrong constructor pointer')
    require(not any(pending.values()), 'Missing constructor pointer')


def check_sites(before, after, binding):
    sites = binding['sites']
    first, count = sites[0]['type_id'], binding['start']
    part, start = after.location(MAP, (first + len(sites)) * 16)
    directory, slots = after.location(SITES, (count + len(sites)) * 16)
    require(part == directory and after.data(MAP, 0, 16 * first) == before.data(MAP, 0, 16 * first)
            and after.data(SITES, 0, 16 * count) == before.data(SITES, 0, 16 * count),
            'Changed constructor or initialization prefix')
    labels = {f"provider_cinvoke_site{r['row']}" for r in sites}
    labels.update(f"provider_cinvoke_params{r['row']}" for r in sites if r['args'])
    private = internal(after, part, labels)
    refs = {}
    def symbol(name):
        return after.public.get(name, (name, 0, 0, 0, 2))
    for s in sites:
        row, cid, uid, args = s['row'], s['type_id'], s['uid'], s['args']
        init, ptr = start + cid * 16, slots + row * 16
        site = private[f'provider_cinvoke_site{row}']
        pos = site[1]
        require(after.bytes(part, init, 16) == after.bytes(part, ptr, 16) == bytes(16)
                and after.bytes(part, pos, 64) == pack('<4I40xI4x', 0x564e4943, 1, cid, len(args), uid),
                'Different constructor site payload')
        refs[init], refs[init + 8] = symbol(f'boom_class{cid}'), None
        refs[ptr], refs[ptr + 8] = site, None
        refs[pos + 24], refs[pos + 32] = symbol(f'boom_layout{cid}'), symbol(f'boom_class{cid}')
        refs[pos + 40] = symbol(f'boom_m{uid}')
        params = private.get(f'provider_cinvoke_params{row}')
        refs[pos + 48] = params
        for index, (kind, tid) in enumerate(args):
            addr = params[1] + index * 16
            require(after.bytes(part, addr, 16) == pack('<IIQ', kind, tid, 0), 'Different CINV parameter')
            refs[addr + 8] = symbol(f'boom_t{tid}') if kind == 8 else None
    pointers(after, part, refs)


def check_tables(ctx, binding):
    count, sites = binding['start'], binding['sites']
    old = ctx.old['type_capacity']
    constructors, calls = ctx.object(CTORS), ctx.object(INVOKE)
    for obj, name, magic in ((constructors, POOL, 0x4e435452), (calls, CALL, 0x4b56494e)):
        require(obj.data(name, 0, 16) == pack('<4I', magic, 1, old + len(sites), count + len(sites)),
                'Different reflection constructor dimensions')
    part, _ = constructors.location(POOL, 16)
    other, _ = calls.location(CALL, 16)
    labels = {'provider_ctor_ranges', 'provider_ctor_rows'}
    labels.update(f"normal_batch_ctor_params{r['type_id']}" for r in sites if r['args'])
    symbols = internal(constructors, part, labels)
    invoke = internal(calls, other, {'provider_cinvoke_records'})['provider_cinvoke_records'][1]
    refs = {}
    for s in sites:
        row, cid, uid, args = s['row'], s['type_id'], s['uid'], s['args']
        entry = symbols['provider_ctor_ranges'][1] + cid * 16
        base = symbols['provider_ctor_rows'][1] + row * 80
        params = symbols.get(f'normal_batch_ctor_params{cid}')
        require(constructors.bytes(part, entry, 16) == pack('<4I', row, 1, 1, 0)
                and constructors.bytes(part, base, 80) == pack('<4I64x', cid, 0, 0x1002, len(args))
                and calls.bytes(other, invoke + row * 32, 32) == pack('<6I8x', cid, 0, uid, 0x1002, len(args), 1),
                'Wrong compiled reflection constructor')
        refs[base + 16] = params
        if params:
            require(constructors.bytes(part, params[1], 4 * len(args)) == b''.join(pack('<I', t) for _, t in args),
                    'Wrong reflection parameter order')
    pointers(constructors, part, refs)


def assemble(ctx):
    binding = ctx.receivers['constructors']
    require(binding['previous'] == ctx.owner(CTORS)['object'], 'Detached constructor table')
    records = records_of(ctx.new)
    proof = parameters(records, binding)
    old, new = ctx.old['type_capacity'], ctx.new['type_capacity']
    edit = C.editor(ctx, CTORS)
    start, end = S.B.append_constructors(edit, ctx.new, records, old, new, None, proof)
    require(start == binding['start'] and end == start + len(records), 'Wrong reflection constructor rows')
    edits = {CTORS: C.pair(ctx, edit, SYMBOLS[CTORS])}
    edit = C.editor(ctx, INVOKE)
    S.B.append_constructor_invoke(edit, records, old, new, start)
    edits[INVOKE] = C.pair(ctx, edit, SYMBOLS[INVOKE])
    check_tables(ctx, binding)
    return dict(verified=True, binding=binding, edits=edits, rows=end, **B.FLAGS)
