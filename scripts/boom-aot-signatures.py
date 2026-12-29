"""Resize signature consumers using the actual type table and the two x64 packet producers."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack
from types import SimpleNamespace


spec = spec_from_file_location('signature_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
read, checked, require = B.read, B.checked, B.require
NATIVE = B._load('boom-aot-signature-native')
FIELDS = B._load('boom-aot-class-loading')
REBASE = B._load('derived-signature-rebase-source')
COFF = B._load('signature-capacity-coff')
BASIC = 'mhn-intrinsic-basic-signature-pool'
SHARED = 'mhn-exact-site-and-intrinsic-signature-data'
INVOKE = 'mhn-true-invoke-readonly-pool-and-CP113-request'
TEMPLATE = 'derived-Class-TYPE-static-init-literal-template'


def template_symbols(namespace, role):
    require(role.startswith(TEMPLATE), 'Unknown signature consumer')
    number = int(role[len(TEMPLATE):])
    template = namespace['templates'][number]
    slots = [r for r in namespace['all_slots'] if r['template_index'] == number]
    require(role == TEMPLATE + str(number) and template['index'] == number and slots
            and all(r['class_id'] == r['type_id'] and r['class_file'] == template['class_file'] for r in slots),
            'Different hidden Class template')
    return ['boom_class' + str(r['class_id']) for r in slots]


def baseline(ctx):
    ref = ctx.owner(BASIC)['proof']
    previous = read(ref)
    group = read(previous['source'])
    sources = {key: read(item) for key, item in group['sources'].items()}
    require(all(row['verified'] and row['namespace'] == ctx.record['previous_namespace']
                for row in (previous, group, *sources.values()))
            and previous['assembler_runs'] == len(previous['units']) * 2
            and sources['signatures']['new_BSPC'] == sources['capacity']['new_BSPC']
            and ctx.old['templates'] == ctx.new['templates'] and ctx.old['all_slots'] == ctx.new['all_slots'],
            'Different signature generation')
    roles = {unit['role']: unit for unit in previous['units']}
    originals = [u for src in sources.values() for u in src['units']]
    require(len(roles) == len(originals) == len(previous['units']) and sorted(roles) == group['roles']
            and roles.keys() == {u['role'] for u in originals}, 'Incomplete signature groups')
    for item in originals:
        role = item['role']
        owner = ctx.owner(role)
        pair = read(owner['pair'])
        require(owner['proof'] == ref and owner['object'] == roles[role]['object']
                and item['assembly'] == roles[role]['assembly'] == owner['assembly']
                and item['assembly']['digest']['sha256'] == pair['projected_sha256']
                and pair['normalized_sha256'] == pair['paired_sha256'] == B.PAIR._normalized(checked(owner['object'])),
                'Wrong physical signature owner')
    pools = {u['role']: u['source_kind'] for u in sources['capacity']['units']}
    require(set(pools.values()) == COFF.POOLS.keys() and len(pools) == len(COFF.POOLS)
            and pools[BASIC] == 'BSPC', 'Incomplete signature pools')
    return ref, sources, roles, pools


def symbols_for(namespace, roles, pools):
    symbols = {role: [COFF.POOLS[kind][0]] for role, kind in pools.items()}
    symbols[SHARED] = ['boom_mhn_invoke_exact_pool']
    symbols[INVOKE] = ['boom_mhn_invoke_adapt_pool']
    for role in roles.keys() - symbols.keys():
        symbols[role] = template_symbols(namespace, role)
    require(roles.keys() == symbols.keys(), 'Missing signature consumers')
    return symbols


def bind(ctx):
    _, _, roles, pools = baseline(ctx)
    return SimpleNamespace(SYMBOLS=symbols_for(ctx.old, roles, pools), assemble=assemble, verify=verify)


def extend_types(ctx, old, before):
    records = ctx.new['new_normal_additions']
    require(records and ctx.old['type_capacity'] == len(before)
            and ctx.new['type_capacity'] == len(before) + len(records)
            and all(r['type_id'] == i and r['class_mirror']['flags'] & 2
                    and r['class_mirror']['component'] is None for i, r in enumerate(records, len(before))),
            'Expected contiguous ordinary hidden references')
    after = before + b'\x01' * len(records)
    current = dict(old, type_capacity=ctx.new['type_capacity'],
                   type_sort_table=dict(digest=dict(size=len(after), sha256=sha256(after).hexdigest())))
    REBASE.validate_extension(old, before, current, after)
    return old, before, current, after


def type_projection(ctx, sources):
    old = read(sources['capacity']['new_BSPC'])
    return extend_types(ctx, old, checked(old['type_sort_table']).read_bytes())


def pool_source(kind, source, old, new):
    name, _, _, _, offsets = COFF.POOLS[kind]
    result = FIELDS.replace_fields(source, name, {k: (4, len(old), len(new)) for k in offsets})
    if kind == 'BSPC':
        marker = b'boom_mhn_basic_signature_type_sorts LABEL BYTE\n'
        growth = len(new) - len(old)
        require(result.count(marker) == 1 and result.endswith(b'\nEND\n')
                and growth > 0 and new == old + b'\x01' * growth, 'Invalid BSPC reference sorts')
        result = result[:-4] + b' BYTE 1\n' * growth + b'END\n'
    return result


def invoke(source, blocks, site, types, function):
    """ABI 2 uses the original full type request, including its unnormalized return type."""
    name = site['normalization_symbol']
    old, before, new, after = types
    require(site['type_capacity'] == len(before) and site['normalization_only_kind'] == 6
            and not site['normalization_is_intrinsic_identity'] and not site['source_name_relabelled_as_exact'],
            'Wrong invoke request semantics')
    raw, tokens = blocks[name]
    def request(model, table):
        return NATIVE.packet(function, model, table, 2, 6, site['full_parameter_type_IDs'], site['full_return_type_ID'])
    require(request(old, before) == raw == bytes.fromhex(site['canonical_BSGN_hex'])
            and sha256(raw).hexdigest() == site['canonical_BSGN_SHA256'], 'Different original invoke normalization')
    expected = request(new, after)
    require(expected == raw[:48] + pack('<I', len(after)) + raw[52:], 'Unexpected invoke packet change')
    for offset in reversed(range(48, 52)):
        if raw[offset] != expected[offset]:
            start, stop = tokens[offset]
            source = source[:start] + str(expected[offset]).encode('ascii') + source[stop:]
    require(REBASE._blocks(source)[name][0] == expected, 'Incomplete invoke packet')
    return source


def signatures(source, role, types, functions, site):
    blocks = REBASE._blocks(source)
    keys = {name: raw for name, (raw, _) in blocks.items() if raw.startswith(b'BSGN')}
    if role == INVOKE:
        require(keys.keys() == {site['normalization_symbol']}, 'Unaccounted invoke normalization')
        return 'ABI2', keys, invoke(source, blocks, site, types, functions[2])
    def canonicalize(model, sorts, kind, args, result):
        return NATIVE.packet(functions[1], model, sorts, 1, kind, args, result)
    output, delta = REBASE.project(source, keys, *types, canonicalize=canonicalize)
    require(delta['complete_original_source_inverse'] and delta['key_count'] == len(keys),
            'Incomplete original signature projection')
    return 'ABI1', keys, output


def process(ctx, *, assemble):
    ref, sources, roles, pools = baseline(ctx)
    types = type_projection(ctx, sources)
    _, old, _, new = types
    previous = sources['signatures']
    native = read(previous['native_canonicalization'])
    functions, libraries = NATIVE.libraries(native)
    site, = [read(u['source_model']) for u in previous['units'] if u['role'] == INVOKE]
    counts = dict(ABI1=0, ABI2=0)
    results = {}
    for role, owner in roles.items():
        source = checked(owner['assembly']).read_bytes()
        if role in pools:
            kind, keys = pools[role], None
            output = pool_source(kind, source, old, new)
        else:
            kind, keys, output = signatures(source, role, types, functions, site)
            counts[kind] += len(keys)
        if assemble:
            ctx.pair(role, output)
        require(ctx.units[role]['projected_sha256'] == sha256(output).hexdigest(), 'Different signature source')
        stats = COFF.verify(ctx.object(role, previous=True), ctx.object(role), kind,
                            old_sorts=old, sorts=new, records=keys)
        results[role] = dict(stats, kind=kind)
    return summarize(ref, sources, results, counts, old, new)


def summarize(ref, sources, results, counts, old, new):
    previous = sources['signatures']
    expected = previous['unique_ABI1_keys'] + sum(s['keys'] for k, s in sources.items() if k.startswith('static_'))
    require(counts == dict(ABI1=expected, ABI2=previous['unique_ABI2_consumers']),
            'Missing original signature consumer')
    totals = {k: sum(r[k] for r in results.values()) for k in ('records', 'capacity_fields', 'appended_bytes', 'relocations')}
    require(totals['appended_bytes'] == len(new) - len(old) and totals['records'] == sum(counts.values())
            and totals['capacity_fields'] == totals['records'] + sum(len(v[-1]) for v in COFF.POOLS.values()),
            'Unexpected signature field coverage')
    return dict(previous=ref, generators=previous['native_canonicalization'], results=results,
                counts=dict(**totals, **counts, native_requests=2 * totals['records'], type_capacity=len(new),
                            type_sorts_sha256=sha256(new).hexdigest()))


def assemble(ctx, folder):
    return process(ctx, assemble=True)


def verify(ctx, receipt):
    require(receipt == process(ctx, assemble=False), 'Different signature generation')
    return receipt['counts']
