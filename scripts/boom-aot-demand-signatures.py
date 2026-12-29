"""Rebuild the installed signature sources before projecting the next batch of reference types."""
from functools import partial
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace


spec = spec_from_file_location('signature_owners', Path(__file__).with_name('boom-aot-signatures.py'))
S = module_from_spec(spec)
spec.loader.exec_module(S)
B, read, checked, require = S.B, S.read, S.checked, S.require


def bind(ctx):
    base = S.baseline(ctx.active)
    _, _, roles, pools = base
    require(ctx.old['templates'] == ctx.new['templates'] and ctx.old['all_slots'] == ctx.new['all_slots'],
            'Different hidden Class template domain')
    symbols = S.symbols_for(ctx.old, roles, pools)
    return SimpleNamespace(SYMBOLS=symbols, assemble=partial(assemble, base=base, symbols=symbols))


def next_site(site, installed):
    """Keep all ABI 2 argument and return IDs, changing only the proven packet and capacity."""
    raw = S.REBASE._blocks(installed)[site['normalization_symbol']][0]
    return dict(site, type_capacity=int.from_bytes(raw[48:52], 'little'),
                canonical_BSGN_hex=raw.hex(), canonical_BSGN_SHA256=sha256(raw).hexdigest())


def assemble(ctx, *, base, symbols):
    ref, sources, roles, pools = base
    previous = ctx.extension['details']['signatures']
    proof = read(previous)
    prior = S.type_projection(ctx.active, sources)
    types = S.extend_types(ctx, prior[2], prior[3])
    _, old, _, new = types
    source = sources['signatures']
    require(proof['previous'] == ref and proof['generators'] == source['native_canonicalization']
            and proof['results'].keys() == roles.keys()
            and proof['counts']['type_sorts_sha256'] == sha256(old).hexdigest(),
            'Wrong installed signature type domain')
    functions, libraries = S.NATIVE.libraries(read(proof['generators']))
    site, = [read(u['source_model']) for u in source['units'] if u['role'] == S.INVOKE]
    counts = dict(ABI1=0, ABI2=0)
    results = {}
    for role, original in roles.items():
        data = checked(original['assembly']).read_bytes()
        owner = ctx.owner(role)
        if role in pools:
            kind, keys = pools[role], None
            installed = S.pool_source(kind, data, prior[1], old)
            output = S.pool_source(kind, installed, old, new)
        else:
            kind, raw, installed = S.signatures(data, role, prior, functions, site)
            current_site = next_site(site, installed) if role == S.INVOKE else site
            abi, keys, output = S.signatures(installed, role, types, functions, current_site)
            require(abi == kind and raw.keys() == keys.keys(), 'Different signature ABI or labels')
            counts[kind] += len(keys)
        require(owner['previous'] == original['object'] and sha256(installed).hexdigest() == owner['projected_sha256']
                and proof['results'][role]['kind'] == kind, 'Detached physical signature owner')
        ctx.pair(role, output, symbols[role])
        stats = S.COFF.verify(ctx.object(role, previous=True), ctx.object(role), kind,
                              old_sorts=old, sorts=new, records=keys)
        results[role] = dict(stats, kind=kind)
    result = S.summarize(previous, sources, results, counts, old, new)
    require(all(proof['counts'][k] == result['counts'][k] for k in (
                'ABI1', 'ABI2', 'records', 'capacity_fields', 'relocations')), 'Changed signature bindings')
    return dict(result, verified=True, replay_requests=proof['counts']['native_requests'], **B.FLAGS)
