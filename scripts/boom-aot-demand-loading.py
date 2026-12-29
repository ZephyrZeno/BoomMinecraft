"""Move all class-loading headers to one generation derived from the new Class mirrors."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('loading_class', Path(__file__).with_name('boom-aot-class-loading.py'))
L = module_from_spec(spec)
spec.loader.exec_module(L)
B, SYMBOLS = L.B, L.SYMBOLS
read, checked, require = L.read, L.checked, L.require


def identity(records):
    """Preserve type IDs, layouts and contracts, excluding only the per-launch output path."""
    bound = []
    for record in records:
        checked(record['class_file'])
        bound.append(dict(record, class_file=record['class_file']['digest']))
    return bound


def extend(ctx, proof, before):
    jcls, = [u for u in ctx.types['units'] if u['role'] == L.JCLS]
    require(ctx.installed[L.JCLS]['object'] == jcls['previous']
            and ctx.previous['objects'].count(jcls['object']) == 1
            and ctx.build['objects'].index(jcls['previous']) == ctx.previous['objects'].index(jcls['object'])
            and jcls['complete_COFF_equal'] and ctx.types['mirror_capacity_applied'] == ctx.new['type_capacity'],
            'Detached Class mirror batch')
    mirrors = L.mirrors(jcls, ctx.old['type_capacity'], ctx.new['type_capacity'])
    require({str(k): v for k, v in mirrors.items()} == ctx.types['mirrors'], 'Changed Class mirror rows')
    types = L.SOURCE.registry_rows(ctx.old, ctx.new, mirrors, before['types'])
    # Exclude launch-local paths so another occurrence of this exact stop reuses the same generation.
    previous = ctx.extension['details']['class-loading']
    inputs = [previous['digest'], proof['generation'], identity(ctx.new['new_normal_additions']),
              jcls['projected_sha256']]
    epoch, digest = L.SOURCE.generation(inputs, ctx.new['new_normal_additions'], proof['epoch'])
    args = dict(old_epoch=proof['epoch'], epoch=epoch, old_types=before['types'], types=types,
                manifests=before['manifests'])
    return args, dict(previous=previous, generation=digest, previous_epoch=proof['epoch'], epoch=epoch,
                      names=proof['names'], type_rows=len(types) // 16, type_rows_sha256=sha256(types).hexdigest())


def assemble(ctx):
    original, before, proof = L.baseline(ctx.active)
    installed = read(ctx.extension['details']['class-loading'])
    require(all(installed[k] == v for k, v in proof.items()) and installed['components'].keys() == SYMBOLS.keys(),
            'Changed class-loading receipt')
    args, result = extend(ctx, proof, before)
    rows = {}
    for role in SYMBOLS:
        unit, owner = original[role], ctx.owner(role)
        source = L.project(role, checked(unit['assembly']).read_bytes(), **before)
        require(owner['previous'] == unit['object'] and sha256(source).hexdigest() == owner['projected_sha256'],
                'Changed installed class-loading table')
        current = L.project(role, source, **args)
        ctx.pair(role, current, SYMBOLS[role])
        rows[role] = L.COFF.verify(ctx.object(role, previous=True), ctx.object(role), role, **args)
    guards = sum(row['guards'] for row in rows.values())
    require(guards == installed['guards'], 'Missing class-loading generation field')
    L.scope(ctx, args, rows)
    return dict(result, verified=True, components=rows, guards=guards, **B.FLAGS)
