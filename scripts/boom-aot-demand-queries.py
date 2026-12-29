"""Append Class query records for every generated callback in a verified launch batch."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile


spec = spec_from_file_location('demand_queries', Path(__file__).with_name('boom-aot-class-queries.py'))
Q = module_from_spec(spec)
spec.loader.exec_module(Q)
R, S, SYMBOLS = Q.R, Q.STORAGE, Q.SYMBOLS
read, checked, require = Q.read, Q.checked, Q.require


def original_sources(ctx, folder):
    """Recreate the sources of the services that actually own the installed rows."""
    active = ctx.active
    ref, machine, owners = Q.baseline(active)
    receipt = read(ctx.extension['details']['class-queries'])
    require(receipt['previous'] == ref and receipt['proof'] == active.record['normal_proof'],
            'Different Class query lineage')
    raw = Q.project(active, folder, machine, owners)
    for role, before in raw.items():
        data, policy = Q.guarded(ctx, role, before, previous=True)
        owner = ctx.owner(role)
        require(owner['previous'] == active.owner(role)['object']
                and owner.get('policy') == policy and sha256(data).hexdigest() == owner['projected_sha256'],
                'Different linked Class query')
    for role in S.LEXICAL:
        base = (folder / (role + '.asm')).read_bytes()
        unit, = [u for u in active.storage['units'] if u['role'] == role]
        raw[role] = R.MEMBERS.lexical(role, base, ctx.old, active.storage['lexical'][role])
        require(sha256(raw[role]).hexdigest() == unit['projected_sha256'], 'Stale lexical projection')
    return machine, raw


def project(ctx, folder):
    machine, raw = original_sources(ctx, folder)
    units = {}
    for role in Q.QUERY.ROLES:
        owner = ctx.installed[role]
        units[role] = dict(owner, assembly=R.save_bytes(folder / (role + '-current.asm'), raw[role]))
    files = R.Q.Sources(read(ctx.feedback['inventory']))
    try:
        prefix = R.original_domain(files, ctx.old, read(ctx.feedback['inventory']))
        with files.archive_scope():
            plans, model = Q.QUERY.project_units(ctx.new, ctx.receivers['declarations'],
                                                 files.summary['class_literals']['index'], units,
                                                 sources=files, prefix=prefix, prior=ctx.old)
    finally:
        files.close()
    records = ctx.new['new_normal_additions']
    require(model['original_contracts_replayed'] and [r['type_id'] for r in model['qualified_records']]
            == [r['type_id'] for r in records], 'Incomplete query cohort')
    sources = {}
    for plan in plans:
        role, text = plan['role'], plan['text']
        require(Q.QUERY.restore(text, plan['Source_inverse']).encode() == raw[role],
                'Class query table failed to restore')
        R.verify_unchanged_procedures(raw[role].decode(), text)
        if role in S.LEXICAL:
            updated, = [u for u in ctx.storage['units'] if u['role'] == role]
            require(text.encode() == R.MEMBERS.lexical(role, raw[role], ctx.new, ctx.storage['lexical'][role])
                    and sha256(text.encode()).hexdigest() == updated['projected_sha256']
                    and updated['previous'] == units[role]['object']
                    and ctx.previous['objects'].count(updated['object']) == 1,
                    'Conflicting lexical query result')
        else:
            sources[role] = text.encode()
    for role, api in Q.NATIVES.items():
        prior = machine['facts'][role]
        definition, model = read(prior['definition']), read(prior['model'])
        def read_class(record):
            return checked(record['class_file']).read_bytes()
        installed = api.append_generated(model, ctx.active.old, ctx.old, ctx.old['new_normal_additions'], read_class)
        require(api.assembly(definition, installed).encode() == raw[role], 'Changed installed attribute model')
        current = api.append_generated(installed, ctx.old, ctx.new, records, read_class)
        text = api.assembly(definition, current)
        R.verify_unchanged_procedures(raw[role].decode(), text)
        sources[role] = text.encode()
    return sources


def assemble(ctx):
    with tempfile.TemporaryDirectory(dir=ctx.folder, prefix='query-') as tmp:
        sources = project(ctx, Path(tmp))
    for role, source in sources.items():
        data, policy = Q.guarded(ctx, role, source)
        ctx.pair(role, data, SYMBOLS[role], policy=policy)
    return dict(verified=True, previous=ctx.extension['details']['class-queries'], results=Q.check_batch(ctx),
                **Q.B.FLAGS)
