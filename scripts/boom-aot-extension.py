"""Bind additional runtime tables to the exact callback and preserve all physical predecessor slots."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('extension_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
R = B._load('boom-aot-registration')
T = B._load('boom-aot-tables')
GUARDS = R.INC.GUARDS
read, write, checked, artifact, require = B.read, B.write, B.checked, B.artifact, B.require
GROUPS = ('constant-pool', 'stackwalk', 'class-queries', 'method-dispatch', 'class-loading', 'signatures')


class Context:
    """One unlinked callback in a pinned development image. No executable is modified."""
    def __init__(self, storage_ref):
        self.source = storage_ref
        self.storage = read(storage_ref)
        self.members = read(self.storage['source'])
        self.machine_ref = self.members['source']
        self.machine = read(self.machine_ref)
        self.record = read(self.machine['source'])
        self.build = read(self.record['parent'])
        self.parent = read(self.build['parent'])
        self.assembler = self.machine['assembler']
        self.new = read(self.record['namespace'])
        self.old = read(self.record['previous_namespace'])
        self.previous = read(self.storage['guards'])
        self.owners = {unit['role']: unit for unit in self.parent['changed_units']}
        require(all(step['verified'] and not step['runtime_metadata_installed'] and not any(step[k] for k in B.FLAGS)
                    for step in (self.storage, self.members, self.machine, self.record))
                and self.build['linked'] and self.build['verified'] and self.build['development_only']
                and self.parent['verified'] and self.previous['verified']
                and len(self.owners) == len(self.parent['changed_units'])
                and self.machine['namespace'] == self.record['namespace']
                and self.new['old_namespace'] == self.record['previous_namespace'] == self.parent['namespace']
                and self.assembler == self.record['assembler'] == read(self.build['runtime_adaptation'])['assembler']
                and self.previous['objects'].count(self.machine['trace']) == 1,
                'Unverified runtime table predecessors')
        self.units = {}

    def owner(self, role):
        unit = self.owners[role]
        require(unit['complete_COFF_equal'] and self.previous['objects'].count(unit['object']) == 1
                and self.build['objects'].count(unit['object']) == 1,
                'Missing or replaced predecessor for ' + role)
        return unit

    def capture(self, unit):
        role = unit['role']
        require(role not in self.units and unit['complete_COFF_equal']
                and unit['previous'] == self.owner(role)['object'], 'Duplicate or wrong table predecessor')
        self.units[role] = unit

    def pair(self, role, source, *, policy=None, exports=(), imports=()):
        unit = self.streamed(self.folder, self.assembler, role, source, self.owner(role)['object'],
                             reserve_bytes=self.reserve, policy=policy)
        require(unit['add_exports'] == sorted(exports) and unit['add_imports'] == sorted(imports)
                and not unit['removed_imports'],
                'Unexpected symbol changes in ' + role)
        self.capture(unit)
        return unit

    def object(self, role, *, previous=False):
        unit = self.owner(role) if previous else self.units[role]
        return T.Object(checked(unit['object']).read_bytes())

    def plan(self, roles):
        return guard_plan(self.previous, list(self.units.values()), roles)


def guard_plan(previous, units, roles):
    result = GUARDS.compose(previous, units, required_roles=set(roles), additions=[])
    result.pop('selection')
    require(result['sites'] == previous['sites'] and len(result['objects']) == len(previous['objects']),
            'Unexpected object or stack guard change')
    return dict(result, verified=True)


def groups(ctx):
    steps = {}
    for key in GROUPS:
        step = B._load('boom-aot-' + key)
        steps[key] = step.bind(ctx) if hasattr(step, 'bind') else step
    return steps


def roles_for(steps):
    roles = [role for step in steps.values() for role in step.SYMBOLS]
    require(roles and len(roles) == len(set(roles)), 'Conflicting runtime directory owners')
    return roles


def prefix(steps, details):
    keys = list(steps)[:len(details)]
    require(keys and set(keys) == details.keys() and len(keys) < len(steps),
            'Expected a proper prefix of runtime table groups')
    return {key: steps[key] for key in keys}


def assemble(folder, storage, *, materialize, streamed, reserve_bytes, resume=None):
    ctx = Context(storage)
    ctx.materialize, ctx.streamed, ctx.reserve, ctx.folder = materialize, streamed, reserve_bytes, folder
    steps = groups(ctx)
    roles = roles_for(steps)
    details = {}
    if resume is not None:
        receipt = read(resume)
        saved = prefix(steps, receipt['details'])
        validate(ctx, receipt, saved)
        details.update(receipt['details'])
    needed = sum(ctx.owner(role)['object']['digest']['size'] + (4 << 20) for role in roles if role not in ctx.units)
    require(shutil.disk_usage(folder.parent).free >= reserve_bytes + needed, 'Insufficient space for runtime tables')
    folder.mkdir()
    for key, step in steps.items():
        if key in details:
            continue
        directory = folder / key
        directory.mkdir()
        before = set(ctx.units)
        result = step.assemble(ctx, directory)
        require(ctx.units.keys() - before == step.SYMBOLS.keys(), 'Incomplete runtime table group')
        details[key] = write(directory / 'verification.json', result)
        print('assembled runtime tables', key, len(step.SYMBOLS), flush=True)
    plan = ctx.plan(roles)
    return write(folder / 'verification.json', dict(verified=True, source=storage, namespace=ctx.record['namespace'],
                 units=list(ctx.units.values()), details=details, guards=write(folder / 'guards.json', plan),
                 runtime_metadata_installed=False, **B.FLAGS))


def physical_symbols(unit, assembler, labels, *, exports=(), imports=()):
    """Prove physical imports and exports, including any existing stack helper."""
    names, refs = B.COFF.link_symbols(checked(unit['previous']))
    require(set(labels) <= names and names.isdisjoint(exports) and refs.isdisjoint(imports),
            'Unbound or previously defined directory symbol')
    if 'streamed_pair' in unit:
        pair = unit['streamed_pair']
        require(pair['assembler_sha256'] == assembler['digest']['sha256']
                and unit['projected_sha256'] == pair['projected_sha256']
                and unit['object']['digest']['sha256'] == pair['object_sha256'][0]
                and pair['normalized_sha256'] == pair['paired_sha256'] == B.PAIR._normalized(checked(unit['object']))
                and unit['add_exports'] == sorted(exports) and unit['add_imports'] == sorted(imports)
                and not unit['removed_imports'],
                'Different assembly pair ' + unit['role'])
        names, refs = names.union(exports), refs.union(imports)
    else:
        require(unit['complete_byte_stream_digest_equal'] and unit['object']['digest'] == unit['object_digest']
                and 'policy' not in unit and not exports and not imports, 'Missing direct readonly COFF proof')
    if 'policy' in unit:
        require(unit['policy']['projected_sha256'] == unit['projected_sha256']
                and GUARDS.STACK.HELPER.decode('ascii') in refs, 'Missing runtime guard')
    return dict(role=unit['role'], object=unit['object'], complete_COFF_equal=True, exports=names, imports=refs)


def audit(extension, storage, machine_ref):
    receipt = read(extension)
    ctx = Context(storage)
    require(ctx.machine_ref == machine_ref, 'Wrong runtime table parent')
    return validate(ctx, receipt, groups(ctx))


def validate(ctx, receipt, steps):
    roles = roles_for(steps)
    require(receipt['verified'] and receipt['source'] == ctx.source
            and receipt['namespace'] == ctx.record['namespace'] and not receipt['runtime_metadata_installed']
            and not any(receipt[k] for k in B.FLAGS) and receipt['details'].keys() == steps.keys(),
            'Unexpected runtime table generation')
    for unit in receipt['units']:
        ctx.capture(unit)
    require(ctx.plan(roles) == read(receipt['guards']), 'Different runtime table composition')
    changes, required, checks = [], {}, {}
    for key, step in steps.items():
        checks[key] = step.verify(ctx, read(receipt['details'][key]))
        for role, symbols in step.SYMBOLS.items():
            unit = ctx.units[role]
            extra = checks[key].get('added_symbols', {}).get(role, {})
            claimed = [*symbols, *extra.get('exports', [])]
            require(required.keys().isdisjoint(claimed), 'Ambiguous runtime export')
            changes.append(physical_symbols(unit, ctx.assembler, symbols, **extra))
            required.update(dict.fromkeys(claimed, unit['object']))
    return receipt, changes, required, checks
