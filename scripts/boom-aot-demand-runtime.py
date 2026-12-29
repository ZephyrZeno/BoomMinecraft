"""Pair runtime tables for one launch using the installed image and the current batch together."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('batch_extension', Path(__file__).with_name('boom-aot-extension.py'))
E = module_from_spec(spec)
spec.loader.exec_module(E)
B, R, T = E.B, E.R, E.T
D, C = B._load('boom-aot-demand-roots'), B._load('boom-aot-demand-cache')
Z = D.Z
read, write, checked, require = B.read, B.write, B.checked, B.require
GROUPS = ('frames', 'queries', 'dispatch', 'directories', 'fields', 'constructors', 'signatures', 'loading')


class Context:
    """Keep the linked generation separate from the working set of unlinked objects."""

    def __init__(self, feedback):
        self.feedback = feedback
        self.stack = read(feedback['demand_stackwalk'])
        self.storage = read(self.stack['allocation'])
        self.members = read(self.storage['members'])
        self.receivers = read(self.members['receivers'])
        self.types = read(self.receivers['types'])
        roots = read(self.types['roots'])
        self.build = read(read(roots['observation'])['actual_build'])
        self.audit = read(self.build['callback_audit'])
        self.active = E.Context(self.audit['storage'])
        self.extension = read(self.audit['extension'])
        self.original_members = read(self.audit['members'])
        self.proposal = read(roots['proposal'])
        self.factory = read(self.proposal['factory'])
        self.previous = read(self.stack['guards'])
        self.old = self.active.new
        self.new = D.restore(self.old, read(roots['namespace_delta']))
        self.assembler = self.proposal['assembler']
        active = self.active
        stages = (self.stack, self.storage, self.members, self.receivers, self.types, roots, self.proposal)
        require(all(r['verified'] and not r['runtime_metadata_installed'] and not any(r[k] for k in B.FLAGS)
                    for r in stages) and all(r['verified'] for r in (
                        self.build, self.audit, self.original_members, self.extension, self.previous, self.factory))
                and self.build['development_only'] and self.build['EXE'] == self.proposal['previous_image']
                and self.build['linked'] and self.build['inputs_before_after_equal']
                and active.machine_ref == self.audit['metadata'] and active.assembler == self.assembler
                and active.record['namespace'] == self.audit['namespace'] == roots['previous_namespace']
                and active.source == self.storage['previous_storage'] == self.extension['source']
                and self.stack['previous'] == self.extension['details']['stackwalk']
                and self.members['previous_members'] == self.audit['members']
                and self.members['checkpoint'] == feedback['checkpoint']
                and self.stack['allocation'] == feedback['demand_allocation']
                and self.storage['members'] == feedback['demand_members']
                and self.members['receivers'] == feedback['demand_receivers']
                and self.receivers['types'] == feedback['demand_types'] and self.types['roots'] == feedback['demand_roots']
                and roots['proposal'] == feedback['expansion']['proposal'] and roots['observation'] == feedback['observation']
                and read(self.build['translation'])['inventory'] == feedback['inventory']
                and self.stack['rows'] == self.new['method_capacity'] and self.stack['types'] == self.new['type_capacity'],
                'Different physical launch or runtime directory generation')
        D.exact_group(self.factory['group'], self.proposal, self.new)
        current = [u for group in (active.machine, self.original_members, active.storage, self.extension)
                   for u in group['units']]
        self.installed = {u['role']: u for u in current}
        require(len(current) == len(self.installed), 'Duplicate installed directory role')
        self.units = {}

    def owner(self, role):
        unit = self.installed[role]
        obj = unit['object']
        require(unit['complete_COFF_equal'] and self.build['objects'].count(obj) == 1
                and self.previous['objects'].count(obj) == 1
                and self.previous['objects'].index(obj) == self.build['objects'].index(obj),
                'Changed runtime directory slot for ' + role)
        return unit

    def pair(self, role, data, labels, *, imports=(), exports=(), policy=None):
        owner = self.owner(role)
        require(role not in self.units
                and (owner.get('policy') is None) == (policy is None), 'Repeated or unguarded table ' + role)
        unit = C.streamed(Z, self.folder, self.assembler, role, data, owner['object'], reserve_bytes=self.reserve)
        if 'deferred' in unit:
            raise Deferred(unit)
        if policy is not None:
            require(owner['policy']['sites'] == policy['sites'], 'Changed guard count in ' + role)
            unit = dict(unit, policy=policy)
        E.physical_symbols(unit, self.assembler, labels, exports=exports, imports=imports)
        self.units[role] = unit
        return unit

    def object(self, role, *, previous=False):
        unit = self.owner(role) if previous else self.units[role]
        return T.Object(checked(unit['object']).read_bytes())


class Deferred(Exception):
    """A streamed object no longer fits while another job is writing to the same volume."""


def prepare(folder, feedback):
    ctx = Context(feedback)
    ctx.folder, ctx.reserve = folder, 2 << 30
    steps = {}
    for name in GROUPS:
        step = B._load('boom-aot-demand-' + name)
        steps[name] = step.bind(ctx) if hasattr(step, 'bind') else step
    roles = E.roles_for(steps)
    needed = ctx.reserve + (192 << 20) + sum(ctx.owner(r)['object']['digest']['size'] for r in roles)
    if shutil.disk_usage(folder.parent).free < needed:
        return dict(deferred='disk_space', required_bytes=needed, **B.FLAGS)
    folder.mkdir()
    details = {}
    try:
        for name, step in steps.items():
            before = set(ctx.units)
            result = step.assemble(ctx)
            require(ctx.units.keys() - before == step.SYMBOLS.keys(), 'Partial runtime batch ' + name)
            details[name] = write(folder / (name + '.json'), result)
            print('paired demand runtime group', name, len(step.SYMBOLS), flush=True)
    except Deferred as exc:
        return exc.args[0]
    plan = E.guard_plan(ctx.previous, list(ctx.units.values()), roles)
    return write(folder / 'verification.json', dict(verified=True, stackwalk=feedback['demand_stackwalk'],
                 guards=write(folder / 'guards.json', plan), units=list(ctx.units.values()), details=details,
                 runtime_metadata_installed=False, **B.FLAGS))
