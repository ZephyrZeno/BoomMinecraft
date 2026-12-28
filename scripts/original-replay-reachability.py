"""Use paired resolution calls to schedule the next launch compilation.

Class resolution can end a basic block before its last bytecode. Only
independently verified calls may limit a speculative walk. This module
neither selects methods for linking nor proves classpath absence.
"""
from collections import defaultdict
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RESOLUTION = _load('class-resolution-replay-bindings-source')
FLOW = RESOLUTION.FLOW
require = RESOLUTION.BASE.require


def _request(method):
    return dict(class_id=method['Class'], method_id=method['UID'], name=method['name'],
                descriptor=method['descriptor'], class_sha256=method['Class_SHA256'],
                code_sha256=method['Code_SHA256'])


def _flow(sources, method, unit, sites, read_assembly):
    """Check the class, exception ranges, constant pool, assembly and object imports together."""
    host = sources.classes[method['Class']]
    raw = sources.raw(host)
    code = FLOW.original_code(sources, host, method)
    require(host['origin']['sha256'] == method['Class_SHA256'] and not host['origin'].get('generated')
            and not host['origin'].get('transformed') and sha256(code['bytes']).hexdigest() == method['Code_SHA256'],
            'Original resolution code differs')
    for site in sites:
        binding = site['binding']
        cp, op = binding['constant'], binding['opcode']
        require(binding in method['bindings'] and 0 < cp < len(raw.cp) and raw.cp[cp],
                'Missing resolution binding or original constant')
        if op in FLOW.CLASS_OPERANDS:
            name = raw.class_name(cp)
            require(raw.cp[cp][0] == 7 and name == binding['descriptor'], 'Different resolution class')
        else:
            ref = raw.member(cp)
            name = ref['owner']
            require(178 <= op <= 185 and ref['descriptor'] == binding['descriptor']
                    and name == binding.get('resolution_owner', binding['protocol']),
                    'Different resolution member')
        if 'resolution_path' not in binding:
            require(name == binding['protocol'] and sources.lookup(host['origin']['loader'], name) is None,
                    'Resolution class is present')
    data = read_assembly(unit['assembly'])
    require(sha256(data).hexdigest() == method['assembly_SHA256'], 'Changed resolution assembly')
    result = FLOW.check_emission(method, sites, data.decode('utf8').replace('\r\n', '\n'))
    # checkcast/instanceof of null can continue without resolving the class.
    # Preserve those instructions, and always preserve reachable handlers.
    stops = {r['PC'] for r in sites if r['binding']['opcode'] not in FLOW.NULLABLE_CASTS}
    return set(result['reachable_PCs']) - stops, result


class PendingDefinition(ValueError):
    """An original class cannot yet be initialized because a direct supertype is absent."""

    def __init__(self, state, name):
        super().__init__(state['diagnostic'])
        self.detail = dict(class_id=state['class_id'], owner=state['name'], missing=name,
                           source_sha256=state['source_sha256'], diagnostic=state['diagnostic'])


class Replay:
    """Keep each successful original method separate from failed and unrequested work."""

    def __init__(self, sources, batches, read_assembly):
        self.requests, self.allowed, self.proofs = {}, {}, {}
        failed = set()
        for source, machine in batches:
            _, methods = RESOLUTION._inventory(source, sources.classes)
            units = {row['UID']: row for row in machine['units']}
            require(machine['verified'] and machine['complete_COFF_equal'] and not machine['linked']
                    and not machine['executed'] and not machine['actual_graph_installed']
                    and len(units) == len(machine['units']) and units.keys() == methods.keys()
                    and not methods.keys() & self.requests.keys(), 'Unpaired or repeated precompiled method')
            rejected = {row['UID'] for row in source['failed_methods']}
            require(len(rejected) == len(source['failed_methods']) and not rejected & methods.keys(),
                    'A failed method cannot provide its own assembly')
            failed.update(rejected)
            sites = defaultdict(list)
            for row in source['missing_class_call_sites']:
                sites[row['UID']].append(row)
            if sites:
                # This also checks every indirect class-definition path.
                RESOLUTION.project(source, sources.classes)
            for uid, method in methods.items():
                unit = units[uid]
                label = f'boom_m{uid}'
                require(unit['complete_COFF_equal'] and sorted(unit['exports']) == [label, label + '_body']
                        and method['assembly_SHA256'] == unit['assembly']['digest']['sha256'],
                        'Precompiled assembly identity differs')
                self.requests[uid] = _request(method)
                imports = {x for x in unit['imports'] if x.startswith('boom_batch_missing_class_')}
                require(imports == {row['label'] for row in sites.get(uid, ())},
                        'Original resolution calls differ from machine imports')
                if uid in sites:
                    self.allowed[uid], self.proofs[uid] = _flow(sources, method, unit, sites[uid], read_assembly)
        self.failed = sorted(failed - self.requests.keys())

    @staticmethod
    def check_definition(sources, cls, state):
        """Stop before admitting this state. Other verification errors must still abort the walk."""
        origin = cls['origin']
        raw = sources.raw(cls)
        require(state['class_id'] == cls['id'] and state['name'] == raw.name == cls['name']
                and state['access'] == raw.access == cls['access'] and state['source_sha256'] == origin['sha256']
                and not origin.get('generated') and not origin.get('transformed'),
                'Different original definition')
        for name in (raw.parent, *raw.interfaces):
            if (name and state['diagnostic'] == 'Definition required: ' + name
                    and sources.lookup(origin['loader'], name) is None):
                raise PendingDefinition(state, name)
        raise ValueError('Unverified class state diagnostic')

    def instructions(self, caller, ops):
        uid = caller['UID']
        if uid not in self.allowed:
            return ops
        require(self.requests[uid] == dict(class_id=caller['ClassID'], method_id=uid,
                name=caller['name'], descriptor=caller['descriptor'],
                class_sha256=caller['origin']['sha256'], code_sha256=caller['Code_SHA256']),
                'Resolution proof belongs to different original code')
        return (op for op in ops if op['pc'] in self.allowed[uid])

    def scheduled(self, rows):
        """Only exclude requests matching the current walk, never a failed UID."""
        ids = []
        for row in rows:
            uid = row['method_id']
            if uid in self.requests:
                require(self.requests[uid] == row, 'Earlier compilation differs from requested code')
                ids.append(uid)
        return ids
