"""Discover original class initializers and bootstrap targets that have no direct method imports."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('implicit_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
READER = B._load('original-replay-reachability')
CALLERS = B._load('original-callback-imports')
MACHINE = B._load('original-callback-import-coff')
CLASSES = B._load('original-entry-class-batch')
TABLES = B._load('boom-aot-tables')
require, checked = B.require, B.checked


class Caller(TABLES.Object):
    """The callback reader releases each side of the COFF pair after inspecting its CALL relocations."""
    def __init__(self, ref):
        super().__init__(checked(ref).read_bytes())

    def close(self):
        self.raw = b''


def combined(initializers, handles, compiled):
    requests = {}
    for row in initializers + handles:
        uid = row['method_id']
        require(type(uid) is int and uid >= 0 and uid not in compiled and requests.setdefault(uid, row) == row,
                'Repeated or inconsistent implicit method target')
    return [requests[uid] for uid in sorted(requests)]


def shared_callers(entry, sources, selected, compiled, sites):
    """A factory belongs to the constant-pool entry shared by all its original callers."""
    hosts = {}
    for label, site in sites.items():
        if 'target' not in site or site.get('deferred'):
            continue
        cid, cp = site['class_id'], site['constant']
        require(label == f'boom_batch_call_{cid}_{cp}_186', 'Mismatched shared factory coordinate')
        hosts.setdefault(cid, set()).add(cp)
    callers = []
    for cid, constants in sorted(hosts.items()):
        cls = sources.classes[cid]
        raw = sources.raw(cls)
        for slot, (uid, declaration) in enumerate(zip(cls['method_ids'], raw.methods, strict=True)):
            if uid in compiled or str(uid) in selected:
                continue
            code = raw.code(declaration)
            if not code or not any(op['opcode'] == 186 and op['operand']['Constant'] in constants
                                   for op in entry.D.CODE.IR.stream(code['bytes'])):
                continue
            method, _, body = entry.D.CODE._method(sources, cls, slot, selected)
            require(body and body['bytes'] == code['bytes'] and method['UID'] == uid
                    and not method['already_selected_Code'], 'Changed shared factory caller')
            callers.append(method)
    return entry._requests(callers)


def query_defaults(entry, sources, previous, compiled, sites):
    """A verified physical Class query still needs Guava's original default method."""
    requests = {}
    getter = None
    for label, site in sorted(sites.items()):
        impl = site.get('implementation', {})
        if site.get('deferred') != 'no-original-code' or impl.get('owner') != 'java/lang/Class':
            continue
        if getter is None:
            getter = B._load('original-unbound-getters')
        cls, cp = sources.classes[site['class_id']], site['constant']
        if not getter.candidate(sources.raw(cls), cp, impl):
            continue
        try:
            plan = getter.site(sources, cls, cp)
            native = getter.installed_query(plan, previous)
        except ValueError as error:
            if type(error).__name__ != 'Deferred':
                raise
            continue
        require(plan['binding_label'] == label and plan['implementation'] == impl
                and native['method'] == site['target'], 'Different Class query caller or target')
        forward = plan['predicate_default']
        uid = forward['method']
        selected = previous['selected_methods']
        if str(uid) not in selected:
            owner = sources.classes[forward['class_id']]
            slot = owner['method_ids'].index(uid)
            method, _, code = entry.D.CODE._method(sources, owner, slot, selected)
            require(code and method['UID'] == uid and method['Code_SHA256'] == forward['code_sha256']
                    and not method['already_selected_Code'], 'Different Predicate forwarder')
            row, = entry._requests([method])
            if uid in compiled:
                require(compiled[uid] == row, 'Mismatched compiled Predicate forwarder')
            else:
                require(requests.setdefault(uid, row) == row, 'Conflicting Predicate forwarder')
        else:
            getter.MEMBER.selected_member(forward, previous)
        site.update(class_query=native, predicate_default=forward)
        del site['deferred']
    return [requests[uid] for uid in sorted(requests)]


def discover(entry, sources, previous, groups, available):
    """Join the original Class and Code, both machine callers and the physical import classification."""
    methods = {m['UID']: m for source, _ in groups for m in source['original_methods']}
    units = {u['UID']: u for _, machine in groups for u in machine['units']}
    replay = READER.Replay(sources, groups, lambda ref: checked(ref).read_bytes())
    require(methods.keys() == units.keys() == replay.requests.keys(), 'Incomplete original object inventory')
    with sources.archive_scope():
        roots, facts = CALLERS._originals(entry, sources, previous, methods, units, sorted(methods))
        dynamic = MACHINE.dynamic_units(entry, sources, previous, facts, units, available=replay.requests,
                                        open_coff=Caller, known=set(available))
        classes = CLASSES.ClassRequirements(entry.D, sources, previous)
        found = classes.collect(entry._requests(roots), roots, replay=replay)
        defaults = query_defaults(entry, sources, previous, replay.requests, dynamic['sites'])
        shared = shared_callers(entry, sources, previous['selected_methods'], replay.requests, dynamic['sites'])
        dynamic.update(shared_callers=shared, query_defaults=defaults)
        requests = combined(entry._requests(found), dynamic['compiler_requests'] + shared + defaults, replay.requests)
    return classes.attach(dict(dynamic=dynamic, requests=requests, class_index=sources.summary['class_state']['index'],
                               required_class_states=[], required_initializers=[], **B.FLAGS))
