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
        requests = combined(entry._requests(found), dynamic['compiler_requests'], replay.requests)
    return classes.attach(dict(dynamic=dynamic, requests=requests, class_index=sources.summary['class_state']['index'],
                               required_class_states=[], required_initializers=[], **B.FLAGS))
