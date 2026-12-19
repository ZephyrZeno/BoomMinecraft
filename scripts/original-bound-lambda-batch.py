"""Expand private bound Lambda implementation dependencies during original selection.

The callback sees original method IDs only. A generated factory remains a
separate obligation until its Class, assembly and metadata join the build.
No proposed symbol is counted as an existing definition or native provider.
"""
import hashlib
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = _load('normal-lambda-bound-private-runtime')
require = F.require
PROTOCOL = F.C.BOOTSTRAP + '.metafactory' + F.C.DESCRIPTOR


def _method(member):
    return dict(class_id=member['class_id'], name=member['name'], descriptor=member['descriptor'],
                source_sha256=member['class_sha256'], code_sha256=member['code_sha256'])


def _bound_profile(sources, host, constant):
    kind = F.F.implementation_kind(sources.raw(host), constant)
    require(kind in (5, 7), 'Bound private instance handle required')
    return F.MIXED if kind == 5 else F


def qualify(sources, row, methods, *, profile=None, caller_for_binding=None):
    binding, cid = row['binding'], row['class_id']
    require(row['kind'] == 'invokedynamic' and type(cid) is int and 0 <= cid < len(sources.classes),
            'Original invokedynamic caller required')
    host = sources.classes[cid]
    require(host['id'] == cid and row['source_sha256'] == host['origin']['sha256'],
            'Bound factory host identity changed')
    if profile is None:
        profile = _bound_profile(sources, host, binding['constant'])
    plan = profile.site(sources, host, binding['constant'])
    if profile is F.MIXED:
        require(plan['rule'] == profile.PRIVATE.F.RULE and plan['captures']
                and plan['invocation']['receiver_source'] == 'capture0',
                'Private REF_invokeVirtual with captured receiver required')
    if caller_for_binding is None:
        instruction, = profile.instructions(plan)
    else:
        instruction = caller_for_binding(plan, binding, methods)
    label = plan['binding_label']
    require(row['symbol'] == label and binding == dict(label=label, kind='invokedynamic',
            caller_class=cid, caller_method=instruction['method'], constant=plan['constant'],
            opcode=186, resolved_method=None, descriptor=plan['factory_descriptor'],
            implemented=False, protocol=PROTOCOL), 'Bound factory request differs from the original instruction')
    caller = dict(class_id=cid, name=instruction['name'], descriptor=instruction['descriptor'],
                  source_sha256=row['source_sha256'], code_sha256=instruction['code_sha256'])
    require(methods.get(instruction['method']) == caller, 'Factory caller Code is not in the current selection')
    blob = profile.generated_class(plan)
    return dict(contract=plan, class_sha256=hashlib.sha256(blob).hexdigest(),
                semantics=profile.semantics(blob, plan), caller=caller, target=_method(plan['implementation_member']))


class Expansion:
    """Wrap one dependency traversal, retaining all unhandled source diagnostics."""

    qualify = staticmethod(qualify)

    def __init__(self, sources, previous, select, *, max_methods=4096):
        self.sources, self.select = sources, select
        self.previous = {int(k): v for k, v in previous['selected_methods'].items()}
        self.max_methods = max_methods
        self.factories = {}
        self.direct = {}
        self.rounds = []
        self.last = None

    def __call__(self, roots):
        ids = list(roots)
        for uid in self._targets():
            if uid not in self.previous and uid not in ids:
                ids.append(uid)
        ids.extend(uid for uid in self.direct if uid not in ids)
        while True:
            require(len(ids) <= self.max_methods, 'Expansion exceeds method budget')
            step = self.select(tuple(ids))
            self.last = step
            methods = step['methods']
            require(len(methods) <= self.max_methods, 'Expansion exceeds method budget')
            require(methods.keys().isdisjoint(self.previous), 'Expected a delta of new Java methods')
            require(all(methods.get(uid) == identity for uid, identity in self.direct.items()),
                    'A directly reached dispatch target changed during reselection')
            pending, found = [], {}
            for row in step['frontiers']:
                binding = row.get('binding') or {}
                if row['kind'] != 'invokedynamic' or binding.get('protocol') != PROTOCOL:
                    pending.append(row)
                    continue
                label = row['symbol']
                require(label not in found, 'Duplicate private factory')
                if label in self.factories:
                    old = self.factories[label]
                    require(row == old['frontier'] and methods.get(binding['caller_method']) == old['caller'],
                            'Selected bound factory changed during dependency traversal')
                    found[label] = old
                    continue
                try:
                    proof = self.qualify(self.sources, row, methods)
                except ValueError:
                    # An unsupported bootstrap or altered caller must still block selection.
                    pending.append(row)
                    continue
                found[label] = dict(proof, frontier=row)
            require(self.factories.keys() <= found.keys(), 'Previously selected private factory disappeared')
            self.factories = found
            missing = []
            for uid, expected in self._targets().items():
                if uid in self.previous or uid in methods:
                    require(methods.get(uid, self.previous.get(uid)) == expected,
                            'Private implementation does not match the declared target')
                elif uid in ids:
                    require(pending, 'Selector omitted a requested private implementation')
                else:
                    missing.append(uid)
            # A table may defer a target that the same pass selects through
            # a direct call. Revisit it explicitly, keeping the table intact.
            overlaps = sorted(uid for uid in methods if f'boom_m{uid}' in step['lazy_targets'])
            require(not set(overlaps).intersection(ids), 'Explicit target still marked lazy')
            for uid in overlaps:
                self.direct[uid] = methods[uid].copy()
            self.rounds.append(dict(explicit=ids[:], methods=sorted(methods), factories=sorted(found),
                                    added=missing, direct=overlaps, unresolved=[row['symbol'] for row in pending]))
            if not missing and not overlaps:
                # Only the Java dependency pass can close here. The raw selector
                # result still carries every unresolved factory for emission.
                return dict(step, frontiers=pending, required_factories=sorted(found))
            ids.extend(sorted(missing + overlaps))

    def _targets(self):
        targets = {}
        for item in self.factories.values():
            uid = item['contract']['implementation_member']['method']
            require(targets.setdefault(uid, item['target']) == item['target'], 'Conflicting private method identities')
        return targets

    def proposal(self):
        require(self.last is not None, 'Missing original selection')
        return dict(factories=self.factories.copy(), rounds=self.rounds[:], targets=sorted(self._targets()),
                    raw_frontiers=self.last['frontiers'], actual_graph_installed=False, link_ready=False,
                    compiled=False, linked=False, executed=False, full_game_ready=False)
