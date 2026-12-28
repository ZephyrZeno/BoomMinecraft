"""Collect declaring classes and their initialization dependencies before replay."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZipFile


def _states(diag, sources):
    index = sources.summary['class_state']['index']
    data = Path(index['path']).read_bytes()
    digest = index.get('digest', index)
    diag.require(len(data) == digest['size'] and sha256(data).hexdigest() == digest['sha256'],
                 'Changed original class state index')
    with ZipFile(BytesIO(data)) as archive:
        diag.require(archive.namelist() == ['classes.jsonl'], 'Expected one original class state index')
        with archive.open('classes.jsonl') as stream:
            rows = [json.loads(line) for line in stream]
    diag.require(all(type(row['class_id']) is int and row['class_id'] == i for i, row in enumerate(rows)),
                 'Original class states must be in ID order')
    return rows


def _field_owner(sources, loader, member):
    """Search the declaration, direct superinterfaces and then the superclass."""
    seen = set()

    def find(loader, name):
        cls = sources.lookup(loader, name)
        if cls is None or cls['id'] in seen:
            return None
        seen.add(cls['id'])
        raw = sources.raw(cls)
        for field in raw.fields:
            if (field['name'], field['descriptor']) == (member['name'], member['descriptor']):
                return cls['id'] if field['access'] & 8 else None
        defining = cls['origin']['loader']
        for interface in raw.interfaces:
            result = find(defining, interface)
            if result is not None:
                return result
        if raw.parent and not raw.access & 0x200:
            return find(defining, raw.parent)
        return None

    return find(loader, member['owner'])


def _active_uses(diag, sources, selection, roots, replay=None):
    """A getstatic, putstatic or new can need a class that owns no queued method."""
    result = set()
    for root in roots:
        cls = sources.lookup(root['loader'], root['owner'])
        diag.require(cls is not None and cls['id'] == root['ClassID']
                     and cls['method_ids'].count(root['UID']) == 1, 'Different original class owner')
        slot = cls['method_ids'].index(root['UID'])
        item, raw, code = diag.CODE._method(sources, cls, slot, selection['selected_methods'])
        diag.require(code and dict(item, loader=root['loader'], owner=root['owner']) == root,
                     'Different original method in class discovery')
        ops = diag.CODE.IR.stream(code['bytes'])
        for op in (ops if replay is None else replay.instructions(item, ops)):
            if op['opcode'] == 187:
                target = sources.lookup(root['loader'], raw.class_name(op['operand']['Constant']))
                if target is not None:
                    result.add(target['id'])
            elif op['opcode'] in (178, 179):
                target = _field_owner(sources, root['loader'], raw.member(op['operand']['Constant']))
                if target is not None:
                    result.add(target)
    return result


class ClassRequirements:
    """Share class discovery across method and factory roots without changing either stop protocol."""

    def __init__(self, diag, sources, selection):
        self.diag, self.sources, self.selection = diag, sources, selection
        self.installed = selection['selected_classes']
        self.known = {row['class_id'] for row in self.installed}
        self.ready = diag._load('original-method-readiness-source')
        self.added, self.initializers = {}, []
        self.states = None

    def collect(self, rows, roots, *, replay=None):
        """Scan only newly reached Code. Return unscheduled class initializers in class ID order."""
        diag, sources = self.diag, self.sources
        missing = set(self.ready.required_classes(rows, [*self.installed, *self.added.values()]))
        missing.update(_active_uses(diag, sources, self.selection, roots, replay) - self.known - self.added.keys())
        if not missing:
            return []
        if self.states is None:
            self.verify = diag._load('class-initializer-source')
            self.states = _states(diag, sources)
            self.owners = {cls['id']: cls for cls in sources.classes}
            diag.require(len(self.owners) == len(sources.classes), 'Duplicate original class ID')
        new = []
        scheduled = {row['method_id'] for row in rows}
        todo = sorted(missing)
        for cid in todo:
            if cid in self.known or cid in self.added:
                continue
            diag.require(type(cid) is int and 0 <= cid < len(self.states) and cid in self.owners,
                         'Missing original class state')
            cls, state = self.owners[cid], self.states[cid]
            if replay is not None and state['diagnostic'] is not None:
                replay.check_definition(sources, cls, state)
            self.verify.original_state(sources, cls, state)
            self.added[cid] = state
            todo.extend(state['dependencies'])
            if state['initializer'] is None:
                continue
            uid = state['initializer']['method']
            diag.require(cls['method_ids'].count(uid) == 1, 'Ambiguous initializer declaration')
            item, _, body = diag.CODE._method(sources, cls, cls['method_ids'].index(uid),
                                              self.selection['selected_methods'])
            diag.require(body and item['name'] == '<clinit>' and item['access'] & 8
                         and not item['already_selected_Code'], 'Expected unselected original initializer')
            self.initializers.append(uid)
            if uid not in scheduled:
                new.append(item)
        return sorted(new, key=lambda m: m['ClassID'])

    def attach(self, batch):
        if not self.added:
            return batch
        return dict(batch, required_class_states=[self.added[i] for i in sorted(self.added)],
                    required_initializers=sorted(self.initializers))


def expand(diag, sources, selection, stop, request, limit):
    """Keep the observed prefix while following each newly required class exactly once.

    A new virtual target can require a declaring class even when its own Code
    has no static accesses. Its initializer can in turn reveal new tables and
    more owners. Collect the states for installation without running them.
    """
    rows = diag.REPLAY.requests(stop, request)
    diag.require(rows == request['compiler_requests'] and type(limit) is int and len(rows) <= limit,
                 'Changed demand batch or invalid method limit')
    requirements = ClassRequirements(diag, sources, selection)
    batch = request
    roots = batch['original_method_roots']
    while new := requirements.collect(rows, roots):
        prefix = batch['original_method_roots']
        extra = [{k: v for k, v in m.items() if k not in ('loader', 'owner')} for m in prefix[1:]]
        extra.extend(new)
        combined = diag.BATCH.partition(
            sources, selection, stop, max_methods=limit, extra_roots=extra, follow_final_calls=True,
            reuse_virtual_tables=True, include_interfaces=True, reuse_interface_tables=True)
        combined.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                        entry=stop['actual_observation'])
        expanded = diag.REPLAY.requests(stop, combined)
        diag.require(expanded[:len(rows)] == rows and combined['original_method_roots'][:len(prefix)] == prefix
                     and combined['calls'][:len(batch['calls'])] == batch['calls']
                     and {m['UID'] for m in new} <= {row['method_id'] for row in expanded[len(rows):]}
                     and len(expanded) <= limit, 'Initializer expansion changed the observed batch')
        rows = expanded
        batch = dict(combined, compiler_requests=rows)
        roots = combined['original_method_roots'][len(prefix):]
    return requirements.attach(batch)
