"""Resolve instance fields named through the original receiver class, including inherited storage."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


_spec = importlib.util.spec_from_file_location(
    'inherited_field_calls', Path(__file__).with_name('original-instance-field-calls.py'))
FIELDS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(FIELDS)
require = FIELDS.require


def _class(sources, loader, name):
    cls = sources.lookup(loader, name)
    require(cls and cls['name'] == name and sources.classes[cls['id']] == cls
            and not cls['origin'].get('generated'), 'Missing original field hierarchy')
    raw = sources.raw(cls)
    require(raw.name == name and raw.access == cls['access']
            and list(raw.interfaces) == cls['interfaces'] and (raw.parent or '') == (cls['superclass'] or ''),
            'Different field hierarchy in class file')
    return cls, raw


def _declaring(sources, caller, member):
    """Search the declaring class, then its interfaces before advancing to its parent."""
    require(member['owner'] == caller['name'], 'Expected field named through caller')
    signature = member['name'], member['descriptor']
    visited, interfaces, active = [], set(), set()

    def candidates(raw):
        return [f for f in raw.fields if (f['name'], f['descriptor']) == signature]

    def check_interface(loader, name):
        cls, raw = _class(sources, loader, name)
        cid = cls['id']
        require(raw.access & 0x200 and cid not in active, 'Invalid field interface hierarchy')
        if cid in interfaces:
            return
        # An interface declaration can hide the instance field in a superclass.
        require(not candidates(raw), 'Field resolves through an interface')
        active.add(cid)
        for parent in raw.interfaces:
            check_interface(cls['origin']['loader'], parent)
        active.remove(cid)
        interfaces.add(cid)

    loader = caller['origin']['loader']
    cls, raw = _class(sources, loader, caller['name'])
    require(cls == caller, 'Wrong symbolic field class')
    while True:
        cid = cls['id']
        require(cid not in visited and not raw.access & 0x200, 'Invalid field superclass chain')
        visited.append(cid)
        hits = candidates(raw)
        if hits:
            require(len(hits) == 1, 'Ambiguous field declaration')
            access = hits[0]['access']
            if cls != caller:
                same_package = (cls['origin']['loader'] == loader
                                and cls['name'].rpartition('/')[0] == caller['name'].rpartition('/')[0])
                require(not access & 2 and (access & 5 or same_package), 'Inaccessible inherited field')
            return cls, raw, visited
        for name in raw.interfaces:
            check_interface(cls['origin']['loader'], name)
        require(raw.parent, 'Missing instance field declaration')
        cls, raw = _class(sources, cls['origin']['loader'], raw.parent)


def plan(method, sources, layouts, maps):
    """Bind each original constant to its declaration and verify storage in the receiver layout."""
    cid, slot = method['Class'], method['declared_slot']
    caller = sources.classes[cid]
    require(caller['id'] == cid and caller['origin']['sha256'] == method['Class_SHA256']
            and 0 <= slot < len(caller['method_ids']) and caller['method_ids'][slot] == method['UID'],
            'Different original method owner')
    raw = sources.raw(caller)
    owners, resolved = {}, {}

    def register(cls, source):
        key, name = cls['id'], cls['name']
        if name not in owners:
            layout = layouts.get(key)
            require(layout and layout['defining_loader'] == cls['origin']['loader'], 'Different layout loader')
            owners[name] = FIELDS._layout(key, source, layout, cls['origin']['sha256'])
        require(owners[name][0] == key, 'Ambiguous declaring class in loader namespace')

    def member(index):
        if index not in resolved:
            symbolic = raw.member(index)
            cls, source, chain = _declaring(sources, caller, symbolic)
            register(cls, source)
            resolved[index] = dict(symbolic, owner=cls['name']), chain
        return resolved[index][0]

    register(caller, raw)
    # Keep original method bytes and CP indices. Only the field lookup uses the resolved owner.
    view = SimpleNamespace(methods=raw.methods, code=raw.code, member=member)
    sites = FIELDS._plan(method, view, maps, owners.get)
    receiver = owners[caller['name']][2]
    for site in sites:
        _, chain = resolved[site['constant']]
        owner, slot = chain[-1], site['index']
        declared = owners[site['field']['owner']][3][slot]
        actual = [f for f in receiver['fields'] if (f['member']['owner'], f['member']['index']) == (owner, slot)]
        require(len(actual) == 1 and actual[0]['member'] == declared['member']
                and actual[0]['reference'] is site['reference'] and actual[0]['storage_bytes'] == site['storage_bytes'],
                'Inherited field does not match the receiver layout')
        offset = actual[0]['offset']
        width = site['storage_bytes']
        prefix = receiver['reference_prefix'] * 8
        require(type(offset) is int and 0 <= offset <= receiver['payload_bytes'] - width and offset % width == 0
                and (offset + width <= prefix if site['reference'] else offset >= prefix),
                'Invalid inherited field offset')
        record, = [m for m in maps if m['id'] == site['map_id']]
        require(dict(receiver_class=cid, offset=offset) in record['rows'], 'Missing receiver-specific field offset')
        site.update(symbolic_owner=caller['name'], declaring_class=owner, resolution=chain, receiver_offset=offset)
    return sites
