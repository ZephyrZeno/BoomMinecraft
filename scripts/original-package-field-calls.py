"""Resolve a field inherited by a different receiver class in the caller's runtime package."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace


spec = spec_from_file_location('package_inherited', Path(__file__).with_name('original-inherited-field-calls.py'))
INHERITED = module_from_spec(spec)
spec.loader.exec_module(INHERITED)
FIELDS = INHERITED.FIELDS
require = FIELDS.require


def plan(method, sources, layouts, maps, *, include_caller=False):
    """Resolve inherited fields on other receivers and optionally fields on the caller itself."""
    cid, slot = method['Class'], method['declared_slot']
    caller = sources.classes[cid]
    loader = caller['origin']['loader']
    raw_class, raw = INHERITED._class(sources, loader, caller['name'])
    require(raw_class == caller and caller['id'] == cid
            and caller['origin']['sha256'] == method['Class_SHA256']
            and 0 <= slot < len(caller['method_ids']) and caller['method_ids'][slot] == method['UID'],
            'Different original field caller')
    owners, constants = {}, {}

    def register(cls, source):
        key, name = cls['id'], cls['name']
        require(cls['origin']['loader'] == loader
                and name.rpartition('/')[0] == caller['name'].rpartition('/')[0],
                'Field requires a different runtime package')
        if name not in owners:
            layout = layouts.get(key)
            require(layout and layout['defining_loader'] == loader, 'Wrong field layout loader')
            owners[name] = FIELDS._layout(key, source, layout, cls['origin']['sha256'])
        require(owners[name][0] == key, 'Ambiguous original class')
        return owners[name]

    def resolve(index):
        if index not in constants:
            member = raw.member(index)
            receiver, source = INHERITED._class(sources, loader, member['owner'])
            require(include_caller or receiver != caller, 'Expected an external receiver')
            layout = register(receiver, source)[2]
            declaring, original, chain = INHERITED._declaring(sources, receiver, member)
            require(receiver == caller or len(chain) > 1, 'Expected an inherited declaration')
            register(declaring, original)
            constants[index] = dict(member, owner=declaring['name']), member['owner'], layout, chain
        return constants[index][0]

    view = SimpleNamespace(methods=raw.methods, code=raw.code, member=resolve)
    sites = FIELDS._plan(method, view, maps, owners.get)
    require(any(constants[site['constant']][3][0] != cid for site in sites), 'Expected external field uses')
    records = {row['id']: row['rows'] for row in maps}
    for site in sites:
        _, name, layout, chain = constants[site['constant']]
        _, owner, _, slots, _ = owners[site['field']['owner']]
        index = site['index']
        require(chain[-1] == cid or not owner.fields[index]['access'] & 2, 'Private external field')
        actual = [f for f in layout['fields'] if f['member'] == slots[index]['member']]
        width = site['storage_bytes']
        require(len(actual) == 1 and actual[0]['reference'] is site['reference']
                and actual[0]['storage_bytes'] == width, 'Field absent from receiver layout')
        offset = actual[0]['offset']
        prefix = layout['reference_prefix'] * 8
        require(type(offset) is int and 0 <= offset <= layout['payload_bytes'] - width
                and offset % width == 0 and (offset + width <= prefix if site['reference'] else offset >= prefix)
                and dict(receiver_class=chain[0], offset=offset) in records[site['map_id']],
                'Missing or invalid receiver-specific field offset')
        site.update(symbolic_owner=name, declaring_class=chain[-1], resolution=chain, receiver_offset=offset)
    return sites
