"""Materialize original class descriptors and static cells without admitting pending initializers."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack, unpack_from
import shutil


spec = spec_from_file_location('demand_class_data', Path(__file__).with_name('boom-aot-metadata.py'))
Z = module_from_spec(spec)
spec.loader.exec_module(Z)
R, B = Z.R, Z.B
S = B._load('original-class-state-batch-delta')
read, checked, require = B.read, B.checked, B.require
COUNT = 'boom_probe_static_root_count'
ROOTS = 'boom_probe_static_roots'
CLASS_MAP = 'boom_java_class_initialization_map'


def layout(states):
    """A reference or failure root must occur exactly once in the scanned prefix."""
    classes, roots, scalars = [], [], []
    for row in states:
        cid = row['class_id']
        require(type(cid) is int and cid >= 0 and not row['diagnostic'], 'Invalid original class state')
        classes.append(cid)
        for field in row['fields']:
            require(field['access'] & 8 and type(field['reference']) is bool and type(field['index']) is int
                    and field['index'] >= 0, 'Invalid original static field')
            cells = roots if field['reference'] else scalars
            cells.append(f"boom_s{cid}_{field['index']}")
        roots.append(f'boom_batch_class_failure_root{cid}')
    require(classes and classes == sorted(set(classes)) and len(set(roots + scalars)) == len(roots) + len(scalars),
            'Repeated class or static cell')
    return classes, roots, scalars


def section(obj, name):
    parts = [s for s in obj.sections.values() if s['name'] == name]
    require(len(parts) == 1, 'Missing or ambiguous ' + name)
    return parts[0]


def variable(obj, part, name, size):
    _, at, sid, kind, storage = obj.public[name]
    require(sid == part['id'] and storage == 2 and kind == 0 and at % 8 == 0
            and 0 <= at <= part['size'] - size, 'Wrong variable layout for ' + name)
    return at


def root_count(obj):
    data = section(obj, '.rdata')
    offset = variable(obj, data, COUNT, 8)
    return unpack_from('<Q', obj.bytes(data, offset, 8))[0]


def verify_pointers(obj, part, expected):
    wanted = expected.copy()
    for at, kind, width, target in obj.relocations(part):
        if at not in expected:
            continue
        symbol = expected[at]
        require(at in wanted and kind == 1 and width == 8 and symbol is not None
                and target == obj.public.get(symbol, (symbol, 0, 0, 0, 2)),
                'Changed class descriptor or map pointer')
        del wanted[at]
    require(not any(wanted.values()), 'Required storage pointer missing')


def check_roots(old, current, roots, scalars):
    previous, new = section(old, '.bss'), section(current, '.bss')
    count = root_count(old)
    first = variable(old, previous, ROOTS, 8 * count)
    end = first + count * 8
    growth = len(roots) * 8
    require(variable(current, new, ROOTS, 8 * (count + len(roots))) == first
            and root_count(current) == count + len(roots)
            and new['size'] == previous['size'] + growth + len(scalars) * 8
            and not new['start'] and not new['nrel'] and new['flags'] == previous['flags']
            and new['flags'] & 0xe0000080 == 0xc0000080, 'Changed static root region')
    for name, (_, at, sid, _, _) in old.public.items():
        if sid == previous['id']:
            shift = growth if at >= end else 0
            require(variable(current, new, name, 8) == at + shift, 'Retained static slot moved across root boundary')
    for i, name in enumerate(roots):
        require(variable(current, new, name, 8) == end + i * 8, 'Noncontiguous new root')
    for i, name in enumerate(scalars):
        require(variable(current, new, name, 8) == previous['size'] + growth + i * 8,
                'Scalar inside root span or retained storage')
    return count


def verify_objects(old, current, states):
    ids, roots, scalars = layout(states)
    names = {f'boom_class{cid}' for cid in ids} | set(roots) | set(scalars)
    require(names.isdisjoint(old.public) and old.public.keys() | names == current.public.keys(),
            'Unrelated exported class storage')
    count = check_roots(old, current, roots, scalars)
    for name in ('.text$mn', '.pdata', '.xdata'):
        a, b = section(old, name), section(current, name)
        require(a['flags'] == b['flags'] and old.bytes(a, 0, a['size']) == current.bytes(b, 0, b['size'])
                and list(old.relocations(a)) == list(current.relocations(b)), 'Changed code or unwind information')
    before, after = section(old, '.data'), section(current, '.data')
    readonly, prior = section(current, '.rdata'), section(old, '.rdata')
    require(before['size'] + 64 * len(states) == after['size'] and before['flags'] == after['flags']
            and old.bytes(before, 0, before['size']) == current.bytes(after, 0, before['size']),
            'Expected appended writable class descriptors')
    left = variable(old, prior, CLASS_MAP, 16 * (ids[-1] + 1))
    right = variable(current, readonly, CLASS_MAP, 16 * (ids[-1] + 1))
    require(left == right and prior['size'] == readonly['size'] and prior['flags'] == readonly['flags'],
            'Changed class map position or extent')
    old_map, new_map, pointers = {}, {}, {}
    for i, cid in enumerate(ids):
        name, thunk = f'boom_class{cid}', f'boom_batch_initialize_{cid}'
        at = variable(current, after, name, 64)
        require(at == before['size'] + i * 64 and current.bytes(after, at, 64) ==
                pack('<4IQII4Q', 0x434c4153, 2, 0, 0, 0, cid, 0, 0, 0, 0, 0), 'Changed ClassDescriptor64')
        pos = left + 16 * cid
        require(current.bytes(readonly, pos, 16) == old.bytes(prior, pos, 16) == bytes(16),
                'Unexpected class table addend')
        old_map[pos], old_map[pos + 8] = None, thunk
        new_map[pos], new_map[pos + 8] = name, None
        pointers[at + 16] = thunk
        pointers[at + 56] = f'boom_batch_class_failure_root{cid}'
    verify_pointers(old, prior, old_map)
    verify_pointers(current, readonly, new_map)
    verify_pointers(current, after, pointers)
    return dict(classes=ids, roots_before=count, roots_after=count + len(roots), roots=roots, scalars=scalars,
                provided=sorted(names), descriptor_pointers=len(pointers), map_updates=len(ids))


def prepare(output, build, banks, sources, context, dispatch_ref, ml, *, reserve_bytes=2 << 30, lookup=None):
    dispatch = read(dispatch_ref)
    evidence = read(dispatch['implicit'])
    states = evidence['required_class_states']
    if not states:
        return None
    if any(row['diagnostic'] or not (row['dependencies'] or row['initializer']
           or any(f['constant'] is not None for f in row['fields'])) for row in states):
        return dict(deferred='unsupported_class_state', **B.FLAGS)
    audit = read(build['callback_audit'])
    metadata = read(audit['metadata'])
    record = read(metadata['source'])
    role = R.DISPATCH
    source, = [u for u in record['units'] if u['role'] == role]
    owner, = [u for u in metadata['units'] if u['role'] == role]
    previous = owner['object']
    require(audit['verified'] and metadata['verified'] and owner['complete_COFF_equal']
            and record['namespace'] == context[0] == audit['namespace'] and record['selection'] == context[1]
            and record['assembler'] == ml and role not in record['guard_inputs']
            and build['objects'].count(previous) == 1 and owner['projected_sha256'] == source['projected_digest']['sha256']
            and evidence['class_index'] == sources.summary['class_state']['index'], 'Different class storage owner')
    if shutil.disk_usage(output.parent).free < reserve_bytes:
        return dict(deferred='disk_space', required_bytes=reserve_bytes, **B.FLAGS)
    checked(evidence['class_index'])
    ids, roots, scalars = layout(states)
    names = {f'boom_class{cid}' for cid in ids} | set(roots) | set(scalars)
    thunks = {f'boom_batch_initialize_{cid}' for cid in ids}
    known, stops = lookup(names | thunks) if lookup else B.active_providers(build, banks, names | thunks)
    require(names.isdisjoint(known | stops) and thunks <= known | stops, 'Conflicting class storage or missing thunk')
    before = Z.TABLES.Object(checked(previous).read_bytes())
    physical = Z.materialize(source)
    require(sha256(physical).hexdigest() == owner['projected_sha256'], 'Different installed assembly')
    prior = context[2]
    selected = dict(prior, selected_classes=prior['selected_classes'] + states)
    declarations, inputs = S.cached_declarations(states, sources.summary, checked)
    text, delta = S.class_state_delta(physical.decode('utf8'), prior, selected, declarations,
                                      root_count=root_count(before), defined=before.public)
    updated = text.encode('utf8')
    R.verify_unchanged_procedures(physical, updated)
    require(delta['root_symbols'] == roots and delta['provided_data_symbols'] == sorted(names)
            and delta['added_class_ids'] == ids, 'Original static selection differs')
    output.mkdir()
    cache = B._load('boom-aot-demand-cache')
    unit = cache.streamed(Z, output, ml, role, updated, previous, reserve_bytes=reserve_bytes)
    if 'deferred' in unit:
        return unit
    require(unit['add_exports'] == sorted(names) and not unit['add_imports'] and not unit['removed_imports'],
            'Changed class initialization imports')
    checks = verify_objects(before, Z.TABLES.Object(checked(unit['object']).read_bytes()), states)
    needed = set(dispatch['closure']['absent_imports'])
    # The same physical assembly also owns receiver tables. Keep the exact intermediate
    # text reproducible so a later dispatch edit cannot silently discard these cells.
    step = R.DELTA.encode(role, physical.decode('utf8'), text)
    require(step['base'] == source['projected_digest'] and step['result']['sha256'] == unit['projected_sha256'],
            'Storage transition does not match its assembly')
    return B.write(output / 'verification.json', dict(verified=True, dispatch=dispatch_ref,
                   transition=B.write(output / 'storage-step.json', step),
                   metadata=audit['metadata'], declarations=inputs, checks=checks, unit=unit,
                   candidate_providers=sorted(names & needed), initializer_stops=sorted(thunks & stops),
                   runtime_metadata_installed=False, **B.FLAGS))
