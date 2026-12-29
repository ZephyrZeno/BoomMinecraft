"""Derive the original static field directory from active Field64 pages and paired class storage."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import mmap
import re


spec = spec_from_file_location('static_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
Z = B._load('boom-aot-metadata')
S = B._load('boom-aot-storage')
DATA = B._load('boom-aot-demand-storage')
ADMIT = B._load('original-static-field-admission')
CACHE = B._load('boom-aot-demand-cache')
PE = B._load('boom-aot-pe')
require, read, checked = B.require, B.read, B.checked


def storage_delta(record, storage, sources, states, source):
    """Replay the verified Class storage edit and prove its root order independently."""
    F = B._load('boom-aot-feedback')
    prior = F.PATCH.restore(read(record['selection']), read=lambda ref: F.PATCH.restore(read(ref), read=read))
    selected = dict(prior, selected_classes=prior['selected_classes'] + states)
    declarations, inputs = DATA.S.cached_declarations(states, sources.summary, checked)
    physical = Z.materialize(source)
    parent = Z.TABLES.Object(checked(storage['unit']['previous']).read_bytes())
    updated, delta = DATA.S.class_state_delta(physical.decode('utf8'), prior, selected, declarations,
                                             root_count=DATA.root_count(parent), defined=parent.public)
    check = storage['checks']
    require(sha256(updated.encode('utf8')).hexdigest() == storage['unit']['projected_sha256']
            and inputs == storage['declarations'] and delta['original_root_prefix_preserved']
            and delta['complete_source_inverse'] and delta['added_class_ids'] == check['classes']
            and delta['root_symbols'] == check['roots'] and delta['ordinary_roots_before'] == check['roots_before']
            and delta['ordinary_roots_after'] == check['roots_after'], 'Different static storage or root order')
    return delta


def previous_model(build, record, metadata, audit, storage):
    current = read(audit['storage'])
    ns = read(audit['namespace'])
    owners = S.current_owners(record, read(record['parent']))
    predecessor = owners[S.STATIC]
    coupled = read(predecessor['proof'])
    prior = read(coupled['static_model'])
    source, = [u for u in record['units'] if u['role'] == S.R.DISPATCH]
    original, = [u for u in metadata['units'] if u['role'] == S.R.DISPATCH]
    unit, = [u for u in current['units'] if u['role'] == S.STATIC]
    require(audit['verified'] and current['verified'] and metadata['verified'] and record['verified']
            and coupled['verified'] and storage['metadata'] == audit['metadata']
            and record['namespace'] == audit['namespace'] and record['parent'] == build['previous_build']
            and current['source'] == audit['members'] and unit['previous'] == predecessor['object']
            and original['object'] == storage['unit']['previous']
            and current['dispatch_sha256'] == source['projected_digest']['sha256'] == original['projected_sha256']
            and current['static_root_cells'] == prior['root_cells'] == storage['checks']['roots_before']
            and build['objects'].count(unit['object']) == 1 and unit['complete_COFF_equal'],
            'Different active static and dispatch directories')
    model = dict(prior, type_capacity=ns['type_capacity'], field_capacity=ns['field_capacity'],
                 source_sha256=current['dispatch_sha256'])
    require(sha256(S.C.render('UFST', model).encode('ascii')).hexdigest() == unit['projected_sha256']
            and S.X.VIRTUAL_COFF.static(S.T.Object(checked(unit['object']).read_bytes()), model) == len(model['rows']),
            'Reconstructed static model differs from its actual object')
    return unit['object'], model, source


def prepare(folder, build, sources, states, storage, ml, reserve):
    audit = read(build['callback_audit'])
    metadata = read(audit['metadata'])
    record = read(metadata['source'])
    previous, model, source = previous_model(build, record, metadata, audit, storage)
    delta = storage_delta(record, storage, sources, states, source)
    projection = build['map_projection']
    index = build['current_link_map']
    require(projection['verified'] and projection['index_sha256'] == index['digest']['sha256']
            and projection['index_bytes'] == index['digest']['size'], 'Different field page address index')
    symbols = {}
    with checked(build['EXE']).open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        image = PE.Image(data)
        with checked(index).open('rb') as stream:
            for line in stream:
                if b'boom_java_unsafe_field_page' not in line:
                    continue
                match = B.ADDRESS.match(line)
                if match and re.fullmatch(rb'boom_java_unsafe_field_page[0-9]+', match[1]):
                    name = match[1].decode('ascii')
                    require(name not in symbols, 'Repeated field page in map')
                    symbols[name] = int(match[2], 16) - image.base
        updated, proof = ADMIT.project_image(sources.classes, [(states, delta)], model, image, symbols,
                                             source_sha256=storage['unit']['projected_sha256'])
    raw = S.C.render('UFST', updated).encode('ascii')
    unit = CACHE.streamed(Z, folder, ml, S.STATIC, raw, previous, reserve_bytes=reserve)
    if 'deferred' in unit:
        return unit
    old = {r['original_Field64_symbol'] for r in model['rows']}
    added = {r['storage_symbol'] for r in proof['additions']} | ({r['page'] for r in proof['records']} - old)
    require(unit['add_imports'] == sorted(added) and not unit['removed_imports'] and not unit['add_exports']
            and S.X.VIRTUAL_COFF.static(S.T.Object(checked(unit['object']).read_bytes()), updated) == len(updated['rows'])
            and len(updated['rows']) == len(model['rows']) + len(proof['additions'])
            and updated['root_cells'] == storage['checks']['roots_after'], 'Wrong static directory bindings')
    return dict(unit=unit, fields=proof, rows=len(updated['rows']), roots_before=model['root_cells'],
                roots_after=updated['root_cells'], dispatch_sha256=updated['source_sha256'])
