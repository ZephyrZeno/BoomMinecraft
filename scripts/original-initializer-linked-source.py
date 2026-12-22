"""Check original Class initialization, static storage and constructor links in the actual PE.

The caller resolves public symbols against the selected COFF owners. New Java
procedures and storage must already be source-qualified. This reader checks
their relationships in the linked image and never runs an initializer.
"""
import importlib.util
from pathlib import Path
import struct


CLASS_MAP = 'boom_java_class_initialization_map'
ROOTS = 'boom_probe_static_roots'
COUNT = 'boom_probe_static_root_count'
CTORS = 'boom_provider_constructor_selected_sites'
FIELDS = 'boom_unsafe_static_rows'
POOL = 'boom_unsafe_static_pool'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _check_procedures(states, procedures):
    path = Path(__file__).with_name('verify-batch-class-state.py')
    spec = importlib.util.spec_from_file_location('linked_initializer_state', path)
    state_source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(state_source)
    for state in states:
        name = f"boom_batch_initialize_{state['class_id']}"
        require(name in procedures and state.get('diagnostic') is None,
                'Missing or diagnostic initialization procedure')
        actual = '\n'.join(line.strip() for line in procedures[name].splitlines())
        require(actual == state_source.initialization_body(state),
                'Class initialization dependencies or procedure differ')


def plan(states, storage, constructors, ready_indices, static_model, code_exports, *,
         initializer_procedures=None):
    """Index only bindings for the added classes against the complete source directories."""
    by_id = {row['class_id']: row for row in states}
    require(states and len(states) == len(by_id) and list(by_id) == storage['added_class_ids'],
            'Added classes must agree with the ordered storage delta')
    exports = set(code_exports)
    if initializer_procedures is not None:
        _check_procedures(states, initializer_procedures)
    required = {CLASS_MAP, ROOTS, COUNT, CTORS, FIELDS, POOL}
    roots, expected, descriptors = [], {}, []
    for cid, state in by_id.items():
        initializer = state['initializer']
        call = f'boom_batch_initialize_{cid}'
        failure = f'boom_batch_class_failure_root{cid}'
        require(call in exports, 'Missing Class initialization procedure')
        if initializer is None:
            require(initializer_procedures is not None and state['dependencies'],
                    'A Class without <clinit> needs a verified dependency sequence')
            required.update(f'boom_class{dep}' for dep in state['dependencies'])
        else:
            require(f"boom_m{initializer['method']}_body" in exports,
                    'Missing original Class initialization method body')
        descriptors.append(dict(cid=cid, call=call, failure=failure))
        required.update((f'boom_class{cid}', call, failure))
        for field in state['fields']:
            symbol = f"boom_s{cid}_{field['index']}"
            require(symbol not in expected and field['access'] & 8, 'Expected unique original static fields')
            expected[symbol] = (cid, field)
            required.add(symbol)
            if field['reference']:
                roots.append(symbol)
        roots.append(failure)
    start = storage['ordinary_roots_before']
    end = start + len(roots)
    require(type(start) is int and start >= 0 and roots == storage['root_symbols']
            and end == storage['ordinary_roots_after'] == static_model['root_cells'],
            'The new reference and Class failure roots must form the exact tail')
    indices = {name: start + index for index, name in enumerate(roots)}
    fields = []
    for index, row in enumerate(static_model['rows']):
        symbol = row['storage_symbol']
        if row['holder'] not in by_id:
            require(symbol not in expected, 'A retained field cannot share the new storage')
            continue
        require(symbol in expected, 'Unknown or duplicate new static binding')
        cid, field = expected.pop(symbol)
        require((row['holder'], row['field_index'], row['access'], row['reference'], row['width'],
                 row['root_index']) == (cid, field['index'], field['access'], field['reference'],
                                        field['declared_storage_bytes'], indices.get(symbol, 0xffffffff)),
                'Static binding disagrees with the original field or its root')
        fid = row['field_id']
        require(row['original_Field64_symbol'] == 'boom_java_unsafe_field_page' + str(fid // 1024)
                and row['original_Field64_offset'] == (fid % 1024) * 64, 'Original field identity changed')
        required.add(row['original_Field64_symbol'])
        fields.append(dict(index=index, row=row))
    require(not expected, 'Missing new static binding')
    sites = []
    require(len(set(ready_indices)) == len(ready_indices), 'Duplicate constructor index')
    for index in ready_indices:
        require(type(index) is int and 0 <= index < len(constructors['records']), 'Invalid constructor index')
        row = constructors['records'][index]
        owner, method = row['owner'], row['method']
        require(row['available'] and owner in by_id and f'boom_m{method}' in exports,
                'New constructor must be backed by the added original Class and Java method')
        required.update((f'boom_layout{owner}', f'boom_m{method}'))
        required.update(f"boom_t{p['type_id']}" for p in row['parameters'] if p['kind'] == 8)
        sites.append(dict(index=index, row=row))
    return dict(symbols=sorted(required), descriptors=descriptors, roots=roots, start=start, end=end,
                fields=fields, field_count=len(static_model['rows']), constructors=sites)


def _descriptor(image, symbols, cid, call, failure):
    desc = symbols[f'boom_class{cid}']
    entry = struct.pack('<2Q', image.base + desc, 0)
    expected = struct.pack('<4IQ2I4Q', 0x434c4153, 2, 0, 0, image.base + symbols[call],
                           cid, 0, 0, 0, 0, image.base + symbols[failure])
    require(image.at(symbols[CLASS_MAP] + cid * 16, len(entry)) == entry, 'Class map mismatch')
    require(image.at(desc, len(expected)) == expected, 'Class descriptor mismatch')


def verify_retained_descriptor(image, symbols, state, *, span, span_count):
    """Check one previously selected descriptor in a mixed code/data object.

    The caller supplies resolved RVAs and the verified provider span count from
    the same image. Initializer code and constructor readiness are separate checks.
    """
    cid = state['class_id']
    require(type(cid) is int and 0 <= cid <= 0xffffffff and state['diagnostic'] is None
            and state['initializer'] is None and state['fields'] == [] and state['dependencies'],
            'Expected an original dependency-only Class')
    call = f'boom_batch_initialize_{cid}'
    failure = f'boom_batch_class_failure_root{cid}'
    table = 'boom_selected_provider_root_spans'
    required = {CLASS_MAP, f'boom_class{cid}', call, failure, span, table}
    require(required <= symbols.keys() and all(type(symbols[n]) is int and symbols[n] > 0 for n in required),
            'Incomplete retained Class symbol map')
    require(type(span_count) is int and span_count > 0, 'Missing provider root spans')
    _descriptor(image, symbols, cid, call, failure)
    root, start = symbols[failure], symbols[span]
    require(start % 8 == root % 8 == 0 and start <= root, 'Misaligned retained failure root')
    spans = image.at(symbols[table], 16 * span_count)
    require(len(spans) == 16 * span_count, 'Incomplete provider root span table')
    matches = [(i, address, cells) for i, (address, cells) in enumerate(struct.iter_unpack('<QQ', spans))
               if address <= image.base + root < address + 8 * cells]
    require(len(matches) == 1 and matches[0][1] == image.base + start,
            'Retained failure root must have exactly one registered owner')
    index, _, count = matches[0]
    require(image.initial_zero(root, 8), 'Retained failure root must start zeroed')
    return dict(class_id=cid, descriptor=f'boom_class{cid}', initializer=call, root=failure,
                span_index=index, span=span, count=count, offset_cells=(root - start) // 8)


def verify_linked(image, symbols, model):
    """Validate the complete new Class records, field bindings, root tail and constructor sites."""
    require(set(model['symbols']) <= symbols.keys(), 'Incomplete initializer symbol map')
    base = image.base

    def va(name):
        return base + symbols[name]

    def exact(rva, pattern, *values):
        expected = struct.pack('<' + pattern, *values)
        require(image.at(rva, len(expected)) == expected, f'Initializer data mismatch at RVA {rva:#x}')

    exact(symbols[COUNT], 'Q', model['end'])
    tail = symbols[ROOTS] + model['start'] * 8
    require(image.initial_zero(tail, len(model['roots']) * 8), 'Nonzero new static roots')
    for i, name in enumerate(model['roots']):
        require(symbols[name] == tail + i * 8, 'Root storage moved away from its registered index')
    for record in model['descriptors']:
        _descriptor(image, symbols, record['cid'], record['call'], record['failure'])
    pool = symbols[POOL]
    exact(pool, '3I', 0x54534655, 1, 128)
    exact(pool + 24, '3Q', va(FIELDS), va(ROOTS), va(COUNT))
    exact(pool + 72, '2I', model['field_count'], 48)
    exact(pool + 84, 'I', model['end'])
    for item in model['fields']:
        field = item['row']
        offset = symbols[FIELDS] + 48 * item['index']
        name = field['storage_symbol']
        require(image.initial_zero(symbols[name], 8), 'Static cell must start zeroed')
        exact(offset, '6IQ2IQ', field['field_id'], field['holder'], field['field_index'],
              field['kind'], field['width'], int(field['reference']), va(name), field['root_index'],
              field['access'], va(field['original_Field64_symbol']) + field['original_Field64_offset'])
    for item in model['constructors']:
        row = item['row']
        cid, uid, params = row['owner'], row['method'], row['parameters']
        pointer, pending = struct.unpack('<2Q', image.at(symbols[CTORS] + 16 * item['index'], 16))
        site = pointer - base
        require(not pending and site > 0 and site % 8 == 0, 'Unbound or pending constructor')
        exact(site, '6I4Q2I', 0x564e4943, 1, cid, len(params), int(row['noninstantiable']), 0,
              va(f'boom_layout{cid}'), va(f'boom_class{cid}'), va(f'boom_m{uid}'),
              pointer + 64 if params else 0, uid, 0)
        for i, param in enumerate(params):
            kind, ty = param['kind'], param['type_id']
            exact(site + 64 + i * 16, '2IQ', kind, ty, va(f'boom_t{ty}') if kind == 8 else 0)
    return dict(classes=len(model['descriptors']), new_roots=len(model['roots']),
                static_bindings=len(model['fields']), constructors=len(model['constructors']))
