"""Validate selected forwarding constructors, static roots and their parent's handler in a PE."""
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location('forwarding_member_links',
    Path(__file__).with_name('original-initializer-linked-source.py'))
MEMBERS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MEMBERS)
require = MEMBERS.require


def plan(source, constructors, added, static_model, handlers, throwable, exports):
    """Cross-check newly selected rows against original method and field identities."""
    requests = {r['method_id']: r for r in source['requests']}
    parent = source['shared_parent']
    direct = {f['request']['method_id']: f for f in source['forwarding']}
    require(source['verified'] and source['observed'] in direct and parent not in direct
            and len(direct) == len(source['forwarding']) and set(requests) == set(direct) | {parent}
            and len(requests) == len(source['requests']), 'Constructor batch differs')
    symbols = {MEMBERS.CTORS, MEMBERS.COUNT, MEMBERS.ROOTS, MEMBERS.FIELDS, MEMBERS.POOL}
    sites = []
    for index in added:
        require(type(index) is int and 0 <= index < len(constructors['records']), 'Invalid constructor index')
        row = constructors['records'][index]
        uid, cid = row['method'], row['owner']
        require(uid in requests and row['available'] and row['target_emitted'], 'Unqualified constructor')
        req = requests[uid]
        require((req['name'], req['class_id'], req['descriptor'], req['class_sha256'], req['code_sha256']) ==
                ('<init>', cid, row['descriptor'], row['source_sha256'], row['code_sha256']),
                'Constructor differs from compiler request')
        require({f'boom_m{uid}', f'boom_m{uid}_body'} <= set(exports), 'Missing entry or body')
        symbols.update((f'boom_class{cid}', f'boom_layout{cid}', f'boom_m{uid}', f'boom_m{uid}_body'))
        symbols.update(f"boom_t{p['type_id']}" for p in row['parameters'] if p['kind'] == 8)
        sites.append(dict(index=index, row=row))
    require(len(sites) == len(requests) and {s['row']['method'] for s in sites} == set(requests),
            'Constructor directory does not cover the batch exactly')
    expected = {(f['holder'], f['field_index']) for f in direct.values()}
    fields = []
    for index, row in enumerate(static_model['rows']):
        key = (row['holder'], row['field_index'])
        if key not in expected:
            continue
        symbol = f'boom_s{key[0]}_{key[1]}'
        fid = row['field_id']
        require(row['storage_symbol'] == symbol and row['reference'] and row['access'] & 8
                and row['width'] == 8 and 0 <= row['root_index'] < static_model['root_cells']
                and row['original_Field64_symbol'] == f'boom_java_unsafe_field_page{fid // 1024}'
                and row['original_Field64_offset'] == fid % 1024 * 64, 'Invalid static reference')
        fields.append(dict(index=index, row=row))
        symbols.update((symbol, row['original_Field64_symbol']))
    require(len(fields) == len(expected) and {(f['row']['holder'], f['row']['field_index']) for f in fields} == expected
            and len({f['row']['root_index'] for f in fields}) == len(fields), 'Incomplete or aliased static fields')
    require(handlers['verified'] and handlers['original_handler_order_preserved']
            and handlers['exports'] == [f'boom_handlers{parent}'] and len(handlers['methods']) == 1,
            'A single source-qualified handler table is required')
    method = handlers['methods'][0]
    require(method['UID'] == parent and method['Code_SHA256'] == requests[parent]['code_sha256']
            and method['original_Class']['sha256'] == requests[parent]['class_sha256'] and method['handlers'],
            'Handler table is not from the selected parent')
    symbols.update((f'boom_handlers{parent}', 'boom_runtime_type_map', f'boom_t{throwable}'))
    for handler in method['handlers']:
        if handler['catch_type_id'] is not None:
            symbols.add(f"boom_t{handler['catch_type_id']}")
    return dict(symbols=sorted(symbols), start=static_model['root_cells'], end=static_model['root_cells'],
                roots=[], descriptors=[], constructors=sites, fields=fields, field_count=len(static_model['rows']),
                handler_symbol=f'boom_handlers{parent}', handlers=method['handlers'], throwable=throwable)


def verify_linked(image, symbols, model):
    summary = MEMBERS.verify_linked(image, symbols, model)
    for field in model['fields']:
        row = field['row']
        require(symbols[row['storage_symbol']] == symbols[MEMBERS.ROOTS] + 8 * row['root_index'],
                'Static field storage is outside its registered root')
    at = symbols[model['handler_symbol']]
    rows = model['handlers']
    header = struct.pack('<4I3Q', 0x45584348, 1, len(rows), 0, image.base + at + 40,
                         image.base + symbols['boom_runtime_type_map'], image.base + symbols[f"boom_t{model['throwable']}"])
    require(image.at(at, 40) == header, 'Linked handler header differs')
    for i, row in enumerate(rows):
        cid = row['catch_type_id']
        target = 0 if cid is None else image.base + symbols[f'boom_t{cid}']
        expected = struct.pack('<4IQ', row['start'], row['end'], row['target'], 0, target)
        require(image.at(at + 40 + i * 24, 24) == expected, 'Linked exception range or catch type differs')
    return dict(summary, handlers=len(rows))
