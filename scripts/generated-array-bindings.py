"""Bind one-dimensional arrays in generated Class files to the current image.

Keep the Java Class ID, verifier type and physical storage separate. Resolve
components in the complete original loader catalogue before looking at the
sparse compiler input. No new type, array storage or module is allocated.
"""
import importlib.util
import json
from pathlib import Path
import re
import zipfile


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


N = _load('named-generated-class-namespace-source')
R = _load('generated-reference-arrays-source')
need = N.need

# ArrayKind name, verifier component, primitive TYPE marker, JVM atype, element shift
PRIMITIVES = {
    'Z': ('Boolean', 'I32', 0, 4, 0), 'B': ('Byte', 'I32', 1, 8, 0),
    'C': ('Char', 'I32', 2, 5, 1), 'S': ('Short', 'I32', 3, 9, 1),
    'I': ('Int', 'I32', 4, 10, 2), 'J': ('Long', 'I64', 5, 11, 3),
    'F': ('Float', 'F32', 6, 6, 2), 'D': ('Double', 'F64', 7, 7, 3),
}


def descriptors(template):
    """Include signature-only uses, primitive newarray, and symbolic constants."""
    result = set(R.descriptors(template))
    values = [r['descriptor'] for r in template['fields'] + template['methods']]
    for constant in template['constants']:
        symbol = constant['used_symbol'] or {}
        if 'Class' in symbol:
            values.append(symbol['Class'])
        values.extend(symbol[k]['descriptor'] for k in ('Field', 'Method') if k in symbol)
    for value in values:
        for desc in re.findall(r'\[+(?:L[^;]*;|[ZBCSIJFD]|.)?', value):
            need(desc in result or (len(desc) == 2 and desc[1] in PRIMITIVES),
                 'Invalid or multidimensional array needs another source contract')
            result.add(desc)
    by_atype = {v[3]: '[' + k for k, v in PRIMITIVES.items()}
    for method in template['methods']:
        for op in method['body']['instructions']:
            if op['opcode'] == 0xbc:
                atype = op['operand']['PrimitiveArray']
                need(type(atype) is int and atype in by_atype, 'Invalid newarray type')
                result.add(by_atype[atype])
    return sorted(result)


def _index(rows, key, ids):
    selected = {}
    for row in rows:
        uid = row[key]
        if uid in ids:
            need(type(uid) is int and uid not in selected, 'Duplicate array metadata ID')
            selected[uid] = row
    need(selected.keys() == ids, 'Incomplete array metadata')
    return selected


def catalogue(path, arrays, metadata_index):
    """Read each original catalogue once, keeping only requested TYPE/RTYP rows."""
    with Path(path).open(encoding='utf8') as stream:
        rows = [row for row in map(json.loads, stream) if row['descriptor'] in arrays]
    ids = {r['id'] for r in rows}
    need(len(ids) == len(rows), 'Original array catalogue contains duplicate IDs')
    with zipfile.ZipFile(metadata_index) as archive:
        with archive.open('types.jsonl') as stream:
            types = _index(map(json.loads, stream), 'id', ids)
        components = {row['parent_component'] for row in types.values()}
        need(ids.isdisjoint(components) and None not in components,
             'One original non-array component per array required')
        with archive.open('types.jsonl') as stream:
            types.update(_index(map(json.loads, stream), 'id', components))
        with archive.open('runtime.jsonl') as stream:
            runtime = _index(map(json.loads, stream), 'type_id', ids)
    return rows, types, runtime


def _check_class(text, uid, component, root, loader, module):
    label = f' QWORD OFFSET boom_t{uid}\n'
    expected = f' DWORD {component},{root},{loader},{module},{int(loader == module == 0)},0,0,0\n QWORD 0\n'
    need(text.count(label) == 1 and label + expected in text,
         'Current array Class record differs from its component, superclass or domain')


def qualify(template, classes, originals, catalogue_data, literals, class_source):
    """Build exact proofs. The caller supplies verified original and current image sources."""
    rows, types, runtime = catalogue_data
    resolve = N.original_resolver(classes)
    loader = template['provenance']['loader']
    need(loader in ('bootstrap', 'application'), 'Unsupported initiating loader')
    initiating = N.LOADERS[loader]
    root = resolve('java/lang/Object', initiating)
    sources = {r['runtime_type_id']: r['class_file'] for r in originals}
    need(len(sources) == len(originals) and root in sources, 'Missing sparse root or duplicate input')
    result = []
    for desc in descriptors(template):
        primitive = desc[1] != 'L'
        if primitive:
            defining, module, module_name = 'bootstrap', 'java.base', 'java.base'
        else:
            component = classes[resolve(desc[2:-1], initiating)]
            origin = component['origin']
            defining = origin['loader']
            need(component['id'] in sources and
                 sources[component['id']]['digest']['sha256'] == origin['sha256'],
                 'Resolved component differs from the exact original Class bytes')
            if defining == 'bootstrap':
                need(origin['source_id'] == 'jdk:java.base', 'Unqualified bootstrap component')
                module = module_name = 'java.base'
            else:
                need(initiating == 2 and defining == 'vanilla-application' and
                     origin['source_id'] and not origin['source_id'].startswith('jdk:') and
                     origin['binary_name'] == component['name'].replace('/', '.') and
                     origin['jar_entry'] == component['name'] + '.class',
                     'Original application component domain or jar entry differs')
                module, module_name = '<unnamed>', None
        lid = N.LOADERS[defining]
        need(literals['loader_keys'][lid] == defining, 'Wrong loader slot')
        modules = [m for m in literals['modules'] if m['loader'] == lid and m['name'] == module_name]
        need(len(modules) == 1, 'Unique original component module required')
        mid = modules[0]['id']
        need(type(mid) is int and 0 <= mid < 65536 and (mid == 0) == (lid == 0),
             'Wrong module slot')
        matches = [r for r in rows if r['descriptor'] == desc and r['defining_loader'] == defining]
        need(len(matches) == 1, 'Missing or ambiguous loader-qualified array')
        row = matches[0]
        uid = row['id']
        ty, run = types[uid], runtime[uid]
        cid = ty['parent_component']
        base = types[cid]
        need(type(uid) is int and type(cid) is int and len(classes) <= uid < 2**32 and
             0 <= cid < 2**32 and uid != cid and ty['id'] == uid and ty['kind'] == 3 and
             ty['name'] == desc and ty['defining_loader'] == base['defining_loader'] == defining and
             base['id'] == cid and run['type_id'] == uid and run['payload_bytes'] == 0 and
             run['reference_prefix'] == 0, 'TYPE, runtime and catalogue identities differ')
        _check_class(class_source, uid, cid, root, lid, mid)
        item = dict(descriptor=desc, runtime_type_id=uid, component_type_id=cid,
                    kind=run['kind'], shift=run['shift'], dimensions=1, reference_array=not primitive,
                    loader=defining, module=module, loader_slot=lid, module_slot=mid,
                    metadata_pointer=f'boom_t{uid}', ordinary_LOUT=None)
        proof = dict(verified=True, source_epoch=template['parent']['source_epoch'], row=item,
                     component_module=modules[0], array_type=ty, runtime=run, catalogue=row)
        if primitive:
            kind, stack, marker, atype, shift = PRIMITIVES[desc[1]]
            need(cid >= len(classes) and base['kind'] == 0 and base['name'] == desc[1]
                 and base['marker_flags'] == marker and base['parent_component'] is None
                 and base['source_sha256'] is None and row['component'] == stack
                 and row['stack_type'] == {'Array': kind} and run['kind'] == 1
                 and run['tag_symbol'] is None and run['primitive_tag'] == 256 + atype
                 and run['shift'] == shift, 'Primitive array tag, width or verifier type differs')
            item['primitive_tag'] = run['primitive_tag']
            proof.update(schema='source_bound_retained_primitive_array_v1', primitive_component=base)
        else:
            need(cid == component['id'] and base['name'] == component['name'] and
                 base['kind'] in (1, 2) and base['source_sha256'] == origin['sha256'] and
                 row['component'] == {'LinkedObject': cid} and row['stack_type'] == {'MetadataReference': uid}
                 and run['kind'] == 2 and run['shift'] == 3 and run['primitive_tag'] is None
                 and run['tag_symbol'] == item['metadata_pointer'], 'Reference component or layout differs')
            schema = 'source_bound_retained_application_array_v1'
            if defining == 'bootstrap':
                original = R.select(desc, rows, component)
                need(all(item[k] == v for k, v in original.items()), 'Bootstrap array binding differs')
                schema = 'source_bound_retained_original_reference_array_v1'
            proof.update(schema=schema, original_component_Class=component)
        result.append(proof)
    return result


def resolution(template, proof, source):
    row, provenance = proof['row'], template['provenance']
    schema = {
        'source_bound_retained_original_reference_array_v1': 'source_bound_bootstrap_reference_dependency_v1',
        'source_bound_retained_application_array_v1': 'source_bound_application_reference_dependency_v1',
        'source_bound_retained_primitive_array_v1': 'source_bound_primitive_dependency_v1',
    }[proof['schema']]
    need(proof['verified'] is True and proof['source_epoch'] == template['parent']['source_epoch'],
         'Array source epoch differs from current template')
    return dict(verified=True, schema=schema, source_epoch=proof['source_epoch'],
                capture_sha256=template['input']['capture']['digest']['sha256'],
                class_file_sha256=template['input']['class_file']['digest']['sha256'],
                lookup_host_sha256=provenance['lookup_host']['digest']['sha256'],
                initiating_loader=provenance['loader'], initiating_module=provenance['module'],
                descriptor=row['descriptor'], runtime_type_id=row['runtime_type_id'],
                component_type_id=row['component_type_id'], resolved_loader=row['loader'],
                resolved_module=row['module'], array_source_proof=source)
