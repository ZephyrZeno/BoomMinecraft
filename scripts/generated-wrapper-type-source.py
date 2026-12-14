"""Bind generated getstatic reads of JDK primitive wrapper TYPE fields.

The generated caller must read the normal initialized static cell. No
Class object or address is substituted at build time.
"""
import json
import zipfile


WRAPPERS = frozenset('java/lang/' + n for n in (
    'Boolean', 'Byte', 'Short', 'Character', 'Integer', 'Long', 'Float', 'Double', 'Void'))
DESCRIPTOR = 'Ljava/lang/Class;'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def declarations(constants, uses, lookup, read):
    result = {}
    for cp, calls in uses.items():
        field = constants[cp].get('Field')
        if not field or field['owner'] not in WRAPPERS or field['name'] != 'TYPE':
            continue
        require(field['descriptor'] == DESCRIPTOR and {r['opcode'] for r in calls} == {178},
                'Only read-only wrapper TYPE access is supported')
        cls = lookup(field['owner'])
        origin = cls['origin']
        require(cls['name'] == field['owner'] and origin['loader'] == 'bootstrap'
                and origin['source_id'] == 'jdk:java.base', 'Wrong original wrapper')
        source = read(cls)
        matches = [(i, f) for i, f in enumerate(source.fields)
                   if f['name'] == 'TYPE' and f['descriptor'] == DESCRIPTOR]
        require(source.name == cls['name'] and source.access & 1 and len(matches) == 1,
                'Ambiguous or inaccessible wrapper declaration')
        slot, declaration = matches[0]
        access = declaration['access']
        require(access & 0x1f == 0x19, 'Expected public static final TYPE')
        cid = cls['id']
        result[cp] = dict(constant=cp, holder=cid, declared_slot=slot, name='TYPE', descriptor=DESCRIPTOR,
                          access=access, class_sha256=origin['sha256'], storage_symbol=f'boom_s{cid}_{slot}',
                          Class_state_symbol=f'boom_class{cid}')
    return result


def catalogue(path, fields):
    wanted = {(r['holder'], r['declared_slot']) for r in fields.values()}
    matches = {}
    with zipfile.ZipFile(path) as archive, archive.open('fields.jsonl') as stream:
        for line in stream:
            row = json.loads(line)
            key = row['class_id'], row['field_index']
            if key in wanted:
                require(key not in matches, 'Duplicate field ID')
                matches[key] = row
    require(matches.keys() == wanted, 'Missing original field')
    return matches


def qualify(template, field, mappings, owners, actual_objects):
    cid, slot = field['holder'], field['declared_slot']
    mapping = mappings[cid, slot]
    require((mapping['class_id'], mapping['field_index']) == (cid, slot)
            and mapping['reference'] and mapping['storage_bytes'] == 8
            and type(mapping['id']) is int and mapping['id'] >= 0
            and all(mapping[k] == field[k] for k in ('name', 'descriptor', 'access', 'class_sha256')),
            'Wrapper TYPE differs from the original catalogue')
    symbols = (field['storage_symbol'], field['Class_state_symbol'])
    require(symbols == (f'boom_s{cid}_{slot}', f'boom_class{cid}')
            and all(name in owners and actual_objects.count(owners[name]) == 1 for name in symbols),
            'Expected actual unique storage and Class owners')
    provenance = template['provenance']
    row = dict(field, field_id=mapping['id'])
    return dict(verified=True, schema='source_bound_original_static_field_read_v1',
                template_key=template['key'], source_epoch=template['parent']['source_epoch'],
                class_file_sha256=template['input']['class_file']['digest']['sha256'],
                initiating_loader=provenance['loader'], initiating_module=provenance['module'],
                defining_loader='bootstrap', defining_module='java.base',
                original_Class_SHA256=row['class_sha256'], normal_static_storage_provided=True,
                Class_state_provided=True, read_only=True, field=row, original_mapping=mapping,
                storage_owners={name: owners[name] for name in symbols})


def binding(record, artifact):
    require(record['verified'] and record['read_only']
            and record['schema'] == 'source_bound_original_static_field_read_v1', 'Wrong field proof')
    row = record['field']
    return dict(kind='OriginalStaticField', constant=row['constant'], holder=row['holder'],
                declared_slot=row['declared_slot'], field_id=row['field_id'],
                source_proof=artifact, metadata_pointer='/field')
